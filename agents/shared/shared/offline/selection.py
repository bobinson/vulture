"""Which files an offline check reads (design §5.14, D29).

- ``full`` (no file arguments, no change-set flag): every file the walker
  reaches under the root -- the same ``.vultureignore`` / ``.gitignore`` /
  default-ignore rules as a server audit.
- ``changed``: the staged files. ``base``: the files changed between the merge
  base of ``HEAD`` and ``REF``, and ``HEAD``. ``files``: exactly the named files.

In a change-set mode a candidate is kept only when the walk of the root reaches
it (``walk_reaches``: one path, no tree walk); the others are listed with a
reason (``outside_root``, ``deleted``, ``ignored``). Every git call runs as
``git -C <dir> -c core.fsmonitor=false ...`` with its exit code checked, so a
repository's fsmonitor hook never runs and a failure is never a silent pass.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import accumulate, groupby
from pathlib import Path

from shared.tools.file_scanner import probes_once, tree_files, unreadable_dirs, walk_reaches

_DIFF = ("diff", "--name-only", "-z", "--diff-filter=d", "--no-ext-diff", "--no-textconv")
_WHOLE = "run without --changed / --base to check the whole repository"
_FETCH = "fetch more history (actions/checkout with fetch-depth: 0)"
# Bytes of file names per git call of the unstaged diff: a chunk stays below
# this plus one name, far below any command-line limit (Windows: 32 767).
_PATHSPEC_BYTES = 24_000
_LITERAL = ":(literal)"  # a file name as a pathspec: no glob, no other magic
# The ``not_scanned`` reasons, one constant each. The selection gives the
# first four; a skill engine gives the last three for a file it did not read.
OUTSIDE_ROOT = "outside_root"  # a named path outside the root
DELETED = "deleted"  # a candidate that is not on disk (or went away during the run)
IGNORED = "ignored"  # a candidate the walk does not reach
UNREADABLE = "unreadable"  # a folder the walk could not list, or a file no one could read
TOO_LARGE = "too_large"
MINIFIED = "minified"
TRUNCATED = "truncated"


class CheckError(Exception):
    """A usage or git error: reported on stderr, exit code 2."""


class GitError(Exception):
    """A git command exited non-zero."""


@dataclass(frozen=True)
class Selection:
    """What an engine is asked to read.

    ``files`` are absolute paths under ``root`` that the walk reaches and that
    exist; ``not_scanned`` holds the candidates dropped on the way, each
    ``{"path": <root-relative POSIX or absolute>, "reason": ...}``.
    ``unstaged`` (mode ``changed`` only) holds the selected staged files that
    also have unstaged changes, root-relative and sorted.
    """

    root: Path
    mode: str
    files: tuple[Path, ...]
    base_ref: str | None = None
    document: bool = False
    not_scanned: tuple[dict, ...] = ()
    unstaged: tuple[str, ...] = ()

    @property
    def scope(self) -> str:
        return "full" if self.mode == "full" else "changed-files"

    @property
    def unreadable_folders(self) -> list[str]:
        """The paths of the ``unreadable`` entries: the folders the walk could
        not list. Never the scanner's global record, which any
        ``clear_caches()`` empties (design §4.5)."""
        return [e["path"] for e in self.not_scanned if e.get("reason") == UNREADABLE]


def git(cwd: Path, *args: str) -> bytes:
    """Run git in ``cwd`` with fsmonitor off; stdout, or :class:`GitError`.
    A missing git binary raises ``OSError`` (``FileNotFoundError``)."""
    proc = subprocess.run(
        ["git", "-C", str(cwd), "-c", "core.fsmonitor=false", *args],
        capture_output=True, stdin=subprocess.DEVNULL, check=False,
    )
    if proc.returncode:
        raise GitError(os.fsdecode(proc.stderr).strip() or f"git exited {proc.returncode}")
    return proc.stdout


def _top_level(cwd: Path) -> Path:
    raw = git(cwd, "rev-parse", "--show-toplevel").removesuffix(b"\n")
    return Path(os.fsdecode(raw)).resolve()


def find_root(given: str | None) -> Path:
    """``--root``, else the top of the git work tree holding the cwd, else the cwd."""
    if given is not None:
        return _given_root(given)
    cwd = Path.cwd().resolve()
    try:
        return _top_level(cwd)
    except (OSError, GitError):
        return cwd


def _given_root(given: str) -> Path:
    root = Path(given).resolve()
    if not root.is_dir():
        raise CheckError(f"--root {given}: not a directory")
    return root


def _git_or(cwd: Path, message: str, *args: str) -> bytes:
    """``git(cwd, *args)``, any failure turned into a :class:`CheckError`
    that names the cause and the fix."""
    try:
        return git(cwd, *args)
    except (OSError, GitError) as exc:
        raise CheckError(f"{message}: {exc}") from exc


def _work_tree(root: Path) -> Path:
    """The git top level holding ``root``: change-set modes need one."""
    try:
        return _top_level(root)
    except OSError as exc:
        raise CheckError(f"git could not be run ({exc}): install git, or {_WHOLE}") from exc
    except GitError as exc:
        raise CheckError(f"{root} is not inside a git work tree: {_WHOLE}") from exc


def _names(raw: bytes) -> list[str]:
    return [os.fsdecode(name) for name in raw.split(b"\0") if name]


def _staged(top: Path) -> list[str]:
    return _names(_git_or(top, "git diff of the staged files failed", *_DIFF, "--cached"))


def _since_base(top: Path, ref: str) -> list[str]:
    commit = _git_or(
        top, f"unknown --base ref {ref!r}: check the name, or fetch it",
        "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}",
    ).strip().decode("ascii")
    base = _git_or(
        top, f"no merge base between HEAD and {ref!r}: {_FETCH}", "merge-base", "HEAD", commit,
    ).strip().decode("ascii")
    return _names(_git_or(top, f"git diff against {ref!r} failed", *_DIFF, base, "HEAD"))


def real_path(path: str | os.PathLike[str]) -> Path:
    """``path`` made absolute with its directories resolved and its name kept,
    so a symlinked file is judged (and reported) as itself, not as its target."""
    absolute = Path(path).absolute()
    return Path(os.path.realpath(absolute.parent)) / absolute.name


def _reason(root: Path, path: Path) -> str | None:
    """Why ``path`` is not selected, or ``None`` when it is."""
    if not path.is_relative_to(root):
        return OUTSIDE_ROOT
    if not os.path.lexists(path):
        return DELETED
    return None if _reached(root, path) else IGNORED


def _reached(root: Path, path: Path) -> bool:
    """A regular file the walk of ``root`` yields (a symlink, a directory or an
    ignored path is not)."""
    return path.is_file() and walk_reaches(root, path)


def root_relative(raw: object, root: Path) -> str:
    """``raw`` as a root-relative POSIX path when it is under ``root``, else as given."""
    path = Path(str(raw))
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.as_posix()


def _change_set(root: Path, candidates: Iterable[Path]) -> tuple[list[Path], list[dict]]:
    """The candidates the walk reaches, and the others with their reason. Each
    folder is listed and classified once for all of them."""
    kept: list[Path] = []
    dropped: list[dict] = []
    with probes_once():
        for path in dict.fromkeys(candidates):
            _sort_one(root, path, kept, dropped)
    return kept, dropped


def _sort_one(root: Path, path: Path, kept: list[Path], dropped: list[dict]) -> None:
    reason = _reason(root, path)
    if reason is None:
        kept.append(path)
    else:
        dropped.append({"path": root_relative(path, root), "reason": reason})


def _diff_names(top: Path, mode: str, base_ref: str | None) -> list[str]:
    return _staged(top) if mode == "changed" else _since_base(top, base_ref or "")


def _unstaged(
    top: Path, root: Path, mode: str, kept: list[Path], spelled: dict[Path, str]
) -> tuple[str, ...]:
    """The kept staged files that also have unstaged changes, root-relative and
    sorted (design §4.11): one more git call (per chunk of names), only for
    ``changed`` with a file kept."""
    if mode != "changed" or not kept:
        return ()
    return _dirty(top, root, kept, spelled)


def _dirty(top: Path, root: Path, kept: list[Path], spelled: dict[Path, str]) -> tuple[str, ...]:
    """The ``kept`` files the work tree differs from the index in (index against
    working tree, as the staged diff compares HEAD against the index). Git is
    asked about the kept files only, by the names it gave (``spelled``), as
    literal pathspecs: the cost follows the change set, not the repository."""
    dirty = _unstaged_paths(top, [_LITERAL + spelled[path] for path in kept])
    return tuple(sorted(root_relative(path, root) for path in kept if path in dirty))


def _unstaged_paths(top: Path, pathspecs: list[str]) -> set[Path]:
    """The files among ``pathspecs`` with unstaged changes, one git call per chunk."""
    return {real_path(top / rel) for chunk in _chunks(pathspecs) for rel in _unstaged_names(top, chunk)}


def _unstaged_names(top: Path, pathspecs: list[str]) -> list[str]:
    args = (*_DIFF, "--", *pathspecs)
    return _names(_git_or(top, "git diff of the unstaged files failed", *args))


def _chunks(names: list[str]) -> list[list[str]]:
    """``names`` in order, cut into runs of about ``_PATHSPEC_BYTES`` bytes."""
    ends = accumulate(len(os.fsencode(name)) + 1 for name in names)
    runs = groupby(zip(ends, names, strict=True), key=lambda pair: pair[0] // _PATHSPEC_BYTES)
    return [[name for _end, name in run] for _key, run in runs]


def _change_set_since(root: Path, mode: str, base_ref: str | None, document: bool) -> Selection:
    """The ``changed`` or ``base`` selection: the files git names, then the walk's test."""
    top = _work_tree(root)
    spelled = {real_path(top / rel): rel for rel in _diff_names(top, mode, base_ref)}
    kept, dropped = _change_set(root, spelled)
    unstaged = _unstaged(top, root, mode, kept, spelled)
    return Selection(root, mode, tuple(kept), base_ref, document, tuple(dropped), unstaged)


def _check_ref(base_ref: str | None) -> None:
    if base_ref is not None and base_ref.startswith("-"):
        raise CheckError(f"--base {base_ref!r}: a ref may not start with '-'")


def _unreadable(root: Path) -> tuple[dict, ...]:
    """The folders the full walk could not list (feature 0110), each `unreadable`."""
    return tuple({"path": rel, "reason": UNREADABLE} for rel in unreadable_dirs(str(root)))


def select(
    root: Path, mode: str, *, base_ref: str | None = None,
    names: list[str] | None = None, document: bool = False,
) -> Selection:
    """The :class:`Selection` for ``mode`` (``full``, ``changed``, ``base``, ``files``)."""
    _check_ref(base_ref)
    if mode == "full":
        files = tuple(tree_files(root))
        return Selection(root, mode, files, document=document, not_scanned=_unreadable(root))
    if mode == "files":
        return _named(root, names or [], base_ref, document)
    return _change_set_since(root, mode, base_ref, document)


def _named(root: Path, names: list[str], base_ref: str | None, document: bool) -> Selection:
    """The ``files`` selection: exactly the named files the walk reaches."""
    kept, dropped = _change_set(root, [real_path(name) for name in names])
    return Selection(root, "files", tuple(kept), base_ref, document, tuple(dropped))
