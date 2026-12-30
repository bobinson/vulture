"""0108 S3: ``run_scope.scan_only`` and the truncation record (design §4.3, §4.4).

Inside ``scan_only(root, files)`` the five hooked ``file_scanner`` wrappers of
``root`` list from ``files`` and never walk:

- contract: each wrapper's list in the block equals its full list filtered to
  ``files``, in the same (walk) order; ``files`` come from
  ``select(root, "files", names=...)`` named in git order, as a real run passes
  them;
- the two name wrappers keep the walk's reach test (``walk_reaches``);
- the cut: a capped wrapper cuts the kept list to ``max_files`` and notes the
  cut, so ``truncated_since`` names the files it left out; ``tree_files`` is
  never cut and notes nothing;
- no walk: no call of ``file_scanner._walk_tree`` in the block;
- memo: one computation per key in a block, a new block computes afresh;
- after the block, for another root, and for ``present`` nothing changes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from shared.offline.selection import select
from shared.tools import file_scanner, run_scope
from shared.tools.file_scanner import (
    clear_caches,
    is_autorun_entry,
    is_backup_name,
    present,
    scan_all_files,
    scan_autorun_files,
    scan_backup_files,
    scan_code_files,
    tree_files,
    walk_reaches,
)
from tests.support.fake_skills import neutral_root
from tests.unit.offline._support import write

PY = frozenset({".py"})
JS_JSON = frozenset({".js", ".json", ".py"})
LOCKS = frozenset({"package-lock.json", "go.sum"})

# Root-relative paths of the fixture; the picks are named in git order.
TREE = (
    "z.py",
    "a/x.py",
    "a/unpicked.py",
    "a-b/x.py",
    "notes.md.bak",
    "src/routes.js.bak",
    ".vscode/tasks.json",
    ".vscode/launch.json",
    ".vscode/other.txt",
    "app.min.js",
    "package-lock.json",
    "go.sum",
    "big.py",
    "node_modules/pick.js",
    ".gitignore",
    "debug.log",
)
PICKS = (
    "a-b/x.py",
    "a/x.py",
    ".vscode/other.txt",
    ".vscode/tasks.json",
    "app.min.js",
    "big.py",
    "node_modules/pick.js",
    "notes.md.bak",
    "package-lock.json",
    "z.py",
)
IGNORED_PICKS = {"node_modules/pick.js", ".vscode/other.txt"}


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


def _text(rel: str) -> str:
    if rel == "big.py":
        return "x = 1\n" * (file_scanner.MAX_FILE_SIZE // 6 + 100)
    if rel == "app.min.js":
        return "var a=1;" * 10 + "\n"
    if rel == ".gitignore":
        return "*.log\n"
    if rel == "package-lock.json":
        return '{"name": "x", "lockfileVersion": 3, "packages": {}}\n'
    if rel.startswith(".vscode/") and rel.endswith(".json"):
        return '{"version": "2.0.0", "tasks": []}\n'
    return "def f():\n    return 1\n"


@pytest.fixture
def root() -> Iterator[Path]:
    with neutral_root() as base:
        tree = base / "repo"
        for rel in TREE:
            write(tree, rel, _text(rel))
        assert (tree / "big.py").stat().st_size > file_scanner.MAX_FILE_SIZE
        yield tree


@pytest.fixture
def picked(root: Path) -> tuple[Path, ...]:
    """The selected files: ``select`` in files mode over the picks, git order."""
    selection = select(root, "files", names=[str(root / rel) for rel in PICKS])
    reasons = {entry["path"]: entry["reason"] for entry in selection.not_scanned}
    assert reasons == dict.fromkeys(IGNORED_PICKS, "ignored"), reasons
    assert len(selection.files) == len(PICKS) - len(IGNORED_PICKS)
    clear_caches()
    return selection.files


WRAPPERS: dict[str, Callable[[Path], list[Path]]] = {
    "scan_code_files": lambda r: scan_code_files(str(r)),
    "scan_code_files_py": lambda r: scan_code_files(str(r), PY),
    "scan_code_files_locks": lambda r: scan_code_files(str(r), JS_JSON, extra_filenames=LOCKS),
    "scan_backup_files": lambda r: scan_backup_files(str(r)),
    "scan_autorun_files": lambda r: scan_autorun_files(str(r)),
    "scan_all_files": lambda r: scan_all_files(str(r)),
    "tree_files": lambda r: list(tree_files(r)),
    "tree_files_filtered": lambda r: list(tree_files(r, under="a", globs=("*.py",))),
}


class _WalkSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.roots: list[Path] = []
        real = file_scanner._walk_tree

        def spy(root: Path, *args: Any, **kwargs: Any) -> Any:
            self.roots.append(Path(root))
            return real(root, *args, **kwargs)

        monkeypatch.setattr(file_scanner, "_walk_tree", spy)


# --- contract ---------------------------------------------------------------------


@pytest.mark.parametrize("name", list(WRAPPERS))
def test_the_list_in_the_block_is_the_full_list_filtered_in_walk_order(
    root: Path, picked: tuple[Path, ...], name: str
) -> None:
    wrapper = WRAPPERS[name]
    full = wrapper(root)
    keep = set(picked)
    expected = [p for p in full if p in keep]
    assert expected, f"{name}: the fixture selects nothing this wrapper lists"
    assert expected != full, (
        f"{name}: the full list holds no unselected file, so the filter is not tested"
    )
    with run_scope.scan_only(root, picked):
        inside = wrapper(root)
    assert inside == expected


def test_walk_order_is_not_git_order(root: Path, picked: tuple[Path, ...]) -> None:
    with run_scope.scan_only(root, picked):
        listed = [p.relative_to(root).as_posix() for p in scan_code_files(str(root), PY)]
    assert listed == ["big.py", "z.py", "a/x.py", "a-b/x.py"]


def test_tree_files_in_the_block_is_an_iterator(root: Path, picked: tuple[Path, ...]) -> None:
    with run_scope.scan_only(root, picked):
        listing = tree_files(root)
        first = next(listing)
    assert first in picked


def test_str_paths_and_duplicates_are_taken_as_paths_once(
    root: Path, picked: tuple[Path, ...]
) -> None:
    full = scan_code_files(str(root), PY)
    expected = [p for p in full if p in set(picked)]
    twice = [str(p) for p in picked] + [str(p) for p in picked]
    with run_scope.scan_only(str(root), twice):
        inside = scan_code_files(str(root), PY)
    assert inside == expected


# --- the name wrappers keep the reach test ----------------------------------------


def test_a_backup_name_the_walk_does_not_reach_is_not_returned(root: Path) -> None:
    hidden = [
        write(root, "node_modules/old.py.bak", "x = 1\n"),
        write(root, ".vscode/tasks.json.bak", "{}\n"),
    ]
    shown = root / "notes.md.bak"
    for path in hidden:
        assert is_backup_name(path.name)
        assert not walk_reaches(root, path)
    clear_caches()
    with run_scope.scan_only(root, [*hidden, shown]):
        assert scan_backup_files(str(root)) == [shown]


def test_an_autorun_file_the_walk_does_not_reach_is_not_returned() -> None:
    with neutral_root() as base:
        tree = base / "repo"
        tasks = write(tree, ".vscode/tasks.json", '{"tasks": []}\n')
        launch = write(tree, ".vscode/launch.json", '{"configurations": []}\n')
        write(tree, ".vultureignore", ".vscode/tasks.json\n")
        assert is_autorun_entry(tree, tasks) and not walk_reaches(tree, tasks)
        assert is_autorun_entry(tree, launch) and walk_reaches(tree, launch)
        clear_caches()
        with run_scope.scan_only(tree, [tasks, launch]):
            assert scan_autorun_files(str(tree)) == [launch]


def test_a_name_the_autorun_test_rejects_is_not_returned(root: Path) -> None:
    other = root / ".vscode" / "other.txt"
    assert not is_autorun_entry(root, other)
    with run_scope.scan_only(root, [other, root / ".vscode" / "tasks.json"]):
        assert scan_autorun_files(str(root)) == [root / ".vscode" / "tasks.json"]


# --- the cut -------------------------------------------------------------------------


@pytest.fixture
def three() -> Iterator[tuple[Path, tuple[Path, ...]]]:
    with neutral_root() as base:
        tree = base / "repo"
        for rel in ("c.py", "a.py", "b.py"):
            write(tree, rel, "def f():\n    return 1\n")
        files = select(tree, "files", names=[str(tree / n) for n in ("c.py", "a.py", "b.py")]).files
        clear_caches()
        yield tree, files


def test_a_capped_wrapper_cuts_the_kept_list_and_notes_the_cut(
    three: tuple[Path, tuple[Path, ...]],
) -> None:
    tree, files = three
    with run_scope.scan_only(tree, files):
        kept = scan_code_files(str(tree), max_files=2)
    assert kept == [tree / "a.py", tree / "b.py"]
    cut = run_scope.truncated_since(tree, 0)
    assert cut(tree / "c.py") is True
    assert (cut(tree / "a.py"), cut(tree / "b.py")) == (False, False)


@pytest.mark.parametrize("name", ["scan_backup_files", "scan_all_files"])
def test_every_capped_wrapper_cuts_in_the_block(name: str) -> None:
    with neutral_root() as base:
        tree = base / "repo"
        rels = ("a.py.bak", "b.py.bak", "c.py.bak")
        for rel in rels:
            write(tree, rel, "x = 1\n")
        files = [tree / rel for rel in rels]
        wrapper = getattr(file_scanner, name)
        with run_scope.scan_only(tree, files):
            kept = wrapper(str(tree), max_files=2)
        assert kept == files[:2]
        assert run_scope.truncated_since(tree, 0)(files[2]) is True


def test_tree_files_is_never_cut_and_notes_nothing(three: tuple[Path, tuple[Path, ...]]) -> None:
    tree, files = three
    mark = run_scope.truncation_mark()
    with run_scope.scan_only(tree, files):
        listed = list(tree_files(tree))
    assert listed == [tree / "a.py", tree / "b.py", tree / "c.py"]
    assert run_scope.truncation_mark() == mark
    since = run_scope.truncated_since(tree, mark)
    assert not any(since(p) for p in listed)


def test_a_list_under_the_cap_notes_nothing(three: tuple[Path, tuple[Path, ...]]) -> None:
    tree, files = three
    mark = run_scope.truncation_mark()
    with run_scope.scan_only(tree, files):
        assert len(scan_code_files(str(tree), max_files=4)) == 3
    assert run_scope.truncation_mark() == mark


class TestRecord:
    """``capped``, ``note_truncated``, ``truncation_mark`` and ``truncated_since``."""

    @staticmethod
    def _py(path: Path) -> bool:
        return path.suffix == ".py"

    def test_capped_returns_the_listing_and_notes_a_full_one(self) -> None:
        root = Path("/work/repo")
        listing = (root / "a.py", root / "b.py")
        mark = run_scope.truncation_mark()
        assert run_scope.capped(root, self._py, 2, listing) is listing
        assert run_scope.truncation_mark() == mark + 1
        since = run_scope.truncated_since(str(root), mark)
        assert since(root / "c.py") is True
        assert since(root / "a.py") is False
        assert since(root / "c.txt") is False
        assert (
            run_scope.truncated_since(Path("/work/other"), mark)(Path("/work/other/c.py")) is False
        )
        assert run_scope.truncated_since(root, mark + 1)(root / "c.py") is False

    def test_capped_does_not_note_a_short_listing(self) -> None:
        root = Path("/work/repo")
        listing = (root / "a.py",)
        mark = run_scope.truncation_mark()
        assert run_scope.capped(root, self._py, 2, listing) is listing
        assert run_scope.truncation_mark() == mark
        assert run_scope.truncated_since(root, mark)(root / "c.py") is False

    def test_the_same_listing_noted_again_still_charges_a_later_mark(self) -> None:
        root = Path("/work/repo")
        listing = (root / "a.py",)
        run_scope.capped(root, self._py, 1, listing)
        mark = run_scope.truncation_mark()
        assert run_scope.truncated_since(root, mark)(root / "b.py") is False
        run_scope.capped(root, self._py, 1, listing)
        since = run_scope.truncated_since(root, mark)
        assert (since(root / "a.py"), since(root / "b.py")) == (False, True)

    def test_note_truncated_takes_any_iterable(self) -> None:
        root = Path("/work/repo")
        mark = run_scope.truncation_mark()
        run_scope.note_truncated(root, self._py, iter([root / "a.py"]))
        assert run_scope.truncation_mark() == mark + 1
        since = run_scope.truncated_since(root, mark)
        assert (since(root / "a.py"), since(root / "b.py")) == (False, True)

    def test_clear_caches_empties_the_record(self) -> None:
        root = Path("/work/repo")
        run_scope.note_truncated(root, self._py, [root / "a.py"])
        assert run_scope.truncation_mark() >= 1
        clear_caches()
        assert run_scope.truncation_mark() == 0
        assert run_scope.truncated_since(root, 0)(root / "b.py") is False

    def test_a_walk_cut_by_the_cap_is_noted(self) -> None:
        with neutral_root() as base:
            tree = base / "repo"
            for rel in ("a.py", "b.py", "c.py"):
                write(tree, rel, "x = 1\n")
            mark = run_scope.truncation_mark()
            assert scan_code_files(str(tree), max_files=2) == [tree / "a.py", tree / "b.py"]
            assert run_scope.truncated_since(tree, mark)(tree / "c.py") is True
            mark = run_scope.truncation_mark()
            scan_all_files(str(tree), max_files=2)
            assert run_scope.truncated_since(tree, mark)(tree / "c.py") is True
            mark = run_scope.truncation_mark()
            list(tree_files(tree))
            assert run_scope.truncation_mark() == mark

    def test_a_cached_cut_walk_is_noted_on_every_call(self) -> None:
        with neutral_root() as base:
            tree = base / "repo"
            for rel in ("a.py", "b.py", "c.py"):
                write(tree, rel, "x = 1\n")
            scan_code_files(str(tree), max_files=2)
            mark = run_scope.truncation_mark()
            scan_code_files(str(tree), max_files=2)
            assert run_scope.truncated_since(tree, mark)(tree / "c.py") is True


# --- no walk, memo -----------------------------------------------------------------------


def test_no_wrapper_walks_in_the_block(
    monkeypatch: pytest.MonkeyPatch, root: Path, picked: tuple[Path, ...]
) -> None:
    clear_caches()
    spy = _WalkSpy(monkeypatch)
    with run_scope.scan_only(root, picked):
        for wrapper in WRAPPERS.values():
            wrapper(root)
    assert spy.roots == []


def test_an_empty_answer_is_an_answer_and_walks_nothing(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    clear_caches()
    spy = _WalkSpy(monkeypatch)
    with run_scope.scan_only(root, [root / "z.py"]):
        assert scan_backup_files(str(root)) == []
        assert run_scope.restricted(root, "nothing", lambda _p: False) == ()
    assert spy.roots == []


def test_a_key_is_computed_once_per_block(
    monkeypatch: pytest.MonkeyPatch, root: Path, picked: tuple[Path, ...]
) -> None:
    calls: list[Path] = []
    real = file_scanner._exclusion

    def spy(path: Path, *args: Any) -> str:
        calls.append(path)
        return real(path, *args)

    monkeypatch.setattr(file_scanner, "_exclusion", spy)
    with run_scope.scan_only(root, picked):
        first = scan_code_files(str(root), PY)
        assert calls, "the first call in the block applies the per-file test"
        calls.clear()
        second = scan_code_files(str(root), PY)
        assert calls == []
        assert second == first
    with run_scope.scan_only(root, picked):
        assert scan_code_files(str(root), PY) == first
        assert calls, "a new block computes afresh"


def test_restricted_answers_per_key_and_cap(root: Path, picked: tuple[Path, ...]) -> None:
    with run_scope.scan_only(root, picked):
        every = run_scope.restricted(root, "every", lambda _p: True)
        two = run_scope.restricted(root, "every", lambda _p: True, max_files=2)
        py = run_scope.restricted(root, "py", lambda p: p.suffix == ".py")
    assert every is not None and two is not None and py is not None
    assert two == every[:2]
    assert py == tuple(p for p in every if p.suffix == ".py")
    assert set(every) == set(picked)


# --- outside the block -------------------------------------------------------------------


def test_restricted_is_none_outside_a_block_and_for_another_root(
    root: Path, picked: tuple[Path, ...]
) -> None:
    assert run_scope.restricted(root, "every", lambda _p: True) is None
    with run_scope.scan_only(root, picked):
        assert run_scope.restricted(root / "a", "every", lambda _p: True) is None
        assert run_scope.restricted(str(root), "every", lambda _p: True) is not None


def test_after_the_block_the_full_list_is_back(root: Path, picked: tuple[Path, ...]) -> None:
    full = {name: wrapper(root) for name, wrapper in WRAPPERS.items()}
    clear_caches()
    with run_scope.scan_only(root, picked):
        pass
    assert {name: wrapper(root) for name, wrapper in WRAPPERS.items()} == full


def test_another_root_is_not_filtered(root: Path, picked: tuple[Path, ...]) -> None:
    sub = root / "a"
    full = scan_code_files(str(sub))
    assert sub / "unpicked.py" in full
    clear_caches()
    with run_scope.scan_only(root, picked):
        assert scan_code_files(str(sub)) == full


def test_present_still_probes_the_tree(root: Path, picked: tuple[Path, ...]) -> None:
    assert root / ".gitignore" not in picked
    with run_scope.scan_only(root, picked):
        assert present(root, ".gitignore") is True
