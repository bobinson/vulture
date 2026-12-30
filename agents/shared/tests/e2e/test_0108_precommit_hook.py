"""0108 S9 E2E: the shipped pre-commit hook (design §11, §4.8, §4.10, P23).

``.pre-commit-hooks.yaml`` at the repository root ships one hook,
``vulture-check``: ``entry: vulture check``, ``args: [--types, cwe,
--exit-on, high, --]``, ``pass_filenames: true``, ``require_serial: true``,
``stages: [pre-commit]``. pre-commit runs ``entry + args + file names`` in the
repository root, so ``vulture check`` runs in files mode (no ``--changed``):

- ``pre-commit run --all-files`` passes every tracked file (``git ls-files``):
  a committed high finding blocks, where the pre-P23 shape (``--changed``, no
  names) checked nothing and passed (``no_files``, exit 0);
- a commit passes the staged files (``git diff --staged --name-only
  --diff-filter=ACMRTUXB``): only those are checked;
- a tracked file named like a flag (``--types=cbom``, ``--exit-on=critical``,
  ``--changed``, ``-x.py``) stays a file name, because the hook's ``--`` is
  last (§4.8 ``_parse``): it never changes the types, the gate or the mode.

The launch is the one Go makes (``tests.unit.offline._support.BOOTSTRAP``,
``sys.path`` = shared, cwe, cbom) with the hook's ``args`` read from the
shipped file, in the temp repository's root. Go forwards its files after its
own ``--`` (``childArgs``), so the child sees the hook's ``args`` followed by
the names. Each real-engine test calls ``requires_engine("cwe")``.

One test runs the same argv in process (``check.main``) with a fake engine
registered as ``cwe`` (gate high), so the e2e suite measures the parse path
it drives.

Green at RED (guard): the pre-P23 shape's ``no_files`` / exit 0, which runs
first in its test.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from shared.testing.offline_engines import requires_engine
from tests.support.fake_skills import TLS_OFF, commit_all, git, git_env, init_repo, neutral_root
from tests.support.gate_engines import gated, reading, row
from tests.support.isolated_child import agent_dirs
from tests.unit.offline._support import AGENTS_DIR, BOOTSTRAP, run_check, write

HOOK_FILE = AGENTS_DIR.parent / ".pre-commit-hooks.yaml"
HOOK_ARGS = ["--types", "cwe", "--exit-on", "high", "--"]
OLD_SHAPE = ["--types", "cwe", "--exit-on", "high", "--changed"]  # the hook before P23
FLAG_NAMES = ["--types=cbom", "--exit-on=critical", "--changed", "-x.py"]
STAGED = ["diff", "--staged", "--name-only", "-z", "--diff-filter=ACMRTUXB"]  # pre-commit's list
FILTERS = {"files", "exclude", "types", "types_or", "exclude_types"}  # each drops tracked files


def _hook() -> dict[str, Any]:
    """The one hook of the shipped ``.pre-commit-hooks.yaml``."""
    assert HOOK_FILE.is_file(), f"{HOOK_FILE.name} is not at the repository root"
    hooks = yaml.safe_load(HOOK_FILE.read_text(encoding="utf-8"))
    assert isinstance(hooks, list) and len(hooks) == 1, hooks
    return hooks[0]


def _names(repo: Path, *git_args: str) -> list[str]:
    """The NUL-separated names a git listing prints, in its order."""
    return [name for name in git(repo, *git_args).split("\0") if name]


def _launch(repo: Path, argv: list[str]) -> tuple[int, dict, str]:
    """``vulture check <argv>`` as Go launches it, in ``repo`` (the hook's cwd)."""
    dirs = agent_dirs("shared", "cwe", "cbom")
    proc = subprocess.run(
        [sys.executable, "-I", "-c", BOOTSTRAP, str(len(dirs)), *dirs, *argv],
        cwd=str(repo),
        env=git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    text = f"argv {argv}\nexit {proc.returncode}\nstderr:\n{proc.stderr}"
    assert proc.stdout.strip().startswith("{"), text
    return proc.returncode, json.loads(proc.stdout), text


def _run_hook(repo: Path, names: list[str]) -> tuple[int, dict, str]:
    """pre-commit's call: the hook's ``args``, then the file names."""
    assert names, "pre-commit skips a hook with no file"
    return _launch(repo, [*_hook()["args"], *names])


@pytest.fixture
def repo() -> Iterator[Path]:
    """A repository with one committed high cwe finding and nothing staged."""
    with neutral_root() as base:
        root = init_repo(base / "repo")
        write(root, "app/a.py", TLS_OFF)
        commit_all(root, "base")
        yield root


def test_the_shipped_hook_checks_the_files_it_is_given() -> None:
    hook = _hook()
    assert hook["id"] == "vulture-check"
    assert hook["name"] == "vulture check"
    assert hook["entry"] == "vulture check"
    assert hook["args"] == HOOK_ARGS
    assert hook["pass_filenames"] is True
    assert hook["require_serial"] is True
    assert hook["stages"] == ["pre-commit"]
    assert "--changed" not in hook["entry"].split()
    assert "--changed" not in hook["args"]
    assert hook["args"][-1] == "--", "-- must stay last, so no file name is read as a flag"
    # every tracked file under --all-files, none run with no file, notes hidden
    # on a pass unless the user asks (§11, §4.10)
    assert not FILTERS & hook.keys(), hook
    assert not hook.get("always_run", False), hook
    assert "verbose" not in hook, hook
    # system, or its newer name unsupported with the release that knows it (§11)
    assert hook["language"] in ("system", "unsupported")
    if hook["language"] == "unsupported":
        assert hook.get("minimum_pre_commit_version"), hook


def test_all_files_checks_every_tracked_file(repo: Path) -> None:
    requires_engine("cwe")
    assert _names(repo, *STAGED) == []
    code, report, text = _launch(repo, OLD_SHAPE)
    assert (code, report["verdict"]) == (0, "no_files"), text

    code, report, text = _run_hook(repo, _names(repo, "ls-files", "-z"))
    assert [(e["type"], e["errors"]) for e in report["engines"]] == [("cwe", [])], text
    assert report["selection"]["mode"] == "files", text
    assert (code, report["verdict"]) == (1, "blocked"), text
    assert "app/a.py" in report["scanned"], text
    assert {f["file_path"] for f in report["findings"]} == {"app/a.py"}, text


def test_a_commit_checks_only_the_staged_file(repo: Path) -> None:
    requires_engine("cwe")
    for name in ("app/b.py", "app/c.py", "app/d.py"):
        write(repo, name, TLS_OFF)
    git(repo, "add", "app/c.py")
    staged = _names(repo, *STAGED)
    assert staged == ["app/c.py"]
    code, report, text = _run_hook(repo, staged)
    assert report["selection"]["mode"] == "files", text
    assert report["files_selected"] == 1, text
    assert report["scanned"] == ["app/c.py"], text
    assert (code, report["verdict"]) == (1, "blocked"), text
    assert {f["file_path"] for f in report["findings"]} == {"app/c.py"}, text


def test_tracked_names_that_look_like_flags_stay_files(repo: Path) -> None:
    requires_engine("cwe")
    for name in FLAG_NAMES:
        write(repo, name, "")
    commit_all(repo, "names")
    names = _names(repo, "ls-files", "-z")
    assert set(FLAG_NAMES) <= set(names), names
    code, report, text = _run_hook(repo, names)
    assert [e["type"] for e in report["engines"]] == ["cwe"], text
    assert report["exit_on"] == "high", text
    assert report["selection"]["mode"] == "files", text
    assert report["files_selected"] == len(names), text
    assert (code, report["verdict"]) == (1, "blocked"), text
    assert "app/a.py" in report["scanned"], text


def test_the_hook_argv_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    """The same argv through ``check.main`` in process: the e2e suite measures
    the parse path. A fake engine stands in for cwe (gate high, one high row
    in app/a.py), so no real engine runs here."""
    for name in FLAG_NAMES:
        write(repo, name, "")
    commit_all(repo, "names")
    gated(monkeypatch, "cwe", reading(["app/a.py"], [row("high")]), gate="high")
    monkeypatch.chdir(repo)

    old = run_check(OLD_SHAPE, capsys)
    assert old.report is not None, old.text
    assert (old.code, old.report["verdict"]) == (0, "no_files"), old.text

    names = _names(repo, "ls-files", "-z")
    run = run_check([*_hook()["args"], *names], capsys)
    assert run.report is not None, run.text
    report = run.report
    assert [e["type"] for e in report["engines"]] == ["cwe"], run.text
    assert report["exit_on"] == "high", run.text
    assert report["selection"]["mode"] == "files", run.text
    assert report["files_selected"] == len(names), run.text
    assert (run.code, report["verdict"]) == (1, "blocked"), run.text
    assert "app/a.py" in report["scanned"], run.text
