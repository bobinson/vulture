"""0108 S3: staged files with unstaged changes (design §4.11, O4).

A ``--changed`` run that keeps at least one staged file makes one more git
call, the staged diff without ``--cached``. The kept staged files it names go
to ``Selection.unstaged`` (root-relative, sorted), to the JSON as
``selection.unstaged`` (only when not empty) and to one stderr note:
``note: 2 staged files also have unstaged changes; their working-tree copies
were checked, not the staged ones: app/a.py, app/b.py`` (at most 10 names,
then ``and N more``). Nothing else changes: no ``not_scanned`` entry, the same
verdict and exit code. A failed git call is exit 2.

Green at RED (guard): no edit after staging, a change that is not staged, an
untracked file, a staged file deleted from the working tree, files mode and
``--base`` give no key and no note; with nothing staged the unstaged diff is
never run.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.offline import selection as selection_module
from shared.offline.selection import GitError
from tests.unit.offline._support import (
    FakeEngine,
    commit_all,
    git,
    init_repo,
    install_engine,
    result,
    run_check,
    write,
)


def _changed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, *extra: str
):
    install_engine(monkeypatch, "fake", FakeEngine(result()))
    run = run_check(["--types", "fake", *extra, "--root", str(repo)], capsys)
    return run


def _notes(err: str) -> list[str]:
    return [line for line in err.splitlines() if "also ha" in line and "unstaged" in line]


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    repo = init_repo(neutral_dir / "repo")
    write(repo, "app/base.py", "def base():\n    return 0\n")
    commit_all(repo, "base")
    return repo


def test_a_staged_file_edited_again_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/x.py", "def x():\n    return 1\n")
    git(repo, "add", "app/x.py")
    before = _changed(monkeypatch, capsys, repo, "--changed")
    assert before.report is not None, before.text
    write(repo, "app/x.py", "def x():\n    return 2\n")
    after = _changed(monkeypatch, capsys, repo, "--changed")
    assert after.report is not None, after.text
    assert after.report["selection"]["unstaged"] == ["app/x.py"]
    lines = _notes(after.err)
    assert len(lines) == 1, after.err
    assert lines[0].startswith("note: 1 staged file also has unstaged changes")
    assert lines[0].endswith("app/x.py")
    assert (after.code, after.report["verdict"]) == (before.code, before.report["verdict"])
    assert after.report["not_scanned"] == before.report["not_scanned"] == []


def test_twelve_files_are_listed_and_ten_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    names = [f"app/f{i:02d}.py" for i in range(12)]
    for name in names:
        write(repo, name, "x = 1\n")
    git(repo, "add", *names)
    for name in names:
        write(repo, name, "x = 2\n")
    run = _changed(monkeypatch, capsys, repo, "--changed")
    assert run.report is not None, run.text
    assert run.report["selection"]["unstaged"] == names
    lines = _notes(run.err)
    assert len(lines) == 1, run.err
    assert lines[0].startswith("note: 12 staged files also have unstaged changes")
    assert all(name in lines[0] for name in names[:10])
    assert not any(name in lines[0] for name in names[10:])
    assert lines[0].endswith("and 2 more")


def test_a_failed_unstaged_diff_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/x.py", "def x():\n    return 1\n")
    git(repo, "add", "app/x.py")
    real = selection_module.git
    calls: list[tuple[str, ...]] = []

    def failing(cwd: Path, *args: str) -> bytes:
        calls.append(args)
        if args and args[0] == "diff" and "--cached" not in args:
            raise GitError("unstaged diff refused")
        return real(cwd, *args)

    monkeypatch.setattr(selection_module, "git", failing)
    run = _changed(monkeypatch, capsys, repo, "--changed")
    assert any(a[0] == "diff" and "--cached" not in a for a in calls), (
        "the unstaged diff was never run"
    )
    assert run.code == 2, run.text


# --- green at RED (guard) ----------------------------------------------------------


def test_no_edit_after_staging_gives_no_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/x.py", "def x():\n    return 1\n")
    git(repo, "add", "app/x.py")
    run = _changed(monkeypatch, capsys, repo, "--changed")
    assert run.report is not None, run.text
    assert "unstaged" not in run.report["selection"]
    assert _notes(run.err) == []


def test_unstaged_untracked_and_deleted_files_give_no_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/y.py", "def y():\n    return 1\n")
    write(repo, "app/gone.py", "def gone():\n    return 1\n")
    git(repo, "add", "app/y.py", "app/gone.py")
    (repo / "app" / "gone.py").unlink()
    write(repo, "app/base.py", "def base():\n    return 9\n")
    write(repo, "app/new.py", "def new():\n    return 1\n")
    run = _changed(monkeypatch, capsys, repo, "--changed")
    assert run.report is not None, run.text
    assert run.report["files_selected"] == 1
    assert "unstaged" not in run.report["selection"]
    assert _notes(run.err) == []


@pytest.mark.parametrize("mode", ["files", "base"])
def test_files_and_base_modes_give_no_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, mode: str
) -> None:
    git(repo, "checkout", "-q", "-b", "topic")
    write(repo, "app/x.py", "def x():\n    return 1\n")
    commit_all(repo, "x")
    write(repo, "app/x.py", "def x():\n    return 2\n")
    git(repo, "add", "app/x.py")
    write(repo, "app/x.py", "def x():\n    return 3\n")
    extra = (str(repo / "app" / "x.py"),) if mode == "files" else ("--base", "main")
    run = _changed(monkeypatch, capsys, repo, *extra)
    assert run.report is not None, run.text
    assert run.report["files_selected"] == 1
    assert "unstaged" not in run.report["selection"]
    assert _notes(run.err) == []


def test_nothing_staged_runs_no_unstaged_diff(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/base.py", "def base():\n    return 9\n")
    real = selection_module.git
    calls: list[tuple[str, ...]] = []

    def spy(cwd: Path, *args: str) -> bytes:
        calls.append(args)
        return real(cwd, *args)

    monkeypatch.setattr(selection_module, "git", spy)
    run = _changed(monkeypatch, capsys, repo, "--changed")
    assert run.report is not None, run.text
    assert run.report["verdict"] == "no_files"
    assert any(a[0] == "diff" and "--cached" in a for a in calls)
    assert not any(a[0] == "diff" and "--cached" not in a for a in calls)
    assert "unstaged" not in run.report["selection"]
