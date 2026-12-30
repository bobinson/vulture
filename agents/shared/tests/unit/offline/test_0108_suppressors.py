"""0108 S5: files that can hide findings, and a full run that selects nothing
(design §4.10, §6, §7; F13, F21, F22).

Change-set runs (``--changed``, ``--base``, file names) look at the selected
files and at the dropped candidates under the root. When they hold the root
``.vultureignore`` or a ``.gitignore`` at any depth, one stderr note names them
and the report gains ``suppressors_changed`` (sorted, root-relative). The note
reads ``note: this change edits files that can hide findings: ...; have them
reviewed`` for ``--changed`` and ``--base``, and ``note: the files checked
include files that can hide findings: ...; have changes to them reviewed`` for
file names. A nested ``.vultureignore`` is not named (the scanner reads only
the root one), nor is a staged deletion (git lists none). The exit code stays
the verdict's.

A full run that selects no file while a floor applies to an engine is verdict
``error``, exit 2, with one ``ERROR:`` line naming ``.vultureignore`` and
``.gitignore``. Without a floor it stays ``no_files`` / 0, and so does a
change-set run with nothing selected.

Green at RED (guard): ``test_a_full_run_names_nothing``,
``test_a_change_set_without_such_a_file_names_nothing``,
``test_an_ungated_engine_alone_selecting_nothing_is_no_files``,
``test_nothing_staged_with_a_gated_engine_is_no_files``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.gate_engines import (
    CHANGE_NOTE,
    FILES_NOTE,
    check,
    error_lines,
    gated,
    hide_lines,
    reading,
    row,
    the_note,
)
from tests.unit.offline._support import commit_all, git, init_repo, not_scanned_reasons, write

CODE = "def a():\n    return 1\n"


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    repo = init_repo(neutral_dir / "repo")
    write(repo, "app/base.py", CODE)
    commit_all(repo, "base")
    return repo


def _check(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, *extra: str):
    """One run of a ``high``-gated fake engine with a high finding."""
    gated(monkeypatch, "gate", reading([], [row("high")]), gate="high")
    return check(capsys, repo, "gate", *extra)


def _stage(repo: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        write(repo, name, text)
    git(repo, "add", *files)


# --- the note and the key ------------------------------------------------------------


def test_a_staged_nested_gitignore_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    _stage(repo, {"src/.gitignore": "*.log\n", "src/a.py": CODE})
    run = _check(monkeypatch, capsys, repo, "--changed")
    assert run.report["suppressors_changed"] == ["src/.gitignore"]
    line = the_note(run.err, CHANGE_NOTE)
    assert "src/.gitignore" in line
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text


def test_a_root_vultureignore_hiding_everything_is_still_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    _stage(repo, {".vultureignore": "*\n", "src/a.py": CODE})
    run = _check(monkeypatch, capsys, repo, "--changed")
    reasons = not_scanned_reasons(run.report, repo)
    assert reasons.get(".vultureignore") == "ignored", run.report["not_scanned"]
    assert run.report["suppressors_changed"] == [".vultureignore"]
    assert ".vultureignore" in the_note(run.err, CHANGE_NOTE)
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text


def test_a_nested_gitignore_hiding_itself_is_still_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "src/.gitignore", "*\n")
    write(repo, "src/a.py", CODE)
    git(repo, "add", "-f", "src/.gitignore", "src/a.py")
    run = _check(monkeypatch, capsys, repo, "--changed")
    reasons = not_scanned_reasons(run.report, repo)
    assert reasons.get("src/.gitignore") == "ignored", run.report["not_scanned"]
    assert run.report["suppressors_changed"] == ["src/.gitignore"]
    assert "src/.gitignore" in the_note(run.err, CHANGE_NOTE)
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text


def test_several_are_named_sorted_and_a_nested_vultureignore_is_not(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    _stage(
        repo,
        {
            "src/.gitignore": "*.log\n",
            ".vultureignore": "tmp/\n",
            ".gitignore": "*.tmp\n",
            "src/.vultureignore": "tmp/\n",
            "src/a.py": CODE,
        },
    )
    run = _check(monkeypatch, capsys, repo, "--changed")
    assert run.report["suppressors_changed"] == [".gitignore", ".vultureignore", "src/.gitignore"]
    line = the_note(run.err, CHANGE_NOTE)
    assert "src/.vultureignore" not in line
    assert all(name in line for name in (".gitignore", ".vultureignore", "src/.gitignore"))


def test_a_staged_deletion_of_the_root_vultureignore_is_not_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, ".vultureignore", "tmp/\n")
    commit_all(repo, "ignore file")
    git(repo, "rm", "-q", ".vultureignore")
    _stage(repo, {"src/.gitignore": "*.log\n"})
    run = _check(monkeypatch, capsys, repo, "--changed")
    assert run.report["suppressors_changed"] == ["src/.gitignore"]
    assert ".vultureignore" not in the_note(run.err, CHANGE_NOTE)


def test_base_mode_names_them_with_the_change_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    git(repo, "checkout", "-q", "-b", "topic")
    write(repo, "src/.gitignore", "*.log\n")
    write(repo, "src/a.py", CODE)
    commit_all(repo, "topic")
    run = _check(monkeypatch, capsys, repo, "--base", "main")
    assert run.report["suppressors_changed"] == ["src/.gitignore"]
    assert "src/.gitignore" in the_note(run.err, CHANGE_NOTE)
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text


def test_files_mode_names_them_with_its_own_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    for name, text in {"src/.gitignore": "*.log\n", "src/a.py": CODE}.items():
        write(repo, name, text)
    outside = write(repo.parent / "outside", ".gitignore", "*\n")
    names = [str(repo / "src/.gitignore"), str(repo / "src/a.py"), str(outside)]
    run = _check(monkeypatch, capsys, repo, *names)
    reasons = not_scanned_reasons(run.report, repo)
    assert reasons.get(outside.resolve().as_posix()) == "outside_root", run.report["not_scanned"]
    assert run.report["suppressors_changed"] == ["src/.gitignore"]  # not the one outside the root
    line = the_note(run.err, FILES_NOTE)
    assert "src/.gitignore" in line
    assert str(outside) not in line
    assert CHANGE_NOTE[0] not in run.err
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text


def test_files_mode_names_a_root_vultureignore_it_drops(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, ".vultureignore", "*\n")
    write(repo, "src/.vultureignore", "tmp/\n")
    names = [str(repo / ".vultureignore"), str(repo / "src/.vultureignore")]
    run = _check(monkeypatch, capsys, repo, *names)
    assert run.report["suppressors_changed"] == [".vultureignore"]
    assert "src/.vultureignore" not in the_note(run.err, FILES_NOTE)
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text


def test_a_full_run_names_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    """Green at RED (guard)."""
    write(repo, ".gitignore", "*.log\n")
    write(repo, ".vultureignore", "tmp/\n")
    run = _check(monkeypatch, capsys, repo)
    assert run.report["selection"]["mode"] == "full"
    assert "suppressors_changed" not in run.report
    assert hide_lines(run.err) == []


def test_a_change_set_without_such_a_file_names_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    """Green at RED (guard)."""
    _stage(repo, {"src/a.py": CODE, "src/gitignore.py": CODE})
    run = _check(monkeypatch, capsys, repo, "--changed")
    assert run.report["files_selected"] == 2
    assert "suppressors_changed" not in run.report
    assert hide_lines(run.err) == []


# --- a full run that selects no file ------------------------------------------------------


def _hide_all(root: Path, ignore_file: str = ".vultureignore") -> None:
    write(root, ignore_file, "*\n")
    write(root, "app/a.py", CODE)


def _floor_error(run) -> None:
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    lines = error_lines(run.err)
    assert len(lines) == 1, run.err
    assert ".vultureignore" in lines[0] and ".gitignore" in lines[0], lines[0]


@pytest.mark.parametrize("ignore_file", [".vultureignore", ".gitignore"])
def test_a_gated_full_run_that_selects_nothing_is_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    neutral_dir: Path,
    ignore_file: str,
) -> None:
    root = neutral_dir / "tree"
    _hide_all(root, ignore_file)
    run = _check(monkeypatch, capsys, root)
    assert run.report["files_selected"] == 0
    _floor_error(run)


def test_an_empty_tree_with_a_gated_engine_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "empty"
    root.mkdir()
    _floor_error(_check(monkeypatch, capsys, root))


def test_an_explicit_floor_on_an_ungated_engine_selecting_nothing_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "tree"
    _hide_all(root)
    gated(monkeypatch, "alert", reading([]))
    _floor_error(check(capsys, root, "alert", "--exit-on", "critical"))


def test_exit_on_none_selecting_nothing_is_no_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "tree"
    _hide_all(root)
    run = _check(monkeypatch, capsys, root, "--exit-on", "none")
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert error_lines(run.err) == []


def test_an_ungated_engine_alone_selecting_nothing_is_no_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    """Green at RED (guard): the frozen ``test_selection.py`` empty-tree case."""
    root = neutral_dir / "tree"
    _hide_all(root)
    gated(monkeypatch, "alert", reading([]))
    run = check(capsys, root, "alert")
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert error_lines(run.err) == []


def test_nothing_staged_with_a_gated_engine_is_no_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    """Green at RED (guard): F13."""
    run = _check(monkeypatch, capsys, repo, "--changed")
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert error_lines(run.err) == []
