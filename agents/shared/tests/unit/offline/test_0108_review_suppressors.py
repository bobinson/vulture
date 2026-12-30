"""0108 review: more files that can hide findings (design §4.10; F21).

- A ``--baseline`` that is a symlink is named by both spellings: the link's own
  name and its target's, each when under the root. Before, a change to the
  target, which ``baseline.load`` reads through the link, was not named.
- A ``pyvenv.cfg`` at any depth hides every file of its folder from the walk,
  and no negation brings them back, so a change set that holds one names it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.baseline_runs import document, engine, raw_file, row, run
from tests.support.gate_engines import CHANGE_NOTE, FILES_NOTE, hide_lines, the_note
from tests.unit.offline._support import commit_all, git, init_repo, write

CODE = "def a():\n    return 1\n"


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    repo = init_repo(neutral_dir / "git")
    write(repo, "app/a.py", CODE)
    commit_all(repo, "base")
    return repo


@pytest.fixture
def out(neutral_dir: Path) -> Path:
    folder = neutral_dir / "out"
    folder.mkdir()
    return folder


# --- a symlinked --baseline is named by both spellings ------------------------------------------


def _linked_baseline(repo: Path) -> Path:
    """``link.json`` -> ``data/base.json``, both committed; then the target is
    edited and staged."""
    raw_file(repo / "data/base.json", document({}))
    (repo / "link.json").symlink_to("data/base.json")
    commit_all(repo, "baseline")
    raw_file(repo / "data/base.json", document({}, tool_version="edited"))
    git(repo, "add", "data/base.json")
    return repo / "link.json"


def test_a_staged_target_of_a_linked_baseline_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    link = _linked_baseline(repo)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(link))
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == ["data/base.json"]
    assert "data/base.json" in the_note(done.err, CHANGE_NOTE)
    assert done.report["baseline"]["path"] == "link.json"


def test_a_link_outside_the_root_into_it_names_the_target(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path
) -> None:
    _linked_baseline(repo)
    outside = out / "outside.json"
    outside.symlink_to(repo / "data/base.json")
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(outside))
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == ["data/base.json"]
    assert done.report["baseline"]["path"] == str(outside)


def test_a_staged_link_itself_is_still_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    raw_file(repo / "data/base.json", document({}))
    commit_all(repo, "target")
    (repo / "link.json").symlink_to("data/base.json")
    git(repo, "add", "link.json")
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(repo / "link.json"))
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == ["link.json"]


# --- pyvenv.cfg hides its folder -----------------------------------------------------------------


@pytest.mark.parametrize("mode", ["changed", "files"])
def test_a_pyvenv_cfg_in_a_change_set_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, mode: str
) -> None:
    write(repo, "src/app.py", CODE)
    write(repo, "src/pyvenv.cfg", "home = /usr/bin\n")
    git(repo, "add", "src/app.py", "src/pyvenv.cfg")
    engine(monkeypatch, "gate", [row(10)])
    extra = ["--changed"] if mode == "changed" else [str(repo / "src/app.py"), str(repo / "src/pyvenv.cfg")]
    done = run(capsys, repo, "gate", *extra)
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == ["src/pyvenv.cfg"]
    words = CHANGE_NOTE if mode == "changed" else FILES_NOTE
    assert "src/pyvenv.cfg" in the_note(done.err, words)


def test_a_change_set_without_a_hiding_file_still_names_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "src/app.py", CODE)
    write(repo, "src/pyvenv.py", CODE)
    git(repo, "add", "src")
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed")
    assert done.report is not None, done.text
    assert "suppressors_changed" not in done.report
    assert hide_lines(done.err) == []
