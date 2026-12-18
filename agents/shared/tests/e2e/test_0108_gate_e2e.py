"""0108 S5 E2E: the per-engine gate, the engine summary and the files that can
hide findings, as a user meets them (design §4.8, §4.10, §6, §7).

In process (``shared.offline.check.main``) with fake engines that carry their
own ``default_gate``, in temp git repositories:

- a CI step runs a gated and an alert-only engine together: the gated one
  blocks on its high finding, the other only reports; ``--exit-on none`` turns
  both into alerts; an explicit floor applies to both; an engine error is
  exit 2 whatever the floor; ``blocking_rows`` and each engine's ``summary``
  agree with the verdict;
- a pull request that edits a ``.gitignore`` or the root ``.vultureignore`` is
  named in one note and in ``suppressors_changed``, in each change-set mode;
- a full run whose ignore file hides everything is exit 2 while a floor
  applies, and ``no_files`` / 0 without one.

Then the launch Go makes (``BOOTSTRAP``) with the real cwe and cbom engines:
cwe blocks on its high finding with no ``--exit-on``, cbom only alerts, and
``--exit-on none`` passes. Calls ``requires_engine("cwe")``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.offline.verdict import SEVERITIES
from shared.testing.offline_engines import requires_engine
from tests.support.fake_skills import TLS_OFF, commit_all, git, git_env, init_repo, neutral_root
from tests.support.gate_engines import engine_of, error_lines, gated, hide_lines, reading, row
from tests.support.isolated_child import agent_dirs
from tests.unit.offline._support import BOOTSTRAP, RSA_2048, run_check, write

CODE = "def a():\n    return 1\n"
GATED = [
    row("high", line=1),
    row("high", line=2, is_rollup=True),
    row("medium", line=3),
    row("critical", line=4, validation_status="likely_fp"),
    row("bogus", line=5),
]
ALERT = [row("critical", path="app/b.py", line=1)]


@pytest.fixture
def repo() -> Iterator[Path]:
    with neutral_root() as base:
        root = init_repo(base / "repo")
        write(root, "app/a.py", CODE)
        write(root, "app/b.py", CODE)
        commit_all(root, "base")
        yield root


def _ci(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, *extra: str):
    """A run of ``gate`` (gated at high, reads app/a.py) and ``alert`` (no gate,
    reads app/b.py and counts 2 files outside its file set)."""
    gated(monkeypatch, "gate", reading(["app/a.py"], GATED), gate="high")
    gated(
        monkeypatch,
        "alert",
        reading(["app/b.py"], ALERT, inventory={"outside_file_set": 2}),
    )
    run = run_check(["--types", "gate,alert", "--root", str(root), *extra], capsys)
    assert run.report is not None, run.text
    return run


def test_a_gated_engine_blocks_and_an_alert_only_engine_reports(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    run = _ci(monkeypatch, capsys, repo)
    report = run.report
    assert (run.code, report["verdict"], report["exit_on"]) == (1, "blocked", None), run.text
    assert [(e["type"], e["exit_on"]) for e in report["engines"]] == [
        ("gate", "high"),
        ("alert", None),
    ]
    assert report["blocking_rows"] == [0]
    gate, alert = engine_of(report, "gate")["summary"], engine_of(report, "alert")["summary"]
    assert gate == {
        "findings": 4,
        "by_severity": {"info": 0, "low": 0, "medium": 1, "high": 1, "critical": 1},
        "blocking": 1,
        "scanned": 1,
        "outside_file_set": 0,
    }
    assert alert == {
        "findings": 1,
        "by_severity": {**dict.fromkeys(SEVERITIES, 0), "critical": 1},
        "blocking": 0,
        "scanned": 1,
        "outside_file_set": 2,
    }
    assert gate["findings"] + alert["findings"] == len(report["findings"])


def test_exit_on_none_turns_every_engine_into_an_alert(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    run = _ci(monkeypatch, capsys, repo, "--exit-on", "none")
    report = run.report
    assert (run.code, report["verdict"], report["exit_on"]) == (0, "pass", "none"), run.text
    assert [e["exit_on"] for e in report["engines"]] == [None, None]
    assert report["blocking_rows"] == []
    assert [e["summary"]["blocking"] for e in report["engines"]] == [0, 0]


def test_an_explicit_floor_applies_to_both_engines(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    run = _ci(monkeypatch, capsys, repo, "--exit-on", "medium")
    report = run.report
    assert (run.code, report["verdict"], report["exit_on"]) == (1, "blocked", "medium"), run.text
    assert [e["exit_on"] for e in report["engines"]] == ["medium", "medium"]
    assert report["blocking_rows"] == [0, 1, 4]
    assert [e["summary"]["blocking"] for e in report["engines"]] == [2, 1]


def test_an_engine_error_is_exit_2_whatever_the_floor(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    gated(monkeypatch, "gate", reading([], errors=["gate skill x failed: boom"]), gate="high")
    run = run_check(["--types", "gate", "--root", str(repo), "--exit-on", "none"], capsys)
    assert run.report is not None, run.text
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert error_lines(run.err) == ["ERROR: gate skill x failed: boom"]


# --- a pull request that edits what can hide findings ---------------------------------


def test_a_staged_gitignore_is_named_in_a_pre_commit_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/.gitignore", "*.log\n")
    write(repo, "app/.vultureignore", "tmp/\n")
    write(repo, ".vultureignore", "tmp/\n")
    write(repo, "app/c.py", CODE)
    git(repo, "add", "-A")
    run = _ci(monkeypatch, capsys, repo, "--changed")
    assert run.report["suppressors_changed"] == [".vultureignore", "app/.gitignore"]
    lines = hide_lines(run.err)
    assert len(lines) == 1, run.err
    assert lines[0].startswith("note: this change edits files that can hide findings: ")
    assert lines[0].endswith("; have them reviewed")
    assert "app/.vultureignore" not in lines[0]
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text


def test_a_pull_request_hiding_everything_is_named_against_its_base(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    git(repo, "checkout", "-q", "-b", "topic")
    write(repo, ".vultureignore", "*\n")
    write(repo, "app/c.py", CODE)
    commit_all(repo, "hide")
    run = _ci(monkeypatch, capsys, repo, "--base", "main")
    assert run.report["suppressors_changed"] == [".vultureignore"]
    lines = hide_lines(run.err)
    assert len(lines) == 1, run.err
    assert lines[0].startswith("note: this change edits files that can hide findings: ")
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text


def test_named_files_get_the_files_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, ".gitignore", "*.log\n")
    outside = write(repo.parent / "outside", ".gitignore", "*\n")
    names = [str(repo / ".gitignore"), str(repo / "app/a.py"), str(outside)]
    run = _ci(monkeypatch, capsys, repo, *names)
    assert run.report["suppressors_changed"] == [".gitignore"]
    lines = hide_lines(run.err)
    assert len(lines) == 1, run.err
    assert lines[0].startswith("note: the files checked include files that can hide findings: ")
    assert lines[0].endswith("; have changes to them reviewed")


def test_a_change_without_such_a_file_names_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, "app/c.py", CODE)
    git(repo, "add", "app/c.py")
    run = _ci(monkeypatch, capsys, repo, "--changed")
    assert "suppressors_changed" not in run.report
    assert hide_lines(run.err) == []
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text


# --- a full run that selects nothing ---------------------------------------------------------


def test_a_full_run_hidden_by_its_ignore_file_is_exit_2_while_a_floor_applies(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, ".vultureignore", "*\n")
    run = _ci(monkeypatch, capsys, repo)
    assert (run.code, run.report["verdict"], run.report["files_selected"]) == (2, "error", 0)
    lines = error_lines(run.err)
    assert len(lines) == 1, run.err
    assert ".vultureignore" in lines[0] and ".gitignore" in lines[0], lines[0]
    assert "suppressors_changed" not in run.report


def test_the_same_run_without_a_floor_is_no_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    write(repo, ".vultureignore", "*\n")
    run = _ci(monkeypatch, capsys, repo, "--exit-on", "none")
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert error_lines(run.err) == []
    gated(monkeypatch, "alert", reading([]))
    run = run_check(["--types", "alert", "--root", str(repo)], capsys)
    assert run.report is not None, run.text
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert error_lines(run.err) == []


# --- the real engines, launched as Go launches them -------------------------------------------


def _launch(repo: Path, *args: str) -> tuple[int, dict, str]:
    dirs = agent_dirs("shared", "cwe", "cbom")
    proc = subprocess.run(
        [sys.executable, "-I", "-c", BOOTSTRAP, str(len(dirs)), *dirs, *args],
        cwd=str(repo),
        env=git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    text = f"exit {proc.returncode}\nstderr:\n{proc.stderr}"
    assert proc.stdout.strip().startswith("{"), text
    return proc.returncode, json.loads(proc.stdout), text


def test_cwe_blocks_on_its_own_gate_and_cbom_only_alerts(repo: Path) -> None:
    requires_engine("cwe")
    write(repo, "app/tls.py", TLS_OFF)
    write(repo, "app/keys.py", RSA_2048)
    code, report, text = _launch(repo, "--types", "cwe,cbom")
    assert [(e["type"], e["errors"]) for e in report["engines"]] == [("cwe", []), ("cbom", [])], (
        text
    )
    assert (code, report["verdict"], report["exit_on"]) == (1, "blocked", None), text
    assert [e["exit_on"] for e in report["engines"]] == ["high", None]
    cwe, cbom = engine_of(report, "cwe")["summary"], engine_of(report, "cbom")["summary"]
    assert cbom["findings"] > 0 and cbom["blocking"] == 0, text
    assert cwe["blocking"] == len(report["blocking_rows"]) > 0, text
    assert all(i < cwe["findings"] for i in report["blocking_rows"]), text
    assert cwe["findings"] + cbom["findings"] == len(report["findings"])

    code, report, text = _launch(repo, "--types", "cwe,cbom", "--exit-on", "none")
    assert (code, report["verdict"], report["exit_on"]) == (0, "pass", "none"), text
    assert report["blocking_rows"] == []
