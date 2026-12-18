"""0108 S3: the ``partial`` status and a crashed skill (design §4.2 step 9, §4.8; P16, F3).

- An engine whose inventory says ``partial`` and that has no error gets
  ``engines[].status == "partial"``; the exit code stays the verdict's.
- cbom's inventory has no ``partial`` key, so its status is unchanged (green at
  RED, guard).
- A real ``--types cwe`` run with one skill patched to raise: exit 2, verdict
  ``error``, ``ERROR: cwe skill <name> failed`` on stderr, and the other
  skills' findings still in the report.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine
from tests.unit.offline._support import (
    RSA_2048,
    FakeEngine,
    finding,
    install_engine,
    result,
    run_check,
    write,
)

TLS_OFF = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"


def _engine(report: dict, kind: str) -> dict:
    found = [e for e in report["engines"] if e["type"] == kind]
    assert len(found) == 1, report["engines"]
    return found[0]


def test_partial_without_errors_is_the_partial_status(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "app.py", "def f():\n    return 1\n")
    install_engine(monkeypatch, "fake", FakeEngine(result(inventory={"partial": True})))
    run = run_check(["--types", "fake", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert _engine(run.report, "fake")["status"] == "partial"
    assert (run.code, run.report["verdict"]) == (0, "pass")


def test_partial_keeps_the_verdicts_exit_code(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "app/a.py", "def f():\n    return 1\n")
    install_engine(
        monkeypatch,
        "fake",
        FakeEngine(result([finding("high")], inventory={"partial": True})),
    )
    run = run_check(["--types", "fake", "--exit-on", "high", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert _engine(run.report, "fake")["status"] == "partial"
    assert (run.code, run.report["verdict"]) == (1, "blocked")


def test_errors_win_over_partial(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "app.py", "def f():\n    return 1\n")
    install_engine(
        monkeypatch,
        "fake",
        FakeEngine(result(inventory={"partial": True}, errors=["fake skill x failed: boom"])),
    )
    run = run_check(["--types", "fake", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert _engine(run.report, "fake")["status"] == "failed"
    assert run.code == 2


def test_cbom_status_is_unchanged(capsys: pytest.CaptureFixture, neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    write(root, "keys.py", RSA_2048)
    run = run_check(["--types", "cbom", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "cbom")
    assert "partial" not in engine["inventory"]
    assert engine["status"] == "complete"


def test_a_crashed_cwe_skill_is_exit_2_with_the_other_findings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    requires_engine("cwe")
    from cwe_agent.skills import SKILL_MAP

    broken = "weak_entropy"
    assert broken in SKILL_MAP

    def boom(_root: str) -> dict:
        raise RuntimeError("skill exploded")

    monkeypatch.setitem(SKILL_MAP, broken, boom)
    root = neutral_dir / "repo"
    write(root, "tls.py", TLS_OFF)
    run = run_check(["--types", "cwe", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert f"ERROR: cwe skill {broken} failed: RuntimeError: skill exploded" in run.err
    engine = _engine(run.report, "cwe")
    assert engine["status"] == "failed"
    assert engine["inventory"]["per_skill"][broken]["status"] == "failed"
    severities = [f["severity"] for f in run.report["findings"] if f["file_path"] == "tls.py"]
    assert "high" in severities, run.text
