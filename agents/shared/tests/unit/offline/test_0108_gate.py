"""0108 S5: the per-engine gate (design §4.8, §6, §7).

An engine may carry ``default_gate``; ``run_engine`` copies it to
``EngineRun.gate``. With no ``--exit-on`` each engine blocks at its own gate
(none: it only alerts). ``--exit-on <sev>`` applies that floor to every engine;
``--exit-on none`` applies none. ``engines[i].exit_on`` is the floor that
applied (``null`` for none) and the top-level ``exit_on`` stays the explicit
value. ``blocking_rows`` holds the 0-based positions in ``findings`` of the rows
that block, from the one function that also decides the verdict. An engine
error is exit 2 whatever the gate.

Green at RED (guard): ``test_an_explicit_floor_applies_to_every_engine``
(0110 D9: an explicit ``--exit-on`` already applies to every finding).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine
from tests.support.fake_skills import TLS_OFF, engine_block
from tests.support.gate_engines import check, error_lines, gated, reading, row
from tests.unit.offline._support import write


@pytest.fixture
def root(neutral_dir: Path) -> Path:
    root = neutral_dir / "repo"
    write(root, "app/a.py", "def a():\n    return 1\n")
    return root


# --- no --exit-on: each engine's own gate --------------------------------------


def test_a_high_finding_of_a_high_gated_engine_blocks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("high")]), gate="high")
    run = check(capsys, root, "gate")
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text
    assert run.report["blocking_rows"] == [0]


def test_the_same_finding_of_an_ungated_engine_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "alert", reading([], [row("high")]))
    run = check(capsys, root, "alert")
    assert (run.code, run.report["verdict"]) == (0, "pass"), run.text
    assert engine_block(run.report, "alert")["exit_on"] is None
    assert run.report["blocking_rows"] == []


def test_a_finding_below_the_gate_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("medium")]), gate="high")
    run = check(capsys, root, "gate")
    assert (run.code, run.report["verdict"]) == (0, "pass"), run.text
    assert engine_block(run.report, "gate")["exit_on"] == "high"
    assert run.report["blocking_rows"] == []


def test_the_engine_s_own_gate_is_its_floor_not_a_fixed_high(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("low"), row("medium", line=2)]), gate="medium")
    run = check(capsys, root, "gate")
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text
    assert engine_block(run.report, "gate")["exit_on"] == "medium"
    assert run.report["blocking_rows"] == [1]


def test_each_engine_reports_its_own_gate_and_the_top_stays_null(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([]), gate="high")
    gated(monkeypatch, "alert", reading([]))
    run = check(capsys, root, "gate,alert")
    assert run.report["exit_on"] is None
    assert [(e["type"], e["exit_on"]) for e in run.report["engines"]] == [
        ("gate", "high"),
        ("alert", None),
    ]


# --- --exit-on none ----------------------------------------------------------------


def test_exit_on_none_never_blocks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("critical")]), gate="high")
    gated(monkeypatch, "alert", reading([], [row("critical", line=2)]))
    run = check(capsys, root, "gate,alert", "--exit-on", "none")
    assert (run.code, run.report["verdict"]) == (0, "pass"), run.text
    assert run.report["exit_on"] == "none"
    assert run.report["engines"], run.text
    assert [e["exit_on"] for e in run.report["engines"]] == [None, None]
    assert run.report["blocking_rows"] == []


def test_exit_on_none_is_case_insensitive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("critical")]), gate="high")
    run = check(capsys, root, "gate", "--exit-on", "NONE")
    assert (run.code, run.report["exit_on"]) == (0, "none"), run.text


def test_an_engine_error_is_exit_2_with_exit_on_none(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], errors=["gate skill x failed: boom"]), gate="high")
    run = check(capsys, root, "gate", "--exit-on", "none")
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert run.report["exit_on"] == "none"
    assert error_lines(run.err) == ["ERROR: gate skill x failed: boom"]


def test_a_crashed_cwe_skill_is_exit_2_with_exit_on_none(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    requires_engine("cwe")
    from cwe_agent.skills import SKILL_MAP

    broken = "weak_entropy"
    assert broken in SKILL_MAP

    def boom(_root: str) -> dict:
        raise RuntimeError("skill exploded")

    monkeypatch.setitem(SKILL_MAP, broken, boom)
    write(root, "tls.py", TLS_OFF)
    run = check(capsys, root, "cwe", "--exit-on", "none")
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert run.report["exit_on"] == "none"
    assert engine_block(run.report, "cwe")["exit_on"] is None
    assert f"ERROR: cwe skill {broken} failed: RuntimeError: skill exploded" in run.err


# --- an explicit floor ---------------------------------------------------------------


@pytest.mark.parametrize("holder", ["gate", "alert"])
def test_an_explicit_floor_applies_to_every_engine(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, holder: str
) -> None:
    """Green at RED (guard): 0110 D9."""
    found = {"gate": [], "alert": []}
    found[holder] = [row("low")]
    gated(monkeypatch, "gate", reading([], found["gate"]), gate="high")
    gated(monkeypatch, "alert", reading([], found["alert"]))
    run = check(capsys, root, "gate,alert", "--exit-on", "low")
    assert (run.code, run.report["verdict"]) == (1, "blocked"), run.text
    assert run.report["exit_on"] == "low"


def test_an_explicit_floor_is_every_engine_s_exit_on(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([]), gate="high")
    gated(monkeypatch, "alert", reading([]))
    run = check(capsys, root, "gate,alert", "--exit-on", "critical")
    assert [e["exit_on"] for e in run.report["engines"]] == ["critical", "critical"]
    assert run.report["blocking_rows"] == []


def test_an_explicit_floor_below_the_gate_wins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([], [row("high"), row("medium", line=2)]), gate="high")
    run = check(capsys, root, "gate", "--exit-on", "medium")
    assert run.report["blocking_rows"] == [0, 1]
    run = check(capsys, root, "gate", "--exit-on", "critical")
    assert (run.code, run.report["verdict"]) == (0, "pass"), run.text
    assert run.report["blocking_rows"] == []


# --- blocking_rows -----------------------------------------------------------------------

GATED_ROWS = [
    row("high", line=1),  # 0: blocks under the gate
    row("high", line=2, is_rollup=True),  # dropped from findings: never a position
    row("low", line=3),  # 1: below the gate
    row("high", line=4, validation_status="likely_fp"),  # 2: never blocks
    row("bogus", line=5),  # 3: unknown severity, never blocks
    row("critical", line=6),  # 4: blocks under the gate
]
ALERT_ROWS = [row("critical", line=7)]  # 5: blocks only under an explicit floor


def _blocking_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, *extra: str
):
    gated(monkeypatch, "gate", reading([], GATED_ROWS), gate="high")
    gated(monkeypatch, "alert", reading([], ALERT_ROWS))
    run = check(capsys, root, "gate,alert", *extra)
    assert len(run.report["findings"]) == 6, run.text
    return run


def _summed_blocking(report: dict) -> int:
    return sum(engine["summary"]["blocking"] for engine in report["engines"])


def test_blocking_rows_under_the_engines_own_gates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    run = _blocking_run(monkeypatch, capsys, root)
    rows = run.report["blocking_rows"]
    assert rows == [0, 4]
    assert [run.report["findings"][i]["line_start"] for i in rows] == [1, 6]
    assert len(rows) == _summed_blocking(run.report)
    assert (run.code, run.report["verdict"]) == (1, "blocked")


def test_blocking_rows_under_an_explicit_floor(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    run = _blocking_run(monkeypatch, capsys, root, "--exit-on", "high")
    assert run.report["blocking_rows"] == [0, 4, 5]
    assert _summed_blocking(run.report) == 3


def test_blocking_rows_under_exit_on_none(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    run = _blocking_run(monkeypatch, capsys, root, "--exit-on", "none")
    assert run.report["blocking_rows"] == []
    assert _summed_blocking(run.report) == 0
    assert (run.code, run.report["verdict"]) == (0, "pass")


def test_blocking_rows_is_present_when_nothing_blocks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([]), gate="high")
    run = check(capsys, root, "gate")
    assert run.report["blocking_rows"] == []
    assert run.report["findings"] == []
