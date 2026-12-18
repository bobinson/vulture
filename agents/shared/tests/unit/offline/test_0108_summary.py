"""0108 S5: each engine's ``summary`` in ``vulture-check/1`` (design §6).

``engines[i].summary`` is ``{findings, by_severity, blocking, scanned,
outside_file_set}``, always present:

- ``by_severity`` has all five keys (``info`` .. ``critical``), zeros included;
- ``findings`` and ``by_severity`` count this engine's rows of the top-level
  ``findings`` (rollups out), so the counts sum to ``len(findings)`` and match
  each engine's slice of the concatenation in ``--types`` order;
- ``blocking`` counts this engine's rows in ``blocking_rows``;
- ``scanned`` counts the files this engine read that are in the selection;
- ``outside_file_set`` is copied from the engine's inventory, 0 without one
  (cbom has none).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.offline.verdict import SEVERITIES
from tests.support.gate_engines import engine_of, gated, reading, row
from tests.unit.offline._support import RSA_2048, run_check, write


@pytest.fixture
def root(neutral_dir: Path) -> Path:
    root = neutral_dir / "repo"
    for name in ("app/a.py", "app/b.py", "app/c.py"):
        write(root, name, "def f():\n    return 1\n")
    return root


def _run(capsys: pytest.CaptureFixture, root: Path, types: str, *extra: str):
    run = run_check(["--types", types, "--root", str(root), *extra], capsys)
    assert run.report is not None, run.text
    assert run.report["engines"], run.text
    return run


def _summary(report: dict, kind: str) -> dict:
    return engine_of(report, kind)["summary"]


def test_every_engine_has_a_summary_with_its_five_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "gate", reading([]), gate="high")
    run = _run(capsys, root, "gate")
    summary = _summary(run.report, "gate")
    assert set(summary) == {"findings", "by_severity", "blocking", "scanned", "outside_file_set"}
    assert summary["by_severity"] == dict.fromkeys(SEVERITIES, 0)
    assert summary["findings"] == summary["blocking"] == 0


def test_by_severity_counts_the_rows_and_leaves_rollups_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    rows = [
        row("high", line=1, is_rollup=True),
        row("high", line=2),
        row("low", line=3),
        row("low", line=4),
        row("info", line=5),
    ]
    gated(monkeypatch, "gate", reading([], rows), gate="high")
    run = _run(capsys, root, "gate")
    summary = _summary(run.report, "gate")
    assert summary["findings"] == 4 == len(run.report["findings"])
    assert summary["by_severity"] == {"info": 1, "low": 2, "medium": 0, "high": 1, "critical": 0}
    assert list(summary["by_severity"]) == list(SEVERITIES)


def test_findings_counts_are_each_engine_s_slice_of_the_concatenation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    first = [row("medium", line=1), row("high", line=2, is_rollup=True), row("low", line=3)]
    second = [row("critical", path="app/b.py", line=i) for i in (1, 2, 3)]
    gated(monkeypatch, "first", reading([], first), gate="high")
    gated(monkeypatch, "second", reading([], second))
    run = _run(capsys, root, "first,second")
    counts = [engine["summary"]["findings"] for engine in run.report["engines"]]
    assert counts == [2, 3]
    assert sum(counts) == len(run.report["findings"])
    head, tail = run.report["findings"][:2], run.report["findings"][2:]
    assert [f["line_start"] for f in head] == [1, 3]
    assert {f["file_path"] for f in tail} == {"app/b.py"}
    assert _summary(run.report, "second")["by_severity"]["critical"] == 3


def test_blocking_counts_the_engine_s_own_blocking_rows(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    first = [
        row("high", line=1),
        row("high", line=2, validation_status="likely_fp"),
        row("critical", line=3),
        row("medium", line=4),
    ]
    second = [row("critical", path="app/b.py", line=1)]
    gated(monkeypatch, "first", reading([], first), gate="high")
    gated(monkeypatch, "second", reading([], second))
    run = _run(capsys, root, "first,second")
    assert run.report["blocking_rows"] == [0, 2]
    assert _summary(run.report, "first")["blocking"] == 2
    assert _summary(run.report, "second")["blocking"] == 0
    run = _run(capsys, root, "first,second", "--exit-on", "medium")
    assert run.report["blocking_rows"] == [0, 2, 3, 4]
    assert _summary(run.report, "first")["blocking"] == 3
    assert _summary(run.report, "second")["blocking"] == 1


def test_scanned_is_the_engine_s_reads_in_the_selection(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "both", reading(["app/a.py", "app/b.py"]))
    gated(monkeypatch, "one", reading(["app/b.py", "app/c.py"]))
    gated(monkeypatch, "none", reading([]))
    picked = [str(root / "app/a.py"), str(root / "app/b.py")]
    run = _run(capsys, root, "both,one,none", *picked)
    assert run.report["files_selected"] == 2
    assert _summary(run.report, "both")["scanned"] == 2
    assert _summary(run.report, "one")["scanned"] == 1  # app/c.py was read, not selected
    assert _summary(run.report, "none")["scanned"] == 0


def test_outside_file_set_is_copied_from_the_inventory(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    gated(monkeypatch, "counted", reading([], inventory={"outside_file_set": 7}))
    gated(monkeypatch, "plain", reading([], inventory={"skills": 3}))
    run = _run(capsys, root, "counted,plain")
    assert _summary(run.report, "counted")["outside_file_set"] == 7
    assert _summary(run.report, "plain")["outside_file_set"] == 0


def test_cbom_has_a_summary_with_no_outside_count(
    capsys: pytest.CaptureFixture, root: Path
) -> None:
    write(root, "keys.py", RSA_2048)
    run = _run(capsys, root, "cbom")
    summary = _summary(run.report, "cbom")
    assert summary["outside_file_set"] == 0
    assert summary["findings"] == len(run.report["findings"]) > 0
    assert summary["blocking"] == 0
    assert engine_of(run.report, "cbom")["exit_on"] is None
    assert summary["scanned"] >= 1
