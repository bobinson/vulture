"""0108 S3: the "outside its file set" note (design §4.8 ``_notes``).

An engine whose inventory counts selected files outside its file set gets one
stderr line, ``<type>: <n> selected files are outside its file set``. A count
of 0 (or none, as cbom's inventory has) prints nothing. The line is a count,
never "not scanned" or "partly scanned": those words are for files that are
listed (green at RED, guard: the two cases without a count).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.offline._support import FakeEngine, install_engine, result, run_check, write


def _run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, inventory: dict
):
    write(root, "app.py", "def f():\n    return 1\n")
    install_engine(monkeypatch, "fake", FakeEngine(result(inventory=inventory)))
    run = run_check(["--types", "fake", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    return run


def _outside_lines(err: str) -> list[str]:
    return [line for line in err.splitlines() if "outside its file set" in line]


def test_a_count_gives_exactly_one_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    run = _run(monkeypatch, capsys, neutral_dir / "repo", {"outside_file_set": 500})
    assert _outside_lines(run.err) == ["fake: 500 selected files are outside its file set"]
    assert "not scanned" not in run.err and "partly scanned" not in run.err
    assert run.code == 0


def test_a_zero_count_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    run = _run(monkeypatch, capsys, neutral_dir / "repo", {"outside_file_set": 0})
    assert _outside_lines(run.err) == []
    assert "not scanned" not in run.err and "partly scanned" not in run.err


def test_no_count_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    run = _run(monkeypatch, capsys, neutral_dir / "repo", {"pqc_readiness": {}})
    assert _outside_lines(run.err) == []
    assert "not scanned" not in run.err and "partly scanned" not in run.err
