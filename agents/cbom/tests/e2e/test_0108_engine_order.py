"""0108 S1 E2E (design §4.5): CBOM sees an unreadable folder whatever ran before it.

A folder the walk could not list can hold the keys that matter, so CBOM's
readiness is ``partial`` (feature 0110). The offline engine read those folders
from the scanner's global record (``unreadable_dirs()``), which any
``clear_caches()`` empties. So an engine that ran before CBOM and cleared the
caches (the L2 defect) turned the run ``complete``. The rules:

- CBOM takes the unreadable folders from the selection
  (``selection.not_scanned`` entries with reason ``unreadable``), never from
  the global record, so the engine order cannot change its status.
- A selection entry with any other reason (``ignored``, ``deleted``,
  ``outside_root``) is a file, not a folder: it does not make CBOM ``partial``
  (guard, green at RED).

The ``chmod 000`` case skips as root, which lists every folder (as the 0110
tests do); the case with a made-up entry needs no ``chmod`` and runs everywhere.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from _agent_events import RSA_SOURCE

from shared.offline import engines
from shared.offline.engines import EngineResult, run_engine
from shared.offline.selection import Selection, select
from shared.tools.file_scanner import clear_caches

SCHEMA = "vulture-check/1"
LOCKED = "backup/pgbackrest"


class _ClearingEngine:
    """An engine that clears the scan caches (the L2 defect) and finds nothing."""

    def __init__(self) -> None:
        self.runs = 0

    def run(self, _selection: Selection) -> EngineResult:
        self.runs += 1
        clear_caches()
        return EngineResult([], {}, {}, [], [])


CLEARS = _ClearingEngine()


@pytest.fixture
def clearing_engine(monkeypatch: pytest.MonkeyPatch) -> Iterator[_ClearingEngine]:
    """``clears`` registered beside the real ``cbom`` engine."""
    monkeypatch.setitem(engines.ENGINES, "clears", f"{__name__}:CLEARS")
    CLEARS.runs = 0
    clear_caches()
    yield CLEARS
    clear_caches()


def _tree(base: Path) -> Path:
    root = base / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "keys.py").write_text(RSA_SOURCE)
    return root


def _status(inventory: dict) -> str:
    return inventory["pqc_readiness"]["status"]


def _cbom_block(report: dict) -> dict:
    blocks = [e for e in report["engines"] if e["type"] == "cbom"]
    assert len(blocks) == 1, report["engines"]
    return blocks[0]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")
def test_a_clearing_engine_before_cbom_keeps_it_partial(
    neutral_dir: Path,
    clearing_engine: _ClearingEngine,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from shared.offline.check import main

    root = _tree(neutral_dir)
    locked = root / LOCKED
    locked.mkdir(parents=True)
    (locked / "old.pem").write_text("x")
    locked.chmod(0)
    capsys.readouterr()
    try:
        code = main(["--types", "clears,cbom", "--root", str(root)])
    finally:
        locked.chmod(0o755)
    out, err = capsys.readouterr()
    assert code == 0, err
    report = json.loads(out)
    assert report["schema"] == SCHEMA
    assert clearing_engine.runs == 1
    assert [e["type"] for e in report["engines"]] == ["clears", "cbom"]
    assert {"path": LOCKED, "reason": "unreadable"} in report["not_scanned"]
    assert _status(_cbom_block(report)["inventory"]) == "partial"


def test_cbom_reads_unreadable_folders_from_the_selection(
    neutral_dir: Path,
    clearing_engine: _ClearingEngine,
) -> None:
    root = _tree(neutral_dir)
    selection = select(root, "full")
    assert selection.not_scanned == ()
    made_up = replace(selection, not_scanned=({"path": LOCKED, "reason": "unreadable"},))
    run_engine("clears", made_up)
    run = run_engine("cbom", made_up)
    assert clearing_engine.runs == 1
    assert run.result.errors == []
    assert _status(run.result.inventory) == "partial"
    assert run.result.inventory["score"] == 0
    assert LOCKED in {e["path"] for e in run.result.not_scanned}


def test_selection_entries_of_files_do_not_make_cbom_partial(
    neutral_dir: Path,
    clearing_engine: _ClearingEngine,
) -> None:
    """Guard, green at RED: only an ``unreadable`` entry names a folder."""
    root = _tree(neutral_dir)
    entries = tuple(
        {"path": f"gone/{reason}.py", "reason": reason}
        for reason in ("ignored", "deleted", "outside_root")
    )
    selection = replace(select(root, "full"), not_scanned=entries)
    run_engine("clears", selection)
    run = run_engine("cbom", selection)
    assert run.result.errors == []
    assert _status(run.result.inventory) == "complete"
