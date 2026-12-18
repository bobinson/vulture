"""Feature 0108 final review (dry-8): one home for the server path of the parity
check, ``shared.testing.server_path``.

The G4 gate (``scripts/perf/check_0108_helper.py parity``) compared ``vulture
check`` with an LLM-off audit it ran and parsed by hand. ``server_rows`` runs
that audit; ``result_rows`` reads its ``result`` event, rollups left out.
"""

from __future__ import annotations

import json

import pytest

from shared import audit_runner
from shared.testing import server_path
from shared.tools import file_scanner


def _event(name: str, data: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(data)}\n\n"


ROWS = [
    {"check_id": "a", "line_start": 1},
    {"check_id": "r", "is_rollup": True},
    {"check_id": "b", "is_rollup": False},
]


def test_result_rows_reads_the_result_event_without_rollups() -> None:
    events = [_event("thinking", {"content": "x"}), _event("result", {"findings": ROWS})]
    assert server_path.result_rows(events) == [ROWS[0], ROWS[2]]


def test_result_rows_reads_only_the_first_result_event() -> None:
    events = [_event("result", {"findings": ROWS[:1]}), _event("result", {"findings": ROWS})]
    assert server_path.result_rows(iter(events)) == ROWS[:1]


def test_result_rows_without_a_result_event_is_an_error() -> None:
    with pytest.raises(LookupError, match="no result event"):
        server_path.result_rows([_event("thinking", {"content": "x"})])


def test_server_rows_runs_an_llm_off_audit_after_clearing_the_caches(monkeypatch, tmp_path) -> None:
    calls: list = []
    monkeypatch.setattr(file_scanner, "clear_caches", lambda: calls.append("clear"))

    def fake_audit(**kwargs):
        calls.append(kwargs)
        return iter([_event("result", {"findings": ROWS})])

    monkeypatch.setattr(audit_runner, "run_combined_audit", fake_audit)
    skills = {"cat": object()}
    rows = server_path.server_rows(str(tmp_path), skills, ("cat",), "run-1")
    assert rows == [ROWS[0], ROWS[2]]
    assert calls == [
        "clear",
        {
            "run_id": "run-1",
            "source_path": str(tmp_path),
            "categories": ["cat"],
            "skill_map": skills,
            "use_llm": False,
            "validate_use_llm": False,
        },
    ]
