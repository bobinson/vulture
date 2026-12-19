"""The server path of the parity check (design §4.7): an LLM-off audit.

The G4 gate (``scripts/perf/check_0108_helper.py parity``) compares ``vulture
check`` with these rows through ``shared.testing.parity``. The frozen parity
tests keep their own copies; a new caller uses this one.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping
from typing import Any

from shared.offline.verdict import is_rollup_parent


def _result_data(event: str) -> dict[str, Any] | None:
    """The payload of one raw SSE ``event`` when it is the ``result`` event."""
    lines = event.split("\n")
    if "event: result" not in lines:
        return None
    return json.loads(next(ln for ln in lines if ln.startswith("data:"))[5:])


def result_rows(events: Iterable[str]) -> list[dict[str, Any]]:
    """The findings of the first ``result`` event, the validate stage's rollup
    parents left out (a skill's own summary row stays: it is a finding)."""
    data = next(filter(None, map(_result_data, events)), None)
    if data is None:
        raise LookupError("the server path gave no result event")
    return [row for row in data["findings"] if not is_rollup_parent(row)]


def server_rows(
    root: str, skill_map: Mapping[str, Any], categories: Collection[str], run_id: str
) -> list[dict[str, Any]]:
    """The findings of an LLM-off audit of ``root`` (fresh caches), rollups out."""
    from shared import audit_runner
    from shared.tools import file_scanner

    file_scanner.clear_caches()
    events = audit_runner.run_combined_audit(
        run_id=run_id,
        source_path=root,
        categories=list(categories),
        skill_map=skill_map,
        use_llm=False,
        validate_use_llm=False,
    )
    return result_rows(events)
