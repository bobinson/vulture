"""Feature 0110: a run with no source path is refused, never scanned.

Found by a live CBOM scan: the backend dispatched an audit with an empty path, the agent
scanned its own working directory, and the run was stored as `completed` with a full
score. `run_combined_audit` is the path every tree-reading agent takes (discover and prove,
which work from a URL, do not use it), so it refuses an empty or blank path: it reads no
file, runs no skill, says why on one `ERROR:` line (the backend marks the agent failed on
that prefix) and ends the run `failed`, with no `result`.
"""

from __future__ import annotations

import contextvars
import json
from typing import Any

import pytest

from shared.audit_runner import run_combined_audit


def _events(source_path: str, calls: list[str]) -> list[tuple[str, dict[str, Any]]]:
    def skill(path: str) -> dict[str, Any]:
        calls.append(path)
        return {"findings": []}

    chunks = contextvars.Context().run(lambda: list(run_combined_audit(
        run_id="r-0110", source_path=source_path, categories=["s"], skill_map={"s": skill},
        use_llm=False, validate_use_llm=False)))
    out = []
    for chunk in chunks:
        head, data = chunk.strip().split("\n", 1)
        out.append((head.removeprefix("event: "), json.loads(data.removeprefix("data: "))))
    return out


@pytest.mark.parametrize("source_path", ["", "   "], ids=["empty", "blank"])
def test_an_empty_source_path_is_refused(source_path: str) -> None:
    calls: list[str] = []
    events = _events(source_path, calls)
    assert calls == [], "no skill may run without a source"
    names = [name for name, _ in events]
    assert "result" not in names, "a refused run must not report a result"
    errors = [d.get("content", "") for n, d in events if n == "thinking"
              and str(d.get("content", "")).startswith("ERROR:")]
    assert len(errors) == 1 and "source" in errors[0].lower()
    assert events[-1] == ("agent_end", {"run_id": "r-0110", "status": "failed"})


def test_a_real_source_path_still_runs(tmp_path) -> None:
    calls: list[str] = []
    events = _events(str(tmp_path), calls)
    assert calls == [str(tmp_path)]
    assert "result" in [name for name, _ in events]
