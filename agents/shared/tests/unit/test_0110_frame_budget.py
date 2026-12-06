"""Feature 0110 §5.11 "Size budget": the agent's result budget is half the backend's frame ceiling.

"The agent's budget is `MAX_RESULT_FRAME_BYTES = 8 MiB` in `shared.transport.event_emitter`,
half the ceiling; a Python test reads the Go constant from source and asserts the ratio."
The Go constant is `agentregistry.MaxAgentFrameBytes` (backend/pkg/agentregistry/registry.go).
"""

from __future__ import annotations

import re
from pathlib import Path

from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

REGISTRY_GO = Path(__file__).resolve().parents[4] / "backend" / "pkg" / "agentregistry" / "registry.go"
_CONST = re.compile(r"^const\s+MaxAgentFrameBytes\s*=\s*(\d+)\s*(?:<<\s*(\d+))?\s*$", re.MULTILINE)


def _go_frame_ceiling() -> int:
    match = _CONST.search(REGISTRY_GO.read_text(encoding="utf-8"))
    assert match, f"no `const MaxAgentFrameBytes = <int> [<< <int>]` in {REGISTRY_GO}"
    base, shift = int(match.group(1)), int(match.group(2) or 0)
    return base << shift


def test_agent_result_budget_is_8_mib() -> None:
    assert MAX_RESULT_FRAME_BYTES == 8 * 1024 * 1024


def test_agent_result_budget_is_half_the_backend_frame_ceiling() -> None:
    ceiling = _go_frame_ceiling()
    assert ceiling == 2 * MAX_RESULT_FRAME_BYTES, (ceiling, MAX_RESULT_FRAME_BYTES)
