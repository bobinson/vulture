"""The one skill of the cbom agent (design §5.2): `crypto_inventory(source_path)`.

It inventories every file the walker lists (`analyze`), then classifies the inventory
(`assemble`) and returns `{"findings": [...], "inventory": inventory}`. The runner reads only
`findings`. The rest of the assembly (readiness, score) is left on the run's `SkillRun`, which
`run_audit` binds in `CURRENT_RUN` with the parsed config; the skill thread sees it because the
runner submits each skill under a copy of the caller's context. The document is built later,
by the agent, against the runner's final findings (§5.11).

The policy and the detection tables are loaded before any file is read, so a broken table
fails the skill (F2) instead of becoming a per-file note.
"""

from __future__ import annotations

import contextvars
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cbom_agent.core import detect
from cbom_agent.core.analyze import CbomConfig, analyze, with_unreadable_folders
from cbom_agent.core.assemble import Assembled, assemble, start_status
from cbom_agent.core.catalog import load_catalog
from cbom_agent.core.policy import Policy, load_policy
from shared.cancellation import current_audit_deadline
from shared.tools.file_scanner import tree_files

SCOPE = "full"  # a server audit is always the whole repository (D29)
MIN_MARGIN_S = 5.0
MARGIN_SHARE = 0.10


@dataclass(slots=True)
class SkillRun:
    """One run's config, and what the skill leaves for the agent."""

    config: CbomConfig = field(default_factory=CbomConfig)
    policy: Policy | None = None
    assembled: Assembled | None = None


CURRENT_RUN: contextvars.ContextVar[SkillRun | None] = contextvars.ContextVar(
    "cbom_current_run", default=None)


def stop_time(deadline: float | None, now: float) -> float | None:
    """`deadline - max(5 s, 10% of the time left)`; no stop time without a deadline."""
    if deadline is None:
        return None
    return deadline - max(MIN_MARGIN_S, (deadline - now) * MARGIN_SHARE)


def load_tables() -> None:
    """Load (and so validate) the pattern, suite and library tables; raises on a bad one."""
    detect.rows_by_language()
    detect.suites()
    load_catalog()


def crypto_inventory(source_path: str) -> dict[str, Any]:
    """Inventory `source_path` and return its findings and the inventory."""
    run = CURRENT_RUN.get() or SkillRun()
    stop_at = stop_time(current_audit_deadline(), time.monotonic())
    run.policy = load_policy()
    load_tables()
    files = sorted(tree_files(source_path))
    inventory = with_unreadable_folders(
        analyze(files, Path(source_path), run.config, stop_at), Path(source_path))
    run.assembled = assemble(inventory, run.policy, scope=SCOPE, status=start_status(inventory),
                             config=run.config, with_document=False)
    return {"findings": run.assembled.findings, "inventory": inventory}
