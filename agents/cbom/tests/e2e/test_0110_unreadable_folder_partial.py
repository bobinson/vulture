"""Feature 0110 business test: an unreadable folder makes the CBOM readiness `partial`.

A folder the scanner may not list can hold the keys that matter most, so the inventory is
not complete: `pqc_readiness.status` is `partial` and the readiness score 0 (the rule for
any incomplete inventory, §5.10), in the agent and in the offline engine alike. The run
itself is not failed: no `ERROR:` line (the backend fails an agent on that prefix) and no
`scan_truncated` (that is the file cap); the runner's `WARNING:` line and `degraded_reason`
say why. A readable tree stays `complete`.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from _agent_events import RSA_SOURCE, error_lines, result_of, run_agent

from cbom_agent.offline_engine import ENGINE
from shared.offline.selection import select
from shared.tools.file_scanner import clear_caches

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")


def _tree(base: Path, *, lock: bool) -> Path:
    root = base / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "keys.py").write_text(RSA_SOURCE)
    locked = root / "backup" / "pgbackrest"
    locked.mkdir(parents=True)
    (locked / "old.pem").write_text("x")
    if lock:
        locked.chmod(0)
    return root


def _unlock(root: Path) -> None:
    (root / "backup" / "pgbackrest").chmod(0o755)


def test_the_agent_reports_partial(neutral_dir: Path) -> None:
    root = _tree(neutral_dir, lock=True)
    try:
        events = run_agent(root)
    finally:
        _unlock(root)
    result = result_of(events)
    assert result["pqc_readiness"]["status"] == "partial"
    assert result["score"] == 0
    assert error_lines(events) == []
    assert not result.get("scan_truncated")
    assert "backup/pgbackrest" in result["degraded_reason"]


def test_the_offline_engine_reports_partial(neutral_dir: Path) -> None:
    root = _tree(neutral_dir, lock=True)
    try:
        clear_caches()
        out = ENGINE.run(select(root, "full"))
    finally:
        _unlock(root)
        clear_caches()
    assert out.inventory["pqc_readiness"]["status"] == "partial"
    assert out.inventory["score"] == 0
    assert out.errors == []


def test_a_readable_tree_stays_complete(neutral_dir: Path) -> None:
    root = _tree(neutral_dir, lock=False)
    result = result_of(run_agent(root))
    assert result["pqc_readiness"]["status"] == "complete"
