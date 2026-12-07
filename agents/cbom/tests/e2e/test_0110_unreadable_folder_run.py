"""Feature 0110 business test: an unreadable folder shows in the CBOM result.

A folder the scanner may not list (a locked backup folder, say) is where old keys sit. The
run lists it in `incomplete_sources` (reason `unreadable`), as it lists an unreadable file;
the CycloneDX document's compositions then say `incomplete`, and the result carries the
runner's `unreadable_dirs` and `degraded_reason`. The rest of the tree is still inventoried.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from _agent_events import RSA_SOURCE, result_of, run_agent, source_for

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")


def test_an_unreadable_folder_is_listed(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "keys.py").write_text(RSA_SOURCE)
    locked = root / "backup" / "pgbackrest"
    locked.mkdir(parents=True)
    (locked / "old.pem").write_text("x")
    locked.chmod(0)
    try:
        result = result_of(run_agent(root))
    finally:
        locked.chmod(0o755)
    assert [s["reason"] for s in source_for(result, "backup/pgbackrest")] == ["unreadable"]
    assert result["unreadable_dirs"] == ["backup/pgbackrest"]
    assert "backup/pgbackrest" in result["degraded_reason"]
    assert result["findings"], "the readable tree is still inventoried"
    doc = result["cbom_document"]
    assert any(c.get("aggregate") == "incomplete" for c in doc.get("compositions", []))
