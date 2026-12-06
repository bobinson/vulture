"""Feature 0110: a folder the scanner cannot read is reported, never skipped in silence.

Before, `_sorted_entries` swallowed the PermissionError: the folder's files were never read,
nothing said so, and the run was reported complete (a live scan of a repository with a
locked database-backup folder). Now the walk records each folder it may not list:

- `unreadable_dirs(root)` gives them, root-relative (`.` for the root itself);
- each is also a pruned prefix (`pruned_dirs`), so lineage never closes a row beneath it;
- every agent's `result` carries `unreadable_dirs`, a `WARNING:` thinking line names them
  (not `ERROR:`: the rest of the tree was scanned) and `degraded_reason` says so, which the
  backend stores on the audit and the results page shows;
- the offline check's full selection lists each as not scanned (`unreadable`).

A query walk (`walk_reaches`) records nothing, as for pruned folders.
"""

from __future__ import annotations

import contextvars
import json
import os
from pathlib import Path
from typing import Any

import pytest

from shared.audit_runner import run_combined_audit
from shared.offline.selection import select
from shared.tools.file_scanner import (
    clear_caches,
    pruned_dirs,
    tree_files,
    unreadable_dirs,
    walk_reaches,
)

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")


@pytest.fixture
def tree(tmp_path: Path):
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("x = 1\n")
    locked = root / "backup" / "archive"
    locked.mkdir(parents=True)
    (locked / "wal.py").write_text("y = 2\n")
    locked.chmod(0)
    clear_caches()
    yield root
    locked.chmod(0o755)
    clear_caches()


def test_the_walk_records_an_unreadable_folder(tree: Path) -> None:
    files = {p.relative_to(tree).as_posix() for p in tree_files(str(tree))}
    assert files == {"app/main.py"}
    assert unreadable_dirs(str(tree)) == ["backup/archive"]
    assert "backup/archive" in pruned_dirs(str(tree))


def test_a_query_walk_records_nothing(tree: Path) -> None:
    walk_reaches(tree, tree / "backup" / "archive" / "wal.py")
    assert unreadable_dirs(str(tree)) == []


def test_an_unreadable_root_is_recorded_as_dot(tmp_path: Path) -> None:
    root = tmp_path / "locked"
    root.mkdir()
    root.chmod(0)
    try:
        clear_caches()
        assert list(tree_files(str(root))) == []
        assert unreadable_dirs(str(root)) == ["."]
    finally:
        root.chmod(0o755)
        clear_caches()


def _run(root: Path) -> list[tuple[str, dict[str, Any]]]:
    def skill(path: str) -> dict[str, Any]:
        list(tree_files(path))
        return {"findings": []}

    chunks = contextvars.Context().run(lambda: list(run_combined_audit(
        run_id="r-unread", source_path=str(root), categories=["s"], skill_map={"s": skill},
        use_llm=False, validate_use_llm=False)))
    out = []
    for chunk in chunks:
        head, data = chunk.strip().split("\n", 1)
        out.append((head.removeprefix("event: "), json.loads(data.removeprefix("data: "))))
    return out


def test_every_agent_reports_unreadable_folders(tree: Path) -> None:
    events = _run(tree)
    (result,) = [d for n, d in events if n == "result"]
    assert result["unreadable_dirs"] == ["backup/archive"]
    assert "backup/archive" in result["degraded_reason"]
    lines = [str(d.get("content", "")) for n, d in events if n == "thinking"]
    warnings = [line for line in lines if line.startswith("WARNING:")]
    assert len(warnings) == 1 and "backup/archive" in warnings[0]
    assert not [line for line in lines if line.startswith("ERROR:")]
    assert events[-1][1].get("status", "completed") == "completed"


def test_a_readable_tree_reports_none(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n")
    clear_caches()
    (result,) = [d for n, d in _run(tmp_path) if n == "result"]
    assert result["unreadable_dirs"] == []
    assert "degraded_reason" not in result


def test_the_offline_check_lists_unreadable_folders(tree: Path) -> None:
    selection = select(tree, "full")
    assert {"path": "backup/archive", "reason": "unreadable"} in selection.not_scanned
