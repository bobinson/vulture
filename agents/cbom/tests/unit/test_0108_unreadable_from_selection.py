"""0108 S1 (design §4.5): the CBOM offline engine takes unreadable folders from the selection.

``selection.not_scanned`` entries with reason ``unreadable`` are the folders the
selection's walk could not list. The engine lists each as an ``unreadable``
folder (detail ``folder``) and turns ``partial``, whatever the scanner's global
record holds at that time (any ``clear_caches()`` empties it). It never reads
that global record: a folder the record holds but the selection does not name
adds nothing. An entry with any other reason names a file and adds no folder.
The agent (server path) walks the tree itself and keeps reading the walk's
record (guard, green at RED).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from _agent_events import RSA_SOURCE

from cbom_agent.core.analyze import has_unreadable_folder
from cbom_agent.offline_engine import ENGINE
from shared.offline.selection import Selection, select
from shared.tools.file_scanner import clear_caches

LOCKED = "backup/pgbackrest"
needs_non_root = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")


@pytest.fixture
def root(tmp_path: Path) -> Iterator[Path]:
    base = tmp_path / "repo"
    (base / "app").mkdir(parents=True)
    (base / "app" / "keys.py").write_text(RSA_SOURCE)
    clear_caches()
    yield base
    clear_caches()


@contextmanager
def _locked(root: Path) -> Iterator[None]:
    """``LOCKED`` under ``root`` holds a key file and cannot be listed while inside."""
    folder = root / LOCKED
    folder.mkdir(parents=True)
    (folder / "old.pem").write_text("x")
    folder.chmod(0)
    try:
        yield
    finally:
        folder.chmod(0o755)


def _with(root: Path, *entries: dict) -> Selection:
    selection = select(root, "full")
    clear_caches()  # the global record is empty, as after an engine that cleared it
    return replace(selection, not_scanned=entries)


def _folders(not_scanned: list[dict]) -> set[str]:
    return {
        e["path"]
        for e in not_scanned
        if e.get("reason") == "unreadable" and e.get("detail") == "folder"
    }


def test_an_unreadable_entry_is_listed_as_a_folder(root: Path) -> None:
    out = ENGINE.run(_with(root, {"path": "backup/keys", "reason": "unreadable"}))
    assert out.errors == []
    assert out.inventory["pqc_readiness"]["status"] == "partial"
    assert out.inventory["score"] == 0
    assert _folders(out.not_scanned) == {"backup/keys"}


def test_only_unreadable_entries_name_folders(root: Path) -> None:
    out = ENGINE.run(
        _with(
            root,
            {"path": "a/locked", "reason": "unreadable"},
            {"path": "app/old.py", "reason": "ignored"},
            {"path": "z/locked", "reason": "unreadable"},
        )
    )
    assert out.inventory["pqc_readiness"]["status"] == "partial"
    assert _folders(out.not_scanned) == {"a/locked", "z/locked"}


def test_entries_of_files_leave_the_inventory_complete(root: Path) -> None:
    """Guard, green at RED."""
    out = ENGINE.run(
        _with(
            root,
            {"path": "app/old.py", "reason": "ignored"},
            {"path": "app/gone.py", "reason": "deleted"},
            {"path": "/elsewhere/x.py", "reason": "outside_root"},
        )
    )
    assert out.inventory["pqc_readiness"]["status"] == "complete"
    assert _folders(out.not_scanned) == set()


@needs_non_root
def test_a_folder_only_the_global_record_holds_adds_nothing(root: Path) -> None:
    with _locked(root):
        selection = select(root, "full")  # its walk puts LOCKED in the global record
        assert {"path": LOCKED, "reason": "unreadable"} in selection.not_scanned
        out = ENGINE.run(replace(selection, not_scanned=()))
    assert out.errors == []
    assert out.inventory["pqc_readiness"]["status"] == "complete"
    assert _folders(out.not_scanned) == set()


@needs_non_root
def test_the_agent_still_lists_a_folder_its_walk_could_not_read(root: Path) -> None:
    """Guard, green at RED: the server path reads its own walk's record."""
    from cbom_agent.skills.crypto_inventory import crypto_inventory

    with _locked(root):
        result = crypto_inventory(str(root))
    assert has_unreadable_folder(result["inventory"])
    assert [n.path for n in result["inventory"].not_scanned if n.reason == "unreadable"] == [LOCKED]
