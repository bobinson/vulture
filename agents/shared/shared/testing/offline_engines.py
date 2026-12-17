"""The skip for 0108 tests that run a real offline engine.

A test that runs the cwe (or any other) engine calls ``requires_engine(type)``
first. It skips only after a fast rollback: the engine file is still there, but
its type was taken out of ``ENGINES``. In every other case it returns, so a
missing engine fails the test instead of hiding it.

The engine file is found by the glob ``AGENTS_DIR/*/<type>_agent/
offline_engine.py``: every agent package is named ``<type>_agent``, but its
folder may differ (``chaos_engineering``), and a rolled-back type has no
``ENGINES`` value that names it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.offline import engines

# The repository's agents/ folder. A test may point it elsewhere.
AGENTS_DIR: Path = Path(__file__).resolve().parents[3]


def _rolled_back(type: str) -> bool:
    found = list(AGENTS_DIR.glob(f"*/{type}_agent/offline_engine.py"))
    return len(found) == 1 and type not in engines.ENGINES


def requires_engine(type: str) -> None:
    """Skip the calling test when ``type`` was rolled back fast; else return."""
    if _rolled_back(type):
        pytest.skip(
            f"{type} engine rolled back: {type}_agent/offline_engine.py exists, {type!r} is not in ENGINES"
        )
