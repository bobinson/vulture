"""Shared test helpers for the cbom agent (0110).

D4: the scanner classes any path with a `tests` component as a test file, so a
fixture is always scanned from a neutral copy outside this tree, never in place.
"""

import shutil
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def neutral_copy() -> Iterator[Callable[[str], Path]]:
    """Copy `fixtures/<name>` to a fresh temp dir whose path holds no `tests` part."""
    made: list[Path] = []

    def _copy(name: str) -> Path:
        base = Path(tempfile.mkdtemp(prefix="cbomfx-"))
        made.append(base)
        dest = base / "repo"
        shutil.copytree(FIXTURES / name, dest, symlinks=True)
        return dest

    yield _copy
    for base in made:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def neutral_dir() -> Iterator[Path]:
    """An empty temp dir with no `tests` part, for tests that write their own files."""
    base = Path(tempfile.mkdtemp(prefix="cbomtmp-"))
    yield base
    shutil.rmtree(base, ignore_errors=True)
