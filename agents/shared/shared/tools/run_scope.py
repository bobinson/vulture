"""Per-run scope of the file walk: hooks that run when the scan caches are
cleared, the restriction of a walk to the selected files (``scan_only``) and
the record of listings cut by ``VULTURE_MAX_FILES``.

``file_scanner`` imports this module, so it imports nothing from ``shared``:
an import back would be a cycle.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

# Registered hooks in the order first registered. A dict keeps one entry per fn
# (a bound method fetched twice compares equal) and keeps that order.
_HOOKS: dict[Callable[[], None], None] = {}


def on_clear(fn: Callable[[], None]) -> None:
    """Run ``fn`` each time ``file_scanner.clear_caches()`` runs. The same
    ``fn`` registered twice is kept once."""
    _HOOKS.setdefault(fn, None)


def run_clear_hooks() -> None:
    """Run each registered fn once, in the order it was registered."""
    for fn in tuple(_HOOKS):
        fn()


@contextmanager
def scan_only(root: str | Path, files: Iterable[str | Path]) -> Iterator[None]:
    """Inside the block, the five hooked ``file_scanner`` wrappers of ``root``
    list from ``files`` (in walk order) and never walk."""
    raise NotImplementedError
    yield  # pragma: no cover - makes this a generator for contextmanager


def restricted(
    root: str | Path,
    key: Hashable,
    take: Callable[[Path], bool],
    max_files: int | None = None,
) -> tuple[Path, ...] | None:
    """``None`` outside a ``scan_only`` block for ``root``; else the block's
    files that ``take`` accepts, in walk order, cut to ``max_files``."""
    raise NotImplementedError


def capped(
    root: str | Path,
    take: Callable[[Path], bool],
    max_files: int,
    listing: tuple[Path, ...],
) -> tuple[Path, ...]:
    """``listing`` as given; a listing that reached ``max_files`` is noted as cut."""
    raise NotImplementedError


def note_truncated(root: str | Path, take: Callable[[Path], bool], kept: Iterable[Path]) -> None:
    """Record one cut listing of ``root``: its per-file test and the paths it kept."""
    raise NotImplementedError


def truncation_mark() -> int:
    """The length of the truncation record now."""
    raise NotImplementedError


def truncated_since(root: str | Path, mark: int) -> Callable[[Path], bool]:
    """True for a path that a cut of ``root`` noted after ``mark`` takes and did not keep."""
    raise NotImplementedError
