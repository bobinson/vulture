"""Per-run scope of the file walk: hooks that run when the scan caches are cleared.

``file_scanner`` imports this module, so it imports nothing from ``shared``:
an import back would be a cycle.
"""

from __future__ import annotations

from collections.abc import Callable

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
