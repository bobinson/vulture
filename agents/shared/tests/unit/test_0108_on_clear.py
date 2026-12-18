"""0108 S1 (design §4.3, §4.5): hooks that run when the scan caches are cleared.

A cache outside ``file_scanner`` (``info_exposure_check.served_roots``, an
``lru_cache`` keyed by root) was never emptied, so a stale value could follow a
later audit of the same path. The rules:

- ``run_scope.on_clear(fn)`` registers ``fn``; ``file_scanner.clear_caches()``
  runs it through ``run_scope.run_clear_hooks()``, once per clear.
- The same fn registered twice is kept once (a bound method fetched twice is
  the same fn), and the fns run in the order they were first registered.
- ``info_exposure_check`` registers ``served_roots.cache_clear`` at import, so
  ``clear_caches()`` empties that cache. This is the only test of that clear.
- ``run_scope`` imports nothing from ``shared``: ``file_scanner`` imports it,
  so an import back would be a cycle (guard, green at RED: the stub already
  imports nothing).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from shared.tools import run_scope
from shared.tools.file_scanner import clear_caches


class _Counter:
    def __init__(self) -> None:
        self.calls = 0

    def hit(self) -> None:
        self.calls += 1


def test_a_registered_fn_runs_once_per_clear() -> None:
    calls: list[int] = []
    run_scope.on_clear(lambda: calls.append(1))
    clear_caches()
    assert calls == [1]
    clear_caches()
    assert calls == [1, 1]


def test_a_fn_registered_twice_runs_once_per_clear() -> None:
    calls: list[int] = []

    def hook() -> None:
        calls.append(1)

    run_scope.on_clear(hook)
    run_scope.on_clear(hook)
    clear_caches()
    assert calls == [1]


def test_a_bound_method_fetched_twice_is_the_same_fn() -> None:
    counter = _Counter()
    run_scope.on_clear(counter.hit)
    run_scope.on_clear(counter.hit)
    clear_caches()
    assert counter.calls == 1


def test_hooks_run_in_the_order_first_registered() -> None:
    order: list[str] = []

    def first() -> None:
        order.append("first")

    def second() -> None:
        order.append("second")

    run_scope.on_clear(first)
    run_scope.on_clear(second)
    run_scope.on_clear(first)
    run_scope.run_clear_hooks()
    assert order == ["first", "second"]


def test_clear_caches_empties_served_roots(tmp_path: Path) -> None:
    from cwe_agent.skills.info_exposure_check import served_roots

    root = tmp_path / "app"
    root.mkdir()
    (root / "main.py").write_text("print('hello')\n")
    served_roots(str(root))
    assert served_roots.cache_info().currsize >= 1
    clear_caches()
    assert served_roots.cache_info().currsize == 0


def test_run_scope_imports_nothing_from_shared() -> None:
    """Guard, green at RED: no import cycle with file_scanner (design §4.3)."""
    code = (
        "import sys\n"
        "import shared.tools.run_scope\n"
        "bad = sorted(m for m in sys.modules\n"
        "             if m == 'shared.tools.file_scanner' or m == 'shared.offline'\n"
        "             or m.startswith('shared.offline.'))\n"
        "print(','.join(bad))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=120, check=False
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == ""
