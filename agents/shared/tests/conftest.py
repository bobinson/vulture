"""Fixtures for every test of the shared package."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from shared.tools import run_scope


def _from_a_test(fn: object) -> bool:
    """Whether ``fn`` was defined in a test module (``tests.…`` or ``test_…``)."""
    module = getattr(fn, "__module__", None) or ""
    return module.startswith("tests.") or module.rpartition(".")[2].startswith("test_")


@pytest.fixture(autouse=True)
def _test_clear_hooks_end_with_the_test() -> Iterator[None]:
    """``run_scope.on_clear`` keeps its hooks for the life of the process. A hook
    a test registers is dropped after that test, so it never runs in, or
    breaks, a later one. A product hook registered on a first import during the
    test (such as ``served_roots.cache_clear``) stays: its module is imported
    only once."""
    before = set(run_scope._HOOKS)
    yield
    for fn in [fn for fn in run_scope._HOOKS if fn not in before and _from_a_test(fn)]:
        del run_scope._HOOKS[fn]
