"""Fixtures for every test of the shared package."""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterator

import pytest

from shared.tools import run_scope
from shared.transport.sse_app import _AGENT_LOG_MARK


def _from_a_test(fn: object) -> bool:
    """Whether ``fn`` was defined in a test module (``tests.…`` or ``test_…``)."""
    module = getattr(fn, "__module__", None) or ""
    return module.startswith("tests.") or module.rpartition(".")[2].startswith("test_")


def _agent_handlers() -> dict[str, tuple[int, frozenset[logging.Handler]]]:
    """Each logger's level and the agent stderr handlers it holds now."""
    loggers = (v for v in logging.root.manager.loggerDict.values() if isinstance(v, logging.Logger))
    return {lg.name: (lg.level, _marked(lg)) for lg in loggers}


def _marked(lg: logging.Logger) -> frozenset[logging.Handler]:
    return frozenset(h for h in lg.handlers if getattr(h, _AGENT_LOG_MARK, False))


@pytest.fixture(autouse=True, scope="module")
def _agent_log_handlers_end_with_the_module() -> Iterator[None]:
    """``configure_agent_logging`` adds a stderr handler for the life of the
    process. One a test module adds (often in a module-scoped app fixture) is
    removed after that module, with the logger's level, so a later module's
    stderr never carries an earlier module's log lines."""
    before = _agent_handlers()
    yield
    for name, (_level, handlers) in _agent_handlers().items():
        old_level, old = before.get(name, (logging.NOTSET, frozenset()))
        if new := handlers - old:
            lg = logging.getLogger(name)
            for handler in new:
                lg.removeHandler(handler)
            lg.setLevel(old_level)


@pytest.fixture(autouse=True)
def _model_cache_budget_ends_with_the_test() -> Iterator[None]:
    """A test that sets the AST model cache's ``budget`` (monkeypatch restores it as the
    number it read) leaves it following ``membudget`` again, never pinned."""
    yield
    cache = sys.modules.get("shared.ast.cache")  # nothing to reset if never imported
    if cache is not None and cache._CACHE._budget is not None:
        cache._CACHE._budget = None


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
