"""Feature 0106.1: what the two shaping-gate unit modules share. Not a test module.

The gate (``Calls._shapes``, ``Calls._shaping_set``, ``shaping_names``, ``_SHAPING_ROWS``)
does not exist before its task, so nothing at module level names it: ``gate_api()`` imports it
inside the test body that needs it, and every such test then fails on its own with the
``ImportError`` or ``AttributeError`` of the name that is missing (a module-level failure would
stop the whole session).

Every reading comes from a fresh ``flow._Passes(model).build()`` and its engine's tallies, never
from ``model.analysis()``: the analysis hangs off the model, so a second reading would reuse the
first and gated == ungated would hold vacuously. "Today's reading" is the seam LLD §5.2 names,
``Calls._shapes`` answering ``not self._unbindable(node)``: every bindable bare callee NAME is
resolved, as the base resolves it.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from shared.ast import FileModel, flow
from shared.ast import _calls as calls_module
from shared.ast._calls import Calls, call_writes
from shared.ast._validate import validate_model
from shared.ast.kinds import Kind
from shared.ast.pool import get_pool
from shared.ast.profile import profile_for
from shared.ast.roles import glue
from shared.ast.scope import Def, ScopeTable
from shared.tools.file_scanner import read_file_safe, scan_code_files

# agents/: this file is agents/shared/tests/unit/ast/_shaping_support.py.
AGENTS = Path(__file__).resolve().parents[4]
CORPUS_FIXTURES = AGENTS / "cwe" / "tests" / "corpus" / "fixtures"


def gate_api() -> None:
    """The names feature 0106.1 adds (LLD §4.1), read the way a test body reads them: RED until
    each exists, and the one place the missing name is spelled."""
    from shared.ast._calls import _SHAPING_ROWS, shaping_names  # noqa: F401

    for name in ("_shapes", "_shaped_defs", "_callee_symbol", "_shaping_set"):
        getattr(Calls, name)


# ── one fresh reading of a model ─────────────────────────────────────────────


@dataclass(frozen=True)
class View:
    """What one fresh derivation of a model holds: its call facts, its scope table (an
    on-demand one: ``defs`` holds the Defs of the function scopes that ran), the candidates of
    every family and the tallies."""

    model: FileModel
    calls: Calls
    scope: ScopeTable
    candidates: dict[str, Any]
    tallies: dict[str, int]


def derive(model: FileModel) -> View:
    """The model's flow passes, built fresh."""
    passes = flow._Passes(model)
    candidates = passes.build()
    engine = passes.engine
    return View(model, engine.calls, engine.scope, candidates, dict(engine.tallies))


@contextmanager
def todays_reading() -> Iterator[None]:
    """LLD §5.2's seam: every bindable bare callee NAME is resolved, as at the base."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Calls, "_shapes", lambda self, node: not self._unbindable(node))
        yield


@contextmanager
def empty_shaping_set() -> Iterator[None]:
    """``shaping_names`` patched empty (row (q)): ``Calls._shaping_set`` answers nothing (LLD
    §4.1: ``_shapes`` reads ``self._shaping_set()``) and the module function too, so the
    reading does not depend on how the set is reached."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Calls, "_shaping_set", lambda self: frozenset())
        patch.setattr(calls_module, "shaping_names", lambda model: frozenset())
        yield


def both(model: FileModel) -> tuple[View, View]:
    """``(gated, today's)`` readings of one model, each from fresh passes."""
    gated = derive(model)
    with todays_reading():
        return gated, derive(model)


def answer(view: View) -> tuple[dict[str, Any], dict[str, int]]:
    """What must be equal between the two readings: every family's candidates and the tallies
    (``Flow`` is a frozen dataclass, so two derivations compare by value)."""
    return view.candidates, view.tallies


def flows_at(view: View, family: str, line: int) -> list[Any]:
    """The ``family`` candidates whose sink is on ``line``."""
    return [f for f in view.candidates[family] if f.sink_line == line]


def _origin_keys(flow: Any) -> set[tuple[str, str]]:
    return {(o.cls, o.role) for o in flow.origins}


def origins_at(view: View, family: str, line: int) -> set[tuple[str, str]]:
    """``(class, role)`` of every origin of the ``family`` candidates on ``line``."""
    return set().union(*map(_origin_keys, flows_at(view, family, line)))


# ── models of files on disk ──────────────────────────────────────────────────


def model_of_text(language: str, text: str, grammar: str | None = None) -> FileModel | None:
    """``text`` through a real worker into a model, or None where the worker falls back (a
    property reads the inputs that have a model)."""
    doc = get_pool().parse(language, text.encode("utf-8"), grammar)
    return FileModel.from_doc(validate_model(doc), text) if isinstance(doc, dict) else None


def model_or_none(path: Path) -> FileModel | None:
    """The model of a file as ``get_model`` builds it (the suffix's grammar entry point), or
    None where the worker falls back."""
    text, profile = read_file_safe(path), profile_for(path)
    if text is None or profile is None:
        return None
    return model_of_text(profile.language, text, profile.grammar_for(path))


def profiled_files(root: Path) -> list[Path]:
    """The files under ``root`` the scanner reaches that have a v1 profile, sorted."""
    found = (Path(p) for p in scan_code_files(str(root)))
    return sorted(p for p in found if profile_for(p) is not None)


# ── the Defs a bare callee NAME can be resolved to (LLD §5.3 (1)) ────────────


def _function_def(model: FileModel, d: Def) -> bool:
    return d.kind == "function" and d.value is not None and model.kind(d.value) is Kind.FUNCTION


def _renamed(d: Def) -> bool:
    return bool(d.symbol) and d.symbol != d.name


def need_of(model: FileModel, calls: Calls, d: Def) -> str:
    """Why a callee named like ``d`` must be resolved: a ``function`` Def with a FUNCTION value
    (``function``), an import whose symbol differs from its name (``symbol``) or a value that
    binds a sink (``sink``); ``""`` for any other Def."""
    if _function_def(model, d):
        return "function"
    if _renamed(d):
        return "symbol"
    return "sink" if calls._binds_a_sink(d.value) else ""


def _undotted(table: ScopeTable) -> Iterator[Def]:
    return (d for d in table.defs if "." not in d.name)


def needed_names(model: FileModel) -> list[tuple[str, str, int]]:
    """``(need, name, line)`` of every Def of the full ``ScopeTable.build`` that LLD §5.3 (1)
    obliges the shaping set to cover. A bare callee NAME is undotted, so a Def named by a
    dotted path (a member write) is not in scope of the property."""
    table = ScopeTable.build(model, call_writes=call_writes)
    calls = Calls(model, table)
    needs = [(need_of(model, calls, d), d) for d in _undotted(table)]
    return [(need, d.name, model.line(d.node)) for need, d in needs if need]


def uncovered(model: FileModel, names: frozenset[str]) -> list[tuple[str, str, int]]:
    """The ``needed_names`` neither in ``names`` nor passing ``Calls._sink_key`` glued."""
    return [
        entry for entry in needed_names(model)
        if entry[1] not in names and not Calls._sink_key(glue(entry[1]))
    ]
