"""The engine registry of the offline runner (design §5.14, D5).

``ENGINES`` maps a type to ``"module:attribute"``. The module is imported only
when its type is selected, so ``shared.offline`` loads no agent at import time
and a missing or broken engine affects only a run that asks for it.

An engine is ``run(selection) -> EngineResult`` (or a callable taking the
selection). Coverage is measured, not declared: the run is wrapped in
``file_scanner.record_reads()``, so a file counts as scanned only when an
engine read it through the scanner's readers (``read_file_safe``,
``read_file_uncached``, ``read_bytes_safe``, ``read_file_lines``).
"""

from __future__ import annotations

import importlib
from typing import Any, NamedTuple

from shared.offline.selection import Selection
from shared.tools.file_scanner import record_reads

ENGINES: dict[str, str] = {
    "cwe": "cwe_agent.offline_engine:ENGINE",
    "cbom": "cbom_agent.offline_engine:ENGINE",
}


class EngineResult(NamedTuple):
    """What one engine returns (D5). ``errors`` holds engine-fatal problems
    only (any entry makes the exit code 2); a problem with one file goes to
    ``not_scanned`` as ``{"path", "reason"}`` and never changes the exit code.
    A ``long_lines_skipped`` entry gives the number of lines skipped as
    ``"detail"`` (a string of digits), so the report can say the file was
    partly scanned."""

    findings: list
    inventory: dict
    documents: dict
    errors: list
    not_scanned: list


def failed(message: str) -> EngineResult:
    """An engine error with no rows: ``message`` is its one error line."""
    return EngineResult([], {}, {}, [message], [])


class EngineRun(NamedTuple):
    """One engine's outcome in a check run; ``read`` holds the path (as the
    engine passed it) of every file whose content it read; ``gate`` is the
    engine's own floor when no ``--exit-on`` is given (``None``: alert-only)."""

    type: str
    result: EngineResult
    read: frozenset[str] = frozenset()
    gate: str | None = None


def resolve(spec: str) -> Any:
    """The object ``spec`` (``"module:attribute"``) names, imported now."""
    module, _, attr = spec.partition(":")
    return getattr(importlib.import_module(module), attr)


def load(name: str) -> Any:
    """The engine object registered for ``name``, imported now."""
    return resolve(ENGINES[name])


def run_engine(name: str, selection: Selection) -> EngineRun:
    """Load and run one engine. An engine that cannot be loaded, raises or
    returns something else than the five fields becomes an engine error: the
    run still reports, and its exit code is 2, never a pass."""
    with record_reads() as reads:
        try:
            engine = load(name)
            result = EngineResult._make(getattr(engine, "run", engine)(selection))
        except Exception as exc:  # a broken engine is an error result, not a crash
            return EngineRun(name, failed(f"{name} engine failed: {type(exc).__name__}: {exc}"))
    return EngineRun(name, result, frozenset(reads), getattr(engine, "default_gate", None))
