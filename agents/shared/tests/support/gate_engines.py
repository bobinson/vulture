"""Fake engines with their own gate, for the 0108 S5 tests (design §4.8, §6, §7).

An engine object may carry ``default_gate`` (a severity name, or ``None`` for
alert-only); ``run_engine`` reads it with ``getattr``. The engines here are the
frozen 0110 ``FakeEngine`` with that attribute set, registered through the
public ``ENGINES`` registry, so every test goes through ``check.main``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import pytest

from tests.unit.offline._support import FakeEngine, FakeResult, install_engine


def gated(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    behave: Callable[[Any], FakeResult],
    gate: str | None = None,
) -> FakeEngine:
    """Register ``behave`` as type ``name``; a ``gate`` becomes its ``default_gate``."""
    engine = FakeEngine(behave)
    if gate is not None:
        engine.default_gate = gate  # type: ignore[attr-defined]
    install_engine(monkeypatch, name, engine)
    return engine


def reading(
    names: Iterable[str],
    findings: list | None = None,
    *,
    inventory: dict | None = None,
    errors: list | None = None,
) -> Callable[[Any], FakeResult]:
    """An engine that reads ``names`` (root-relative, selected or not) through the
    scanner's reader, so the run records them, then returns its fixed result."""
    wanted = tuple(names)

    def behave(selection: Any) -> FakeResult:
        from shared.tools.file_scanner import read_file_safe

        for rel in wanted:
            read_file_safe(Path(selection.root) / rel)
        return FakeResult(list(findings or []), dict(inventory or {}), {}, list(errors or []), [])

    return behave


def row(severity: str, path: str = "app/a.py", line: int = 1, **extra: Any) -> dict:
    """One finding row of ``severity`` at ``path``:``line``."""
    found = {
        "check_id": "fake.check",
        "category": "CWE-20",
        "severity": severity,
        "title": f"fake {severity} at {path}:{line}",
        "file_path": path,
        "line_start": line,
        "line_end": line,
    }
    found.update(extra)
    return found


def engine_of(report: dict, kind: str) -> dict:
    """The one ``engines[]`` entry of ``kind``."""
    found = [e for e in report["engines"] if e["type"] == kind]
    assert len(found) == 1, report["engines"]
    return found[0]


def hide_lines(err: str) -> list[str]:
    """The stderr lines of the suppressor note (design §4.10)."""
    return [line for line in err.splitlines() if "can hide findings" in line]


def error_lines(err: str) -> list[str]:
    return [line for line in err.splitlines() if line.startswith("ERROR:")]
