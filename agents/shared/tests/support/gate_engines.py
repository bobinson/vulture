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

from tests.unit.offline._support import (
    CheckRun,
    FakeEngine,
    FakeResult,
    finding,
    install_engine,
    run_check,
)

# The two wordings of the suppressor note (design §4.10).
CHANGE_NOTE = ("note: this change edits files that can hide findings: ", "; have them reviewed")
FILES_NOTE = (
    "note: the files checked include files that can hide findings: ",
    "; have changes to them reviewed",
)


def gated(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    behave: Callable[[Any], FakeResult],
    gate: str | None = None,
) -> None:
    """Register ``behave`` as type ``name``; a ``gate`` becomes its ``default_gate``."""
    engine = FakeEngine(behave)
    if gate is not None:
        engine.default_gate = gate  # type: ignore[attr-defined]
    install_engine(monkeypatch, name, engine)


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
    return finding(severity, line, file_path=path, **extra)


def check(capsys: pytest.CaptureFixture, root: Path, types: str, *extra: str) -> CheckRun:
    """``vulture check --types <types> --root <root> <extra>`` in process; it
    must print a report."""
    run = run_check(["--types", types, "--root", str(root), *extra], capsys)
    assert run.report is not None, run.text
    return run


def hide_lines(err: str) -> list[str]:
    """The stderr lines of the suppressor note (design §4.10)."""
    return [line for line in err.splitlines() if "can hide findings" in line]


def the_note(err: str, words: tuple[str, str]) -> str:
    """The one suppressor note, which starts and ends with ``words``."""
    lines = hide_lines(err)
    assert len(lines) == 1, err
    start, end = words
    assert lines[0].startswith(start), lines[0]
    assert lines[0].endswith(end), lines[0]
    return lines[0]


def error_lines(err: str) -> list[str]:
    return [line for line in err.splitlines() if line.startswith("ERROR:")]
