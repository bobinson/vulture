"""Shared helpers of the 0114 tests: forcing the worker count, running ``check`` with the
real stderr captured, and comparing two reports without what the clock decides.

- ``force_workers(monkeypatch, count)``: ``skills_engine.skill_workers`` answers ``count``
  (``None``: the real answer); the list of the engine's questions is returned.
- ``run_captured(argv)``: ``check.main(argv)`` in process. Python's ``sys.stdout`` /
  ``sys.stderr`` AND file descriptor 2 are captured, so a note a worker process wrote to
  its inherited stderr would be seen (a module-scoped fixture cannot use ``capfd``).
- ``untimed_report`` / ``assert_same_report``: two in-process runs differ only in each
  engine's ``per_skill[*].seconds`` and each finding's ``validation.validated_at``.
"""

from __future__ import annotations

import copy
import io
import json
import os
import tempfile
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

from shared.offline import skills_engine
from tests.unit.offline._support import CheckRun

_REAL_SKILL_WORKERS = skills_engine.skill_workers


def force_workers(monkeypatch: Any, count: int | None) -> list[tuple]:
    """Answer ``skill_workers`` with ``count`` (``None``: the real function's answer);
    returns the list of ``(args, answer)`` the engine asked and got."""
    asked: list[tuple] = []

    def forced(*args: Any) -> int:
        answer = _REAL_SKILL_WORKERS(*args) if count is None else count
        asked.append((args, answer))
        return answer

    monkeypatch.setattr(skills_engine, "skill_workers", forced)
    return asked


def _with_fd2(run: Callable[[], int]) -> tuple[int, str]:
    """``run()`` with file descriptor 2 sent to a temp file; its code and that text."""
    with tempfile.TemporaryFile() as sink:
        saved = os.dup(2)
        os.dup2(sink.fileno(), 2)
        try:
            code = run()
        finally:
            os.dup2(saved, 2)
            os.close(saved)
        sink.seek(0)
        return code, sink.read().decode("utf-8", "replace")


def _main(argv: list[str]) -> int:
    from shared.offline.check import main

    try:
        return main(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2


def run_captured(argv: list[str]) -> CheckRun:
    """``check.main(argv)``; the report must be printed."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code, fd_text = _with_fd2(lambda: _main(argv))
    text = out.getvalue()
    run = CheckRun(code, _report(text), text, err.getvalue() + fd_text)
    assert run.report is not None, run.text
    return run


def _report(out: str) -> dict | None:
    try:
        value = json.loads(out)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def untimed_report(report: dict) -> dict:
    """``report`` without each ``per_skill[*].seconds`` and ``validation.validated_at``."""
    clean = copy.deepcopy(report)
    for engine in clean["engines"]:
        for record in engine.get("inventory", {}).get("per_skill", {}).values():
            record.pop("seconds", None)
    for row in clean["findings"]:
        if isinstance(row.get("validation"), dict):
            row["validation"].pop("validated_at", None)
    return clean


def assert_same_report(expected: CheckRun, got: CheckRun) -> None:
    """The same exit code and the same report, times removed."""
    assert got.code == expected.code, got.text
    assert untimed_report(got.report) == untimed_report(expected.report)
