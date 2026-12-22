"""Skill maps for the 0114 audit-fix tests (a ``spawn``ed worker imports them by name).

Like ``parallel_skills_0114``, the skills are steered through files in ``ctl(root)``
(``<root>/../ctl``), never through globals, and this module must not import pytest:

- ``dies_first`` ends its worker the FIRST time it runs in a worker (it leaves
  ``ctl/died`` behind); run again, anywhere, it gives ordinary rows. So a pool that lost
  it once and runs it again in a fresh pool gets its rows from a worker;
- ``chatty`` and ``chatty2`` log the same warning and raise the same Python warning, so a
  run that printed each worker's copy would print it twice;
- ``cutter`` reads the first ``KEPT`` files of the sorted listing and records a walk that
  cut the rest (as a capped walk does); ``tripper`` records ``TRIP_FAULTS`` AST worker
  faults and one ``timeout`` fallback per file in the audit it runs in (the breaker
  opens); ``idle`` reads nothing. Run in workers, all of it reaches the parent only
  through what the worker sends back;
- ``slow_to_die`` runs until ``ctl/stop`` (or ``SLOW_SECONDS``) and, when SIGTERM stops it,
  takes ``DYING_SECONDS`` before it lets the worker end: a worker slow to die.
"""

from __future__ import annotations

import logging
import os
import time
import warnings
from pathlib import Path

from shared.offline.skills_engine import SkillEngine
from shared.tools import file_scanner, run_scope
from tests.support.parallel_skills_0114 import (
    SLOW_SECONDS,
    STEP,
    _in_parent,
    _mark,
    _rows,
    _split,
    _traced,
    alpha,
    beta,
    ctl,
    gamma,
)

LOG_LINE = "audit-fix-0114: the same warning from every skill"
WARN_LINE = "audit-fix-0114: the same Python warning from every skill"
KEPT = 10
TRIP_FAULTS = 25  # past CIRCUIT_BREAK_AFTER (20)
DYING_SECONDS = 1.0
_LOG = logging.getLogger("tests.support.audit_fixes_0114")


@_traced("dies_first")
def dies_first(root: str) -> list[dict]:
    """Ends its worker once; from then on (or in the parent) an ordinary skill."""
    died = ctl(root) / "died"
    if not _in_parent(root) and not died.exists():
        died.write_text(str(os.getpid()), encoding="utf-8")
        os._exit(1)
    _mark(root, "rows", "dies_first")
    return _rows(root, "dies_first", "CWE-77", _split(file_scanner.read_file_safe), 0, 2)


def _chatty(name: str):
    @_traced(name)
    def skill(root: str) -> list[dict]:
        _LOG.warning(LOG_LINE)
        warnings.warn(WARN_LINE, UserWarning, stacklevel=1)
        return _rows(root, name, "CWE-78", _split(file_scanner.read_file_safe), 0, 3)

    return skill


chatty = _chatty("chatty")
chatty2 = _chatty("chatty2")


@_traced("cutter")
def cutter(root: str) -> list:
    listing = sorted(file_scanner.scan_code_files(root))
    for path in listing[:KEPT]:
        file_scanner.read_file_safe(path)
    run_scope.note_truncated(root, lambda _path: True, listing[:KEPT])
    return []


@_traced("tripper")
def tripper(root: str) -> list:
    from shared.ast import context

    audit = context.current()
    for _ in range(TRIP_FAULTS):
        audit.breaker.record()
    for path in sorted(file_scanner.scan_code_files(root)):
        audit.coverage.record_fallback(path, "timeout")
    return []


@_traced("idle")
def idle(_root: str) -> list:
    return []


@_traced("slow_to_die")
def slow_to_die(root: str) -> list:
    stop = ctl(root) / "stop"
    deadline = time.monotonic() + SLOW_SECONDS
    try:
        while not stop.exists() and time.monotonic() < deadline:
            time.sleep(STEP)
    except SystemExit:
        time.sleep(DYING_SECONDS)
        raise
    return []


def died_in(root: str | Path) -> int | None:
    """The pid of the worker ``dies_first`` ended, if any."""
    died = ctl(root) / "died"
    return int(died.read_text(encoding="utf-8")) if died.is_file() else None


DIES_FIRST_MAP = {"alpha": alpha, "dies_first": dies_first, "beta": beta, "gamma": gamma}
CHATTY_MAP = {"alpha": alpha, "chatty": chatty, "beta": beta, "chatty2": chatty2}
SIGNAL_MAP = {"cutter": cutter, "tripper": tripper, "idle": idle}
SLOW_TO_DIE_MAP = {"slow_to_die": slow_to_die, "idle": idle}

DIES_FIRST_ENGINE = SkillEngine(f"{__name__}:DIES_FIRST_MAP")
CHATTY_ENGINE = SkillEngine(f"{__name__}:CHATTY_MAP")
SIGNAL_ENGINE = SkillEngine(f"{__name__}:SIGNAL_MAP")
SLOW_TO_DIE_ENGINE = SkillEngine(f"{__name__}:SLOW_TO_DIE_MAP")
