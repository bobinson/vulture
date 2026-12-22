"""Real skill maps for the 0114 parallel-engine tests.

A worker process is started with ``spawn``: it imports the skill map by name and never
sees a map a test built in memory or patched. So the maps live here, in an importable
module, and their engines are ``ENGINES`` entries such as
``"tests.support.parallel_skills_0114:ENGINE"``. The engine's type comes from the first
part of the spec, so every engine here is named ``tests`` (``ENGINE.type``).

A worker is a separate process, so a test steers these skills through files, not
globals. Every file lives in ``ctl(root)`` = ``<root>/../ctl``, outside the scanned root,
so no control file is ever selected or scanned:

- ``pids/<skill>.<pid>``: written by each skill as it starts (``_traced``), so a test
  sees which process ran which skill;
- ``parent.pid``: the process that runs ``check`` (``mark_parent``). A skill that runs
  anywhere else is in a worker. There it first waits (at most ``SPREAD_SECONDS``) until
  skills of two different processes have started, so the work is spread over at least
  two workers; in the parent nothing waits, so an in-process run costs no extra time;
- ``dies`` and ``dies_once`` end their process only in a worker, so they never end the
  test. In the parent ``dies`` raises and ``dies_once`` gives ordinary rows, as a skill
  run again in process after its worker ended;
- ``budget/<skill>.<pid>``: what a worker saw of its share, as JSON (``share``);
- ``stop``: ends every slow skill (a test's clean-up writes it).

This module must not import pytest: a worker imports it.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from shared.offline.skills_engine import SkillEngine
from shared.tools import file_scanner

SkillMap = dict[str, Callable[[str], Any]]
Lines = tuple[str, ...] | None

# A copy of tests.support.fake_skills.TOKEN (that module imports pytest, which a
# worker must not load): token-shaped, so redaction must mask it.
TOKEN = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
MARK = "os.system("  # the text a finding is made of (fixture text, never run)
SPREAD_SECONDS = 5.0
STEP = 0.5  # how often a waiting skill looks again, in seconds
SLOW_SECONDS = 120.0  # a slow skill outlives every test that stops it


# --- the control folder ------------------------------------------------------------------


def ctl(root: str | Path) -> Path:
    """The control folder of the tree under ``root``."""
    return Path(root).parent / "ctl"


def mark_parent(root: str | Path) -> None:
    """Name this process as the one that runs ``check`` over ``root``."""
    folder = ctl(root)
    folder.mkdir(exist_ok=True)
    (folder / "parent.pid").write_text(str(os.getpid()), encoding="utf-8")


def _in_parent(root: str) -> bool:
    """Whether this is the process named in ``parent.pid`` (or none is named)."""
    parent = ctl(root) / "parent.pid"
    return not parent.is_file() or int(parent.read_text(encoding="utf-8")) == os.getpid()


def _entries(folder: Path) -> list[tuple[str, int, Path]]:
    """``(skill, pid, file)`` of each ``<skill>.<pid>`` file in ``folder``."""
    if not folder.is_dir():
        return []
    found = []
    for entry in sorted(folder.iterdir()):
        name, _, pid = entry.name.rpartition(".")
        found.append((name, int(pid), entry))
    return found


def ran_in(base: Path) -> dict[str, set[int]]:
    """``{skill: {pid, ...}}`` from the control folder ``base``."""
    seen: dict[str, set[int]] = {}
    for name, pid, _entry in _entries(base / "pids"):
        seen.setdefault(name, set()).add(pid)
    return seen


def budgets(base: Path) -> dict[int, dict]:
    """``{pid: share}`` from ``base/budget``."""
    return {
        pid: json.loads(entry.read_text(encoding="utf-8"))
        for _name, pid, entry in _entries(base / "budget")
    }


def _mark(root: str, folder: str, name: str, text: str = "") -> None:
    """Write ``ctl/<folder>/<name>.<pid>`` when the tree has a control folder."""
    base = ctl(root)
    if base.is_dir():
        target = base / folder
        target.mkdir(exist_ok=True)
        (target / f"{name}.{os.getpid()}").write_text(text, encoding="utf-8")


def _wait_for(done: Callable[[], bool], seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not done() and time.monotonic() < deadline:
        time.sleep(0.02)


def _spread(root: str) -> bool:
    return len({pid for _n, pid, _e in _entries(ctl(root) / "pids")}) >= 2


def _traced(name: str) -> Callable[[Callable[[str], Any]], Callable[[str], Any]]:
    """Mark the skill's start with its pid; in a worker, wait for a second process."""

    def wrap(body: Callable[[str], Any]) -> Callable[[str], Any]:
        def skill(root: str) -> Any:
            _mark(root, "pids", name)
            if not _in_parent(root):
                _wait_for(lambda: _spread(root), SPREAD_SECONDS)
            return body(root)

        skill.__name__ = skill.__qualname__ = name
        return skill

    return wrap


# --- the skills --------------------------------------------------------------------------


def _split(read: Callable[[Path], str | None]) -> Callable[[Path], Lines]:
    """A reader of lines over a reader of text."""

    def lines(path: Path) -> Lines:
        text = read(path)
        return None if text is None else tuple(text.splitlines())

    return lines


def _rows(root: str, name: str, category: str, read: Callable[[Path], Lines], start: int,
          step: int) -> list[dict]:
    """A row for each ``MARK`` line of the files ``[start::step]`` of the sorted listing."""
    rows = []
    for path in sorted(file_scanner.scan_code_files(root))[start::step]:
        for n, text in enumerate(read(path) or (), start=1):
            if MARK in text:
                rows.append({
                    "check_id": f"par.{name}", "category": category, "severity": "medium",
                    "title": f"{name} finding", "description": "a call that runs a shell command",
                    "file_path": str(path), "line_start": n, "line_end": n,
                })
    return rows


def _scan(name: str, category: str, read: Callable[[Path], Lines], start: int = 0,
          step: int = 1) -> Callable[[str], list[dict]]:
    """A skill reading the files ``[start::step]`` with ``read``."""
    return _traced(name)(lambda root: _rows(root, name, category, read, start, step))


alpha = _scan("alpha", "CWE-78", _split(file_scanner.read_file_safe))
beta = _scan("beta", "CWE-89", file_scanner.read_file_lines, 0, 2)
gamma = _scan("gamma", "CWE-22", _split(file_scanner.read_file_uncached), 1, 2)
delta = _scan("delta", "CWE-94", file_scanner.read_file_lines)


@_traced("longy")
def longy(root: str) -> dict:
    """Skips long lines (only a total) and says so; in a worker it ends after ``longer``
    has started, so notes printed as skills finish would come out of map order."""
    if not _in_parent(root):
        _wait_for(lambda: "longer" in ran_in(ctl(root)), SPREAD_SECONDS)
    return {"findings": [], "skipped_long_lines": 2, "notes": ["2 line(s) skipped"]}


@_traced("longer")
def longer(_root: str) -> dict:
    return {"findings": [], "skipped_long_lines": 1, "notes": ["1 line(s) skipped"]}


@_traced("boom")
def boom(_root: str) -> list:
    raise RuntimeError(f"failed near {TOKEN}")


@_traced("dies")
def dies(root: str) -> list:
    """Ends its worker at once, as an OOM kill would; in the parent it fails too."""
    if _in_parent(root):
        raise RuntimeError("dies refused to end the parent process")
    os._exit(1)


@_traced("dies_once")
def dies_once(root: str) -> list[dict]:
    """Ends its worker at once; in the parent it is an ordinary skill."""
    if not _in_parent(root):
        os._exit(1)
    return _rows(root, "dies_once", "CWE-77", _split(file_scanner.read_file_safe), 0, 2)


def _slow(name: str) -> Callable[[str], list]:
    """Runs until ``ctl/stop`` exists (or ``SLOW_SECONDS``). It does not watch its parent:
    a worker that outlives a killed parent is what E8 must catch."""

    @_traced(name)
    def skill(root: str) -> list:
        stop = ctl(root) / "stop"
        deadline = time.monotonic() + SLOW_SECONDS
        while not stop.exists() and time.monotonic() < deadline:
            time.sleep(STEP)
        return []

    return skill


def share() -> dict:
    """This process's limits and every budget sized from them."""
    from shared.ast import cache, pool
    from shared.tools import membudget

    return {
        "memory": membudget.deployment_memory_limit(),
        "cpu": membudget.cpu_quota(),
        "read_cache": file_scanner.read_cache_budget_bytes(),
        "model_cache": cache.budget(),
        "pool": pool.pool_size(),
    }


def _budget(name: str) -> Callable[[str], list]:
    """Parses one file (so the AST pool is built here), then records ``share()``."""

    @_traced(name)
    def skill(root: str) -> list:
        from shared.ast import cache

        cache.get_model(sorted(file_scanner.scan_code_files(root))[0])
        _mark(root, "budget", name, json.dumps(share()))
        return []

    return skill


# --- the maps and their engines ----------------------------------------------------------

# Normal rows through every reader, and two skills that skip long lines (longy before
# longer in map order, though longer ends first in a parallel run).
SKILL_MAP: SkillMap = {
    "alpha": alpha, "longy": longy, "beta": beta, "gamma": gamma, "longer": longer,
    "delta": delta,
}
RAISING_MAP: SkillMap = {"alpha": alpha, "boom": boom, "beta": beta}
DYING_MAP: SkillMap = {"alpha": alpha, "dies": dies, "beta": beta, "gamma": gamma}
DIES_ONCE_MAP: SkillMap = {"alpha": alpha, "dies_once": dies_once, "beta": beta, "gamma": gamma}
SLOW_MAP: SkillMap = {name: _slow(name) for name in ("slow1", "slow2", "slow3")}
BUDGET_MAP: SkillMap = {name: _budget(name) for name in ("budget1", "budget2", "budget3")}
ORDER = ("longer", "delta")  # a cost order: these two are submitted first

ENGINE = SkillEngine(f"{__name__}:SKILL_MAP")
ORDERED_ENGINE = SkillEngine(f"{__name__}:SKILL_MAP", order=ORDER)
RAISING_ENGINE = SkillEngine(f"{__name__}:RAISING_MAP")
DYING_ENGINE = SkillEngine(f"{__name__}:DYING_MAP")
DIES_ONCE_ENGINE = SkillEngine(f"{__name__}:DIES_ONCE_MAP")
SLOW_ENGINE = SkillEngine(f"{__name__}:SLOW_MAP")
BUDGET_ENGINE = SkillEngine(f"{__name__}:BUDGET_MAP")
