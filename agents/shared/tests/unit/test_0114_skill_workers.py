"""0114 P1: how many worker processes run a check's skills, and in what order.

- ``membudget.workers(limits, reserve, cap)`` = ``clamp(1, min(int(cpu), (memory - rss)
  // reserve), cap)``: the one sizing formula of the AST pool and the skill pool.
- ``skill_workers(skills, files, limits)``: 1 (the in-process loop) below
  ``MIN_PARALLEL_FILES`` files or with fewer than two skills; else
  ``min(skills, workers(limits, SKILL_WORKER_RESERVE, MAX_SKILL_WORKERS))``.
- ``submission_order(names, order)``: the names of ``order`` that are in the map, in that
  order, then the rest in map order. The cwe engine's ``order`` names only its own skills.
- With one worker the engine runs today's loop: no process is started (U9).
- ``note_reads`` lets the parent count files its workers read.
"""

from __future__ import annotations

import multiprocessing.process
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.offline.skills_engine import (
    MAX_SKILL_WORKERS,
    MIN_PARALLEL_FILES,
    SKILL_WORKER_RESERVE,
    skill_workers,
    submission_order,
)
from shared.tools import membudget
from shared.tools.file_scanner import (
    clear_caches,
    note_reads,
    read_file_safe,
    record_reads,
    recorded_reads,
    scan_code_files,
)
from shared.tools.membudget import Limits
from tests.support.fake_skills import engine_for, neutral_root, selection_of
from tests.support.runs_0114 import force_workers
from tests.unit.offline._support import write

R = SKILL_WORKER_RESERVE
BIG = 100 * R  # memory that never decides the answer
MAX = MAX_SKILL_WORKERS
FLOOR = MIN_PARALLEL_FILES


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


# --- membudget.workers -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cpus", "memory", "rss", "reserve", "cap", "expected"),
    [
        pytest.param(24.0, 1000, 0, 10, 8, 8, id="the-cap"),
        pytest.param(3.0, 1000, 0, 10, 8, 3, id="cpu-bound"),
        pytest.param(2.9, 1000, 0, 10, 8, 2, id="a-fraction-rounds-down"),
        pytest.param(0.5, 1000, 0, 10, 8, 1, id="under-one-cpu"),
        pytest.param(24.0, 55, 10, 10, 8, 4, id="memory-bound"),
        pytest.param(24.0, 15, 10, 10, 8, 1, id="no-room"),
        pytest.param(24.0, 10, 50, 10, 8, 1, id="rss-over-the-limit"),
    ],
)
def test_workers_table(
    cpus: float, memory: int, rss: int, reserve: int, cap: int, expected: int
) -> None:
    got = membudget.workers(Limits(cpus, memory, rss), reserve, cap)
    assert (type(got), got) == (int, expected)


# --- U8 ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("skills", "files", "limits", "expected"),
    [
        pytest.param(25, FLOOR - 1, Limits(24.0, BIG, 0), 1, id="small-selection"),
        pytest.param(25, 0, Limits(24.0, BIG, 0), 1, id="no-files"),
        pytest.param(1, 5000, Limits(24.0, BIG, 0), 1, id="one-skill"),
        pytest.param(0, 5000, Limits(24.0, BIG, 0), 1, id="no-skills"),
        pytest.param(25, FLOOR, Limits(24.0, BIG, 0), MAX, id="at-the-file-floor"),
        pytest.param(25, 5000, Limits(3.0, BIG, 0), 3, id="cpu-bound"),
        pytest.param(25, 5000, Limits(2.5, BIG, 0), 2, id="cpu-quota-rounds-down"),
        pytest.param(25, 5000, Limits(0.5, BIG, 0), 1, id="under-one-cpu"),
        pytest.param(25, 5000, Limits(24.0, 4 * R, R // 2), 3, id="memory-bound"),
        pytest.param(25, 5000, Limits(24.0, 2 * R, R // 2), 1, id="room-for-one"),
        pytest.param(25, 5000, Limits(24.0, R, 2 * R), 1, id="rss-over-the-limit"),
        pytest.param(4, 5000, Limits(24.0, BIG, 0), 4, id="skills-bound"),
        pytest.param(2, FLOOR, Limits(24.0, BIG, 0), 2, id="two-skills"),
        pytest.param(25, 5000, Limits(128.0, BIG, 0), MAX, id="the-cap"),
    ],
)
def test_u8_skill_workers_table(skills: int, files: int, limits: Limits, expected: int) -> None:
    got = skill_workers(skills, files, limits)
    assert (type(got), got) == (int, expected)


# --- submission order (A1) ---------------------------------------------------------------

_NAMES = ("alpha", "beta", "gamma", "delta")


@pytest.mark.parametrize(
    ("order", "expected"),
    [
        pytest.param((), list(_NAMES), id="no-order-is-map-order"),
        pytest.param(("gamma",), ["gamma", "alpha", "beta", "delta"], id="one-first"),
        pytest.param(("delta", "beta"), ["delta", "beta", "alpha", "gamma"], id="order-first"),
        pytest.param(("zeta", "beta"), ["beta", "alpha", "gamma", "delta"], id="unknown-ignored"),
    ],
)
def test_submission_order(order: tuple[str, ...], expected: list[str]) -> None:
    assert submission_order(_NAMES, order) == expected


def test_the_cwe_order_names_only_cwe_skills() -> None:
    from cwe_agent.offline_engine import ENGINE
    from cwe_agent.skills import SKILL_MAP

    assert ENGINE.order, "the cwe engine passes its measured cost order"
    assert set(ENGINE.order) <= set(SKILL_MAP), set(ENGINE.order) - set(SKILL_MAP)
    assert len(set(ENGINE.order)) == len(ENGINE.order)


# --- U9 ----------------------------------------------------------------------------------


@pytest.fixture
def no_process(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Any process a test starts through multiprocessing fails the test."""
    started: list[str] = []

    def refuse(self: multiprocessing.process.BaseProcess) -> None:
        started.append(self.name)
        raise AssertionError("W == 1 must not start a process")

    monkeypatch.setattr(multiprocessing.process.BaseProcess, "start", refuse)
    return started


@pytest.mark.parametrize("forced", [1, None], ids=["forced-to-one", "a-small-selection"])
def test_u9_one_worker_runs_in_process(
    monkeypatch: pytest.MonkeyPatch, no_process: list[str], forced: int | None
) -> None:
    asked = force_workers(monkeypatch, forced)
    pids: list[int] = []

    def reads(source_path: str) -> list:
        pids.append(os.getpid())
        for path in scan_code_files(source_path):
            read_file_safe(path)
        return []

    engine = engine_for(monkeypatch, "u9", {"one": reads, "two": reads, "three": reads})
    with neutral_root() as base:
        root = base / "repo"
        files = [write(root, f"m{i}.py", f"x = {i}\n") for i in range(3)]
        with record_reads():
            result = engine.run(selection_of(root, files))
            reads_seen = recorded_reads()
    assert len(asked) == 1, "the engine must ask skill_workers how many workers to use"
    (skills, count, limits), answer = asked[0]
    assert (skills, count, answer) == (3, 3, 1)
    assert isinstance(limits, Limits)
    assert limits.cpu_quota == membudget.cpu_quota()
    assert limits.memory_limit == membudget.deployment_memory_limit()
    assert limits.rss_now > 0
    assert result.errors == []
    assert pids == [os.getpid()] * 3
    assert no_process == []
    assert {Path(p).name for p in reads_seen} == {"m0.py", "m1.py", "m2.py"}


# --- note_reads (the parent counts what its workers read) ---------------------------------


def test_note_reads_adds_to_the_active_record_only() -> None:
    note_reads(["/nowhere/a.py"])  # outside a record: nothing to add to, no error
    with record_reads() as reads:
        note_reads(["/w/a.py", "/w/b.py"])
        note_reads(iter(["/w/b.py", "/w/c.py"]))
        assert recorded_reads() == {"/w/a.py", "/w/b.py", "/w/c.py"}
    assert reads == {"/w/a.py", "/w/b.py", "/w/c.py"}
    assert recorded_reads() == frozenset()
