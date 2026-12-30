"""Feature 0114, the re-audit of the audit fixes: what it found, pinned.

R1  a stopped worker always ends: a stop whose ``SystemExit`` was swallowed (a skill, a
    finalizer or third-party code caught it) still ends the worker within the reap wait,
    and so does a worker whose parent is gone.
R2  SIGTERM while a worker is still starting ends it through the exit handlers, with no
    traceback from the pool's initializer.
R3  a file that fell back in two workers is counted once.
R5  a cgroup path with ``..`` parts never reads above the cgroup root.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from shared.ast.context import AuditContext
from shared.offline import skills_engine
from shared.offline.selection import Selection
from shared.tools import membudget
from tests.support import audit_fixes_0114 as fix
from tests.support.fake_skills import neutral_root
from tests.support.isolated_child import agent_dirs

MIB = 1 << 20

# --- R1: a stop is bounded inside the worker --------------------------------------------

_SWALLOWS = """
import os, signal, sys, threading, time

from shared.offline import skills_engine

caught = []
signal.signal(signal.SIGTERM, skills_engine._worker_stop)
threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGTERM)).start()
end = time.monotonic() + 30
while time.monotonic() < end:
    try:
        time.sleep(0.05)
    except BaseException:
        caught.append(1)
        open(sys.argv[1], "w").close()
sys.exit(7)
"""


def test_r1_a_worker_that_swallows_its_stop_still_ends(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(agent_dirs("shared"))}
    swallowed = tmp_path / "swallowed"
    start = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-c", _SWALLOWS, str(swallowed)], env=env, timeout=25, check=False
    )
    assert swallowed.exists(), "the stop was never swallowed: the test proves nothing"
    assert done.returncode == skills_engine._STOPPED
    assert time.monotonic() - start < 20


def test_r1_the_stop_starts_the_bounded_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[Any] = []

    class _Thread:
        def __init__(self, *, target: Any, daemon: bool) -> None:
            started.append((target, daemon))

        def start(self) -> None:
            started.append("start")

    monkeypatch.setattr(skills_engine.threading, "Thread", _Thread)
    previous = signal.getsignal(signal.SIGTERM)
    try:
        with pytest.raises(SystemExit):
            skills_engine._worker_stop(signal.SIGTERM, None)
    finally:
        signal.signal(signal.SIGTERM, previous)
    assert started == [(skills_engine._exit_after_grace, True), "start"]


def test_r1_the_bounded_exit_waits_the_reap_time_then_ends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    done: list[Any] = []
    monkeypatch.setattr(skills_engine.time, "sleep", done.append)
    monkeypatch.setattr(os, "_exit", done.append)
    skills_engine._exit_after_grace()
    assert done == [skills_engine._REAP_SECONDS, skills_engine._STOPPED]


def test_r1_an_orphan_worker_ends_even_when_its_stop_is_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parents = iter([10, 1])
    done: list[Any] = []
    monkeypatch.setattr(os, "getppid", lambda: next(parents))
    monkeypatch.setattr(skills_engine.time, "sleep", lambda _s: None)
    monkeypatch.setattr(os, "kill", lambda pid, sig: done.append((pid, sig)))
    monkeypatch.setattr(skills_engine, "_exit_after_grace", lambda: done.append("bounded exit"))
    skills_engine._watch_parent(10)
    assert done == [(os.getpid(), signal.SIGTERM), "bounded exit"]


# --- R2: a stop while the worker starts --------------------------------------------------


def test_r2_a_stop_during_start_ends_the_worker_through_its_exit_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Ended(BaseException):
        pass

    def stopped(*_args: Any) -> None:
        raise SystemExit(skills_engine._STOPPED)

    def end() -> None:
        raise _Ended

    job = skills_engine._Job(fix.CHATTY_ENGINE, Selection(Path("/w"), "full", ()))
    monkeypatch.setattr(skills_engine, "_worker_setup", stopped)
    monkeypatch.setattr(skills_engine, "_end_worker", end)
    with pytest.raises(_Ended):
        skills_engine._worker_start(2, 1234, job)


# --- R3: AST faults are files, not a sum -------------------------------------------------


def _outcome(name: str, faults: set[tuple[str, str]]) -> skills_engine._Outcome:
    return skills_engine._Outcome(name, [], "", 0.0, False, (), ast_faults=frozenset(faults))


def test_r3_a_file_that_fell_back_in_two_workers_counts_once() -> None:
    tally = skills_engine._Tally("k")
    tally.add(_outcome("a", {("timeout", "/r/x.py"), ("timeout", "/r/y.py")}))
    tally.add(_outcome("b", {("timeout", "/r/y.py"), ("crash", "/r/y.py")}))
    assert tally.ast_faults == {
        ("timeout", "/r/x.py"), ("timeout", "/r/y.py"), ("crash", "/r/y.py"),
    }


def test_r3_coverage_names_the_files_behind_each_reason(tmp_path: Path) -> None:
    coverage = AuditContext.new(tmp_path).coverage
    coverage.record_fallback(tmp_path / "a.py", "timeout")
    coverage.record_fallback(tmp_path / "a.py", "timeout")
    coverage.record_fallback(tmp_path / "b.py", "too_large")
    fell = coverage.fallen_back({"timeout", "crash"})
    assert [reason for reason, _key in fell] == ["timeout"]
    assert {Path(key).name for _reason, key in fell} == {"a.py"}


def test_r3_a_task_reports_the_faults_it_added(monkeypatch: pytest.MonkeyPatch) -> None:
    old, new = ("timeout", "/r/old.py"), ("timeout", "/r/new.py")
    signals = iter([(frozenset({old}), False), (frozenset({old, new}), True)])
    monkeypatch.setattr(skills_engine, "_ast_now", lambda: next(signals))
    with neutral_root() as base:
        job = skills_engine._Job(fix.CHATTY_ENGINE, Selection(base, "full", ()))
        monkeypatch.setattr(skills_engine, "_JOB", job)
        outcome = skills_engine._task("alpha")
    assert (outcome.ast_faults, outcome.tripped) == (frozenset({new}), True)


# --- R5: a cgroup path outside the namespace root ----------------------------------------


def test_r5_parent_steps_in_the_cgroup_path_never_leave_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = tmp_path / "proc-self-cgroup"
    proc.write_text("0::/../../outside\n", encoding="ascii")
    monkeypatch.setattr(membudget, "_PROC_CGROUP", proc)
    root = tmp_path / "a" / "b" / "sys-fs-cgroup"
    root.mkdir(parents=True)
    (root / "memory.max").write_text(f"{700 * MIB}\n", encoding="ascii")
    (tmp_path / "a" / "memory.max").write_text(f"{5 * MIB}\n", encoding="ascii")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "memory.max").write_text(f"{9 * MIB}\n", encoding="ascii")
    dirs = membudget._cgroup_dirs(root, "")
    assert all(path == root or root in path.parents for path in dirs), dirs
    assert membudget.deployment_memory_limit(root) == 700 * MIB
