"""0114 audit fixes: regression tests, one group per finding of the audit.

1. A stopped worker cleans up: SIGTERM raises ``SystemExit`` in it, so ``atexit`` (the
   AST helpers' private temp folders) runs; a stopped pool is TERMINATED, waited on, and
   only what is left is killed; a worker whose parent went signals itself.
2. The memory set aside for each worker covers the worker AND one AST helper.
3. A worker that ends loses its skills to a fresh pool of one worker fewer, once; only
   when that pool breaks too (or would have fewer than two workers) do they run here.
4. The cgroup limits are read at this process's own cgroup (``/proc/self/cgroup``) and
   each of its ancestors, then at the root.
5. A skill's log records and Python warnings reach stderr once per run, through the
   parent, in map order: a worker's copies are sent back, not printed.
6. On Linux a worker asks the kernel for SIGTERM when its parent ends (PR_SET_PDEATHSIG);
   a platform that refuses is harmless.
7. A task that fails for a reason other than its skill (a result that cannot be sent) is
   a lost result, run again here; never an engine error.
8. (kept: the file floor of 64 is the measured choice; see ``MIN_PARALLEL_FILES``.)
9. The guide's "Memory" paragraph describes one byte-limited cache per process.
10. ``check.main`` tells a Python caller to guard its launch with ``__main__``.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import warnings
from collections.abc import Iterator
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

import pytest

from shared.offline import skills_engine
from shared.offline.selection import Selection
from shared.tools import membudget
from shared.tools.file_scanner import clear_caches
from tests.support import audit_fixes_0114 as fix
from tests.support.fake_skills import engine_for, neutral_root, selection_of
from tests.support.isolated_child import agent_dirs
from tests.support.runs_0114 import force_workers
from tests.unit.offline._support import write

MIB = 1 << 20
REPO = Path(__file__).resolve().parents[4]


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


# --- 1. a stopped worker cleans up ------------------------------------------------------


class _Proc:
    """A worker process that ends on SIGTERM unless ``stubborn``."""

    def __init__(self, stubborn: bool) -> None:
        self.stubborn = stubborn
        self.alive = True
        self.calls: list[str] = []

    def terminate(self) -> None:
        self.calls.append("terminate")
        self.alive = self.stubborn

    def kill(self) -> None:
        self.calls.append("kill")
        self.alive = False

    def is_alive(self) -> bool:
        return self.alive

    def join(self, timeout: float) -> None:
        assert 0.0 <= timeout <= skills_engine._REAP_SECONDS
        self.calls.append("join")


class _TermPool:
    def __init__(self, processes: list[_Proc]) -> None:
        self._processes = dict(enumerate(processes))
        self.calls: list[str] = []

    def terminate_workers(self) -> None:
        self.calls.append("terminate_workers")
        for process in self._processes.values():
            process.terminate()

    def kill_workers(self) -> None:  # never: after terminate_workers it would see no process
        self.calls.append("kill_workers")


def test_1_a_stopped_pool_is_terminated_waited_on_and_only_the_rest_killed() -> None:
    polite, stubborn = _Proc(stubborn=False), _Proc(stubborn=True)
    pool = _TermPool([polite, stubborn])
    skills_engine._stop(pool, clean=False)
    assert pool.calls == ["terminate_workers"]
    assert polite.calls == ["terminate", "join"]
    assert stubborn.calls == ["terminate", "join", "kill", "join"]


def test_1_the_parent_watch_signals_its_own_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    parents = iter([10, 1])
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "getppid", lambda: next(parents))
    monkeypatch.setattr(skills_engine.time, "sleep", lambda _s: None)
    monkeypatch.setattr(os, "kill", lambda pid, sig: sent.append((pid, sig)))
    monkeypatch.setattr(skills_engine, "_exit_after_grace", lambda: None)
    skills_engine._watch_parent(10)
    assert sent == [(os.getpid(), signal.SIGTERM)]


def test_1_sigterm_in_a_worker_is_system_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second SIGTERM (the pool's own terminate of a broken pool) must not cut the exit
    handlers short: from the first on, SIGTERM is ignored (SIGKILL still bounds it)."""
    monkeypatch.setattr(skills_engine, "_exit_after_grace", lambda: None)
    previous = signal.getsignal(signal.SIGTERM)
    try:
        with pytest.raises(SystemExit):
            skills_engine._worker_stop(signal.SIGTERM, None)
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_1_a_worker_installs_the_sigterm_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Thread:
        def __init__(self, **_kw: Any) -> None:
            pass

        def start(self) -> None:
            pass

    asked: list[int] = []
    job = skills_engine._Job(fix.CHATTY_ENGINE, Selection(Path("/w"), "full", ()))
    monkeypatch.setattr(skills_engine.threading, "Thread", _Thread)
    monkeypatch.setattr(skills_engine, "_parent_death_signal", lambda: asked.append(1))
    monkeypatch.setattr(skills_engine, "_JOB", None)
    monkeypatch.setattr(skills_engine, "_WORKER_SCOPE", None)
    previous = signal.getsignal(signal.SIGTERM)
    try:
        skills_engine._worker_start(2, 1234, job)
        assert signal.getsignal(signal.SIGTERM) is skills_engine._worker_stop
    finally:
        signal.signal(signal.SIGTERM, previous)
        membudget.set_process_share(1)
    assert asked == [1]


def test_1_a_task_stopped_mid_skill_runs_the_exit_handlers_then_ends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import atexit

    done: list[str] = []

    class _Ended(BaseException):
        pass

    def stopped(_name: str) -> None:
        raise SystemExit(2)

    def end(code: int) -> None:
        done.append(f"exit {code}")
        raise _Ended

    monkeypatch.setattr(skills_engine, "_run_task", stopped)
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: done.append("atexit"))
    monkeypatch.setattr(os, "_exit", end)
    with pytest.raises(_Ended):
        skills_engine._task("alpha")
    assert done == ["atexit", "exit 2"]


# --- 2. the reserve covers a worker and its AST helper ----------------------------------


def test_2_the_reserve_covers_a_worker_and_one_ast_helper() -> None:
    assert skills_engine.SKILL_WORKER_RESERVE >= (
        skills_engine.SKILL_WORKER_PEAK + skills_engine.AST_HELPER_PEAK
    )
    assert skills_engine.SKILL_WORKER_PEAK == 679 * MIB  # measured, 44k-file tree
    assert skills_engine.AST_HELPER_PEAK == 58 * MIB  # measured, same run
    assert skills_engine.AST_HELPER_PEAK > 0


# --- 3. lost skills go to a fresh, smaller pool first -----------------------------------


def _outcome(name: str) -> Any:
    return skills_engine._Outcome(name, [], "", 0.0, False, ())


class _Pools:
    """``_pool_outcomes`` answering from a script: each call takes the next answer."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[list[str], int]] = []

    def __call__(self, _job: Any, names: list[str], workers: int) -> dict:
        self.calls.append((list(names), workers))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return {name: _outcome(name) for name in names if name in answer}


def _job() -> Any:
    return skills_engine._Job(fix.CHATTY_ENGINE, Selection(Path("/w"), "full", ()))


NAMES = ["a", "b", "c", "d"]


def test_3_lost_skills_run_once_more_in_a_pool_of_one_worker_fewer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pools = _Pools({"a", "c"}, {"b", "d"})
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    found = skills_engine._from_pool("k", _job(), NAMES, 3)
    assert pools.calls == [(NAMES, 3), (["b", "d"], 2)]
    assert set(found) == set(NAMES)
    assert capsys.readouterr().err.splitlines() == [
        "k: a worker process ended; 2 skill(s) ran again in 2 worker processes"
    ]


def test_3_a_second_broken_pool_leaves_the_rest_to_this_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pools = _Pools({"a"}, {"b"})
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    found = skills_engine._from_pool("k", _job(), NAMES, 4)
    assert pools.calls == [(NAMES, 4), (["b", "c", "d"], 3)]
    assert set(found) == {"a", "b"}
    assert capsys.readouterr().err.splitlines() == [
        "k: a worker process ended; 2 skill(s) ran again in one process"
    ]


@pytest.mark.parametrize("answer", [OSError("no sem_open"), NotImplementedError("no")])
def test_3_a_second_pool_that_cannot_start_leaves_the_rest_here(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answer: Exception
) -> None:
    pools = _Pools({"a", "b"}, answer)
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    found = skills_engine._from_pool("k", _job(), NAMES, 3)
    assert set(found) == {"a", "b"}
    assert capsys.readouterr().err.splitlines() == [
        "k: a worker process ended; 2 skill(s) ran again in one process"
    ]


def test_3_no_fresh_pool_of_fewer_than_two_workers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pools = _Pools({"a"})
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    found = skills_engine._from_pool("k", _job(), ["a", "b"], 2)
    assert pools.calls == [(["a", "b"], 2)]
    assert set(found) == {"a"}
    assert capsys.readouterr().err.splitlines() == [
        "k: a worker process ended; 1 skill(s) ran again in one process"
    ]


def test_3_a_pool_that_lost_nothing_says_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pools = _Pools(set(NAMES))
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    assert set(skills_engine._from_pool("k", _job(), NAMES, 3)) == set(NAMES)
    assert pools.calls == [(NAMES, 3)]
    assert capsys.readouterr().err == ""


# --- 4. the process's own cgroup --------------------------------------------------------


def _cgroup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lines: str) -> Path:
    """A fake ``/proc/self/cgroup`` holding ``lines``; a fresh cgroup root."""
    proc = tmp_path / "proc-self-cgroup"
    proc.write_text(lines, encoding="ascii")
    monkeypatch.setattr(membudget, "_PROC_CGROUP", proc)
    root = tmp_path / "sys-fs-cgroup"
    root.mkdir()
    return root


def _put(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="ascii")


def test_4_v2_memory_is_read_at_the_own_cgroup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _cgroup(tmp_path, monkeypatch, "0::/kubepods/pod1/ctr\n")
    _put(root / "memory.max", "max")
    _put(root / "kubepods/pod1/ctr/memory.max", str(512 * MIB))
    assert membudget.deployment_memory_limit(root) == 512 * MIB


def test_4_v2_memory_takes_the_smallest_ancestor_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _cgroup(tmp_path, monkeypatch, "0::/kubepods/pod1/ctr\n")
    _put(root / "kubepods/pod1/ctr/memory.max", "max")
    _put(root / "kubepods/pod1/memory.max", str(300 * MIB))
    _put(root / "kubepods/memory.max", str(900 * MIB))
    assert membudget.deployment_memory_limit(root) == 300 * MIB


def test_4_v2_memory_falls_back_to_the_root_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _cgroup(tmp_path, monkeypatch, "0::/not/mounted/here\n")
    _put(root / "memory.max", str(700 * MIB))
    assert membudget.deployment_memory_limit(root) == 700 * MIB


def test_4_v2_cpu_is_read_at_the_own_cgroup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _cgroup(tmp_path, monkeypatch, "0::/svc.slice/vulture.service\n")
    _put(root / "cpu.max", "max 100000")
    _put(root / "svc.slice/vulture.service/cpu.max", "150000 100000")
    monkeypatch.setattr(os, "process_cpu_count", lambda: 16)
    assert membudget.cpu_quota(root) == pytest.approx(1.5)


def test_4_v1_controllers_are_read_at_their_own_cgroup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _cgroup(
        tmp_path, monkeypatch,
        "12:pids:/docker/abc\n4:memory:/docker/abc\n3:cpu,cpuacct:/docker/abc\n",
    )
    _put(root / "memory/docker/abc/memory.limit_in_bytes", str(256 * MIB))
    _put(root / "memory/memory.limit_in_bytes", str(1 << 62))
    _put(root / "cpu/docker/abc/cpu.cfs_quota_us", "250000")
    _put(root / "cpu/docker/abc/cpu.cfs_period_us", "100000")
    monkeypatch.setattr(os, "process_cpu_count", lambda: 16)
    assert membudget.deployment_memory_limit(root) == 256 * MIB
    assert membudget.cpu_quota(root) == pytest.approx(2.5)


@pytest.mark.parametrize("lines", ["", "garbage\n", "0::\n", "0::/\n"])
def test_4_an_unhelpful_proc_file_reads_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lines: str
) -> None:
    root = _cgroup(tmp_path, monkeypatch, lines)
    _put(root / "memory.max", str(640 * MIB))
    assert membudget.deployment_memory_limit(root) == 640 * MIB


def test_4_a_missing_proc_file_reads_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "sys-fs-cgroup"
    _put(root / "memory.max", str(320 * MIB))
    monkeypatch.setattr(membudget, "_PROC_CGROUP", tmp_path / "absent")
    assert membudget.deployment_memory_limit(root) == 320 * MIB


# --- 5. log records and warnings: once, through the parent ------------------------------


def _chatty_job(base: Path) -> skills_engine._Job:
    root = base / "repo"
    files = tuple(write(root, f"m{i}.py", "x = 1\n") for i in range(3))
    return skills_engine._Job(fix.CHATTY_ENGINE, Selection(root, "full", files))


def test_5_a_worker_task_sends_its_records_back_and_prints_none(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    with neutral_root() as base:
        monkeypatch.setattr(skills_engine, "_JOB", _chatty_job(base))
        outcome = skills_engine._task("chatty")
    out, err = capfd.readouterr()
    assert (out, err) == ("", "")
    texts = [text for _name, _level, text in outcome.logs]
    assert fix.LOG_LINE in texts
    assert any(fix.WARN_LINE in text for text in texts)


def test_5_the_parent_prints_each_distinct_record_once_in_map_order(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    log = logging.getLogger("tests.audit_fixes_0114.unit")

    def warn() -> None:  # one place: the same warning text from both skills
        warnings.warn("a python warning", UserWarning, stacklevel=1)

    def first(_root: str) -> list:
        log.warning("one")
        log.warning("shared")
        return []

    def second(_root: str) -> list:
        log.warning("shared")
        warn()
        return []

    def third(_root: str) -> list:
        warn()
        log.warning("three")
        return []

    force_workers(monkeypatch, 1)
    engine = engine_for(monkeypatch, "fix5", {"a": first, "b": second, "c": third})
    with neutral_root() as base, caplog.at_level(logging.WARNING):
        root = base / "repo"
        result = engine.run(selection_of(root, [write(root, "m.py", "x = 1\n")]))
    assert result.errors == []
    texts = [
        "warning" if "a python warning" in r.getMessage() else r.getMessage()
        for r in caplog.records
        if r.name in ("tests.audit_fixes_0114.unit", "py.warnings")
    ]
    assert texts == ["one", "shared", "warning", "three"]


def test_5_tally_reemits_records_by_their_logger_and_level(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tally = skills_engine._Tally("k")
    logs = (("tests.fix5.a", logging.WARNING, "w1"), ("tests.fix5.b", logging.ERROR, "e1"))
    first = skills_engine._Outcome("s1", [], "", 0.0, False, (), logs=logs)
    second = skills_engine._Outcome("s2", [], "", 0.0, False, (), logs=logs[1:])
    with caplog.at_level(logging.WARNING):
        tally.add(first)
        tally.add(second)
    assert [(r.name, r.levelno, r.getMessage()) for r in caplog.records] == list(logs)


def test_5_a_truncation_warning_is_logged_once_per_process_until_cleared(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from shared.tools import file_scanner

    for i in range(6):
        write(tmp_path, f"m{i}.py", "x = 1\n")
    with caplog.at_level(logging.WARNING):
        file_scanner.scan_code_files(str(tmp_path), max_files=3)
        file_scanner.scan_code_files(str(tmp_path), extensions=frozenset({".py"}), max_files=3)
    cut = [r for r in caplog.records if "scan_truncated" in r.getMessage()]
    assert len(cut) == 1, [r.getMessage() for r in cut]
    assert file_scanner.warned_truncations() == {cut[0].getMessage()}
    clear_caches()
    assert file_scanner.warned_truncations() == frozenset()


def test_5_a_worker_never_repeats_a_warning_its_parent_printed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from shared.tools import file_scanner

    for i in range(6):
        write(tmp_path, f"m{i}.py", "x = 1\n")
    with caplog.at_level(logging.WARNING):
        file_scanner.scan_code_files(str(tmp_path), max_files=3)
    printed = file_scanner.warned_truncations()
    assert len(printed) == 1
    job = skills_engine._Job(fix.CHATTY_ENGINE, Selection(tmp_path, "full", ()), printed)
    clear_caches()  # a fresh worker: nothing walked, nothing warned
    caplog.clear()
    monkeypatch.setattr(skills_engine.threading, "Thread", lambda **_kw: type(
        "T", (), {"start": lambda self: None})())
    monkeypatch.setattr(skills_engine.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(skills_engine, "_parent_death_signal", lambda: None)
    monkeypatch.setattr(skills_engine, "_JOB", None)
    monkeypatch.setattr(skills_engine, "_WORKER_SCOPE", None)
    try:
        skills_engine._worker_start(2, os.getppid(), job)
    finally:
        membudget.set_process_share(1)
    with caplog.at_level(logging.WARNING):
        file_scanner.scan_code_files(str(tmp_path), max_files=3)
    assert [r for r in caplog.records if "scan_truncated" in r.getMessage()] == []


def test_5_an_engine_job_carries_what_the_parent_warned(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from shared.tools import file_scanner

    jobs: list[Any] = []
    monkeypatch.setattr(file_scanner, "warned_truncations", lambda: frozenset({"w"}))
    monkeypatch.setattr(skills_engine, "_run", lambda _t, job, _m: jobs.append(job))
    engine = engine_for(monkeypatch, "fix5job", {"a": len})
    engine.run(selection_of(tmp_path, [write(tmp_path, "m.py", "x = 1\n")]))
    assert [job.warned for job in jobs] == [frozenset({"w"})]


# --- 6. PR_SET_PDEATHSIG ----------------------------------------------------------------

_PDEATHSIG = """
import ctypes, sys
sys.path[:0] = sys.argv[1:]
from shared.offline import skills_engine
skills_engine._parent_death_signal()
sig = ctypes.c_int(0)
ctypes.CDLL(None, use_errno=True).prctl(2, ctypes.byref(sig))  # PR_GET_PDEATHSIG
print(sig.value)
"""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux")
def test_6_a_linux_worker_asks_for_sigterm_when_its_parent_ends() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _PDEATHSIG, *agent_dirs("shared")],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert int(proc.stdout.strip()) == signal.SIGTERM


def test_6_a_platform_that_refuses_prctl_is_harmless(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("no libc here")

    monkeypatch.setattr(ctypes, "CDLL", refuse)
    skills_engine._parent_death_signal()  # no raise


def test_6_off_linux_nothing_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes

    monkeypatch.setattr(skills_engine.sys, "platform", "darwin")
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: pytest.fail("prctl off Linux"))
    skills_engine._parent_death_signal()


# --- 7. a task that failed outside its skill is a lost result ---------------------------


class _Future:
    def __init__(self, error: BaseException | None) -> None:
        self.error = error

    def result(self) -> str:
        if self.error is not None:
            raise self.error
        return "outcome"


def test_7_any_task_failure_is_a_lost_result() -> None:
    futures = {
        "ok": _Future(None),
        "lost": _Future(BrokenProcessPool("a worker ended")),
        "unpicklable": _Future(TypeError("cannot pickle '_thread.lock' object")),
        "resolve": _Future(KeyError("skill")),
    }
    assert skills_engine._collect(futures) == {"ok": "outcome"}


def test_7_a_lost_result_runs_again_here(monkeypatch: pytest.MonkeyPatch) -> None:
    pools = _Pools({"a"}, {"b"})  # c never comes back from either pool
    monkeypatch.setattr(skills_engine, "_pool_outcomes", pools)
    ran: list[str] = []

    def skill(name: str) -> Any:
        def run(_root: str) -> list:
            ran.append(name)
            return []

        return run

    force_workers(monkeypatch, 3)
    engine = engine_for(monkeypatch, "fix7", {n: skill(n) for n in "abc"})
    monkeypatch.setattr(skills_engine, "_worker_count", lambda _job, _n: 3)
    with neutral_root() as base:
        root = base / "repo"
        result = engine.run(selection_of(root, [write(root, "m.py", "x = 1\n")]))
    assert result.errors == []
    assert ran == ["c"]


# --- 9, 10. the guide and the docstring -------------------------------------------------


def _memory_paragraph() -> str:
    text = (REPO / "docs/guides/cli_usage.md").read_text(encoding="utf-8")
    start = text.index("**Memory")
    return " ".join(text[start:text.index("\n\n", start)].split())


def test_9_the_memory_paragraph_describes_one_byte_limited_cache_per_process() -> None:
    paragraph = _memory_paragraph()
    for stale in ("1,024", "1.6 GB", "two caches"):
        assert stale not in paragraph, stale
    for fact in ("64", "256 MiB", "8 worker processes", "4.7 GB", "44,000", "24 CPUs"):
        assert fact in paragraph, fact


def test_10_check_main_tells_a_python_caller_to_guard_its_launch() -> None:
    from shared.offline.check import main

    doc = main.__doc__ or ""
    assert 'if __name__ == "__main__":' in doc
    assert "spawn" in doc



# --- A. a pool whose manager thread cannot start (a pids limit) ---------------------------


def test_a_a_pool_with_no_thread_to_spare_runs_in_process_with_one_note(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from concurrent.futures import process

    from tests.support import parallel_skills_0114 as par

    def no_thread(_self: object) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(process._ExecutorManagerThread, "start", no_thread)
    force_workers(monkeypatch, 3)
    with neutral_root() as base:
        root = base / "repo"
        files = [write(root, f"m{i}.py", f"{par.MARK}x)\n") for i in range(70)]
        result = par.ENGINE.run(selection_of(root, files))
    assert result.errors == []
    notes = [line for line in capsys.readouterr().err.splitlines() if "one process" in line]
    assert notes == ["tests: running skills in one process: RuntimeError: can't start new thread"]
    assert len(result.findings) == 70 * 3  # alpha, gamma+beta (halves), delta


# --- F. the read cache is emptied when the last running audit ends -----------------------


def test_f_the_last_audit_to_end_empties_the_read_cache(tmp_path: Path) -> None:
    from shared.tools import file_scanner

    path = write(tmp_path, "a.py", "x = 1\n")
    first, second = file_scanner.audit_reads(), file_scanner.audit_reads()
    first.__enter__()
    second.__enter__()
    file_scanner.read_file_safe(path)
    held = file_scanner.read_cache_held_bytes()
    assert held > 0
    first.__exit__(None, None, None)
    assert file_scanner.read_cache_held_bytes() == held, "another audit is still running"
    second.__exit__(None, None, None)
    assert file_scanner.read_cache_held_bytes() == 0


def test_f_an_audit_that_raises_still_counts_as_ended(tmp_path: Path) -> None:
    from shared.tools import file_scanner

    path = write(tmp_path, "a.py", "x = 1\n")
    with pytest.raises(ValueError), file_scanner.audit_reads():
        file_scanner.read_file_safe(path)
        raise ValueError("boom")
    assert file_scanner.read_cache_held_bytes() == 0


def test_f_a_server_audit_leaves_no_read_cache_behind(tmp_path: Path) -> None:
    from shared import audit_runner
    from shared.tools import file_scanner

    for i in range(3):
        write(tmp_path, f"m{i}.py", "import os\nos.system(x)\n")
    held: list[int] = []

    def skill(source_path: str) -> dict:
        for path in file_scanner.scan_code_files(source_path):
            file_scanner.read_file_safe(path)
        held.append(file_scanner.read_cache_held_bytes())
        return {"findings": []}

    events = list(audit_runner.run_combined_audit(
        run_id="f-cache", source_path=str(tmp_path), categories=["c"],
        skill_map={"c": skill}, skill_tools=[], instructions="i", use_llm=False,
    ))
    assert events and held and held[0] > 0
    assert file_scanner.read_cache_held_bytes() == 0


# --- G. one AST audit per worker ----------------------------------------------------------


def test_g_a_worker_enters_one_ast_audit_for_all_its_tasks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from shared.ast import context

    entered: list[str] = []
    real_enter = context.enter

    def enter(root: Any) -> Any:
        entered.append(str(root))
        return real_enter(root)

    with neutral_root() as base:
        job = _chatty_job(base)
        monkeypatch.setattr(context, "enter", enter)
        monkeypatch.setattr(skills_engine.threading, "Thread", lambda **_kw: type(
            "T", (), {"start": lambda self: None})())
        monkeypatch.setattr(skills_engine.signal, "signal", lambda *_args: None)
        monkeypatch.setattr(skills_engine, "_parent_death_signal", lambda: None)
        monkeypatch.setattr(skills_engine, "_JOB", None)
        monkeypatch.setattr(skills_engine, "_WORKER_SCOPE", None)
        token = None
        try:
            skills_engine._worker_start(2, os.getppid(), job)
            token = skills_engine._WORKER_AUDIT
            audit = context.current()
            for name in ("alpha", "chatty", "beta"):
                skills_engine._task(name)
                assert context.current() is audit, "a task left or replaced the worker's audit"
        finally:
            membudget.set_process_share(1)
            if token is not None:
                context.leave(token)
    assert entered == [str(job.root)]


def test_g_each_task_reports_only_its_own_ast_faults(monkeypatch: pytest.MonkeyPatch) -> None:
    one, two = frozenset({("timeout", "a")}), frozenset({("timeout", "a"), ("crash", "b")})
    signals = iter([(frozenset(), False), (one, False), (one, False), (two, True)])
    monkeypatch.setattr(skills_engine, "_ast_now", lambda: next(signals))
    with neutral_root() as base:
        monkeypatch.setattr(skills_engine, "_JOB", _chatty_job(base))
        first = skills_engine._task("alpha")
        second = skills_engine._task("beta")
    assert (first.ast_faults, first.tripped) == (one, False)
    assert (second.ast_faults, second.tripped) == (two - one, True)
