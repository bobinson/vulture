"""0114 P1: the pool's defensive paths, run in this process so coverage sees them.

The frozen E2E cases drive these paths through real worker processes, where the
coverage of the test process cannot follow (a killed or ``os._exit``ed worker saves
nothing). Here each piece is called directly:

- ``_submit`` stops at a pool that broke while tasks were being sent;
- ``_stop`` terminates an unfinished pool's workers and reaps each within the bound;
- ``_watch_parent`` signals the worker once its parent changed;
- ``_task`` runs one skill as a worker does and sends back what it read;
- ``_collect``: a task with no result (a dead worker, any other task failure) is lost;
- ``_cut_paths`` / ``_unread``: a selected file a worker's walk cut is ``truncated``;
- ``_worker_count``: a map built in memory (no module spec) never goes to a pool.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

import pytest

from shared.offline import skills_engine
from shared.offline.selection import Selection
from shared.tools import run_scope
from shared.tools.file_scanner import clear_caches
from tests.support import parallel_skills_0114 as par
from tests.support.fake_skills import engine_for, neutral_root
from tests.support.runs_0114 import force_workers
from tests.unit.offline._support import write


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


class _BreaksOnSecond:
    """A pool whose second ``submit`` finds it broken."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def submit(self, _fn: Any, name: str) -> str:
        if self.sent:
            raise BrokenProcessPool("a worker ended")
        self.sent.append(name)
        return f"future-{name}"


def test_submit_stops_at_a_broken_pool() -> None:
    futures = skills_engine._submit(_BreaksOnSecond(), ["a", "b", "c"])
    assert futures == {"a": "future-a"}


class _Process:
    def __init__(self) -> None:
        self.waits: list[float] = []

    def join(self, timeout: float) -> None:
        self.waits.append(timeout)

    def is_alive(self) -> bool:
        return False


class _Pool:
    def __init__(self, processes: dict[int, _Process] | None) -> None:
        self._processes = processes
        self.calls: list[str] = []

    def terminate_workers(self) -> None:
        self.calls.append("terminate")

    def shutdown(self, wait: bool) -> None:
        self.calls.append(f"shutdown wait={wait}")


def test_stop_terminates_and_reaps_an_unfinished_pool() -> None:
    processes = {1: _Process(), 2: _Process()}
    pool = _Pool(processes)
    skills_engine._stop(pool, clean=False)
    assert pool.calls == ["terminate"]
    for process in processes.values():
        assert len(process.waits) == 1
        assert 0.0 <= process.waits[0] <= skills_engine._REAP_SECONDS


def test_stop_of_a_pool_with_no_process_only_terminates() -> None:
    pool = _Pool({})
    skills_engine._stop(pool, clean=False)
    assert pool.calls == ["terminate"]


def test_stop_shuts_a_finished_pool_down_cleanly() -> None:
    pool = _Pool({1: _Process()})
    skills_engine._stop(pool, clean=True)
    assert pool.calls == ["shutdown wait=True"]


class _Exited(Exception):
    pass


def test_watch_parent_stops_the_worker_once_the_parent_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import signal

    parents = iter([10, 10, 1])
    slept: list[float] = []

    def signal_now(pid: int, sig: int) -> None:
        raise _Exited(pid, sig)

    monkeypatch.setattr(os, "getppid", lambda: next(parents))
    monkeypatch.setattr(skills_engine.time, "sleep", slept.append)
    monkeypatch.setattr(os, "kill", signal_now)
    with pytest.raises(_Exited) as ended:
        skills_engine._watch_parent(10)
    assert ended.value.args == (os.getpid(), signal.SIGTERM)
    assert slept == [skills_engine._WATCH_SECONDS] * 2


def test_a_task_runs_one_skill_as_a_worker_does(monkeypatch: pytest.MonkeyPatch) -> None:
    with neutral_root() as base:
        root = base / "repo"
        files = tuple(write(root, f"m{i}.py", f"{par.MARK}x)\n") for i in range(3))
        job = skills_engine._Job(par.ENGINE, Selection(root, "full", files))
        monkeypatch.setattr(skills_engine, "_JOB", job)
        outcome = skills_engine._task("alpha")
    assert (outcome.name, outcome.error) == ("alpha", "")
    assert len(outcome.rows) == 3
    assert outcome.reads == {str(path) for path in files}
    assert (outcome.ast_faults, outcome.tripped, outcome.cut) == (frozenset(), False, frozenset())


def test_cut_paths_are_the_selected_files_a_walk_cut_after_the_mark(tmp_path: Path) -> None:
    files = tuple(tmp_path / name for name in ("a.py", "b.py", "c.py"))
    selection = Selection(tmp_path, "full", files)
    mark = run_scope.truncation_mark()
    assert skills_engine._cut_paths(selection, mark) == frozenset()
    run_scope.note_truncated(tmp_path, lambda _path: True, files[:1])
    assert skills_engine._cut_paths(selection, mark) == {str(files[1]), str(files[2])}


def test_a_file_a_worker_cut_is_truncated(tmp_path: Path) -> None:
    from shared.offline.selection import TRUNCATED

    files = (write(tmp_path, "a.py", "x = 1\n"), write(tmp_path, "b.py", "y = 2\n"))
    selection = Selection(tmp_path, "full", files)
    outside, entries = skills_engine._unread(selection, run_scope.truncation_mark(), {str(files[0])})
    assert outside == 1
    assert entries == [{"path": "a.py", "reason": TRUNCATED}]


class _Future:
    def __init__(self, error: BaseException | None) -> None:
        self.error = error

    def result(self) -> str:
        if self.error is not None:
            raise self.error
        return "outcome"


def test_collect_keeps_results_and_loses_every_failed_task() -> None:
    futures = {
        "ok": _Future(None),
        "lost": _Future(BrokenProcessPool("a worker ended")),
        "bad": _Future(TypeError("cannot unpickle")),
    }
    assert skills_engine._collect(futures) == {"ok": "outcome"}


def test_a_map_built_in_memory_never_goes_to_a_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    force_workers(monkeypatch, 4)
    files = tuple(Path(f"/w/m{i}.py") for i in range(skills_engine.MIN_PARALLEL_FILES))
    selection = Selection(Path("/w"), "full", files)
    in_memory = engine_for(monkeypatch, "pool0114", {"a": len, "b": len})
    skills_engine.resolve(in_memory.skills)
    assert skills_engine._worker_count(skills_engine._Job(in_memory, selection), 2) == 1
    assert skills_engine._worker_count(skills_engine._Job(par.ENGINE, selection), 2) == 4


def test_worker_start_watches_the_parent_takes_its_share_and_keeps_the_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from shared.tools import membudget

    started: list[tuple[Any, tuple]] = []

    class _Thread:
        def __init__(self, target: Any, args: tuple, daemon: bool) -> None:
            assert daemon, "the parent watch must never keep a worker alive"
            self.call = (target, args)

        def start(self) -> None:
            started.append(self.call)

    job = skills_engine._Job(par.ENGINE, Selection(Path("/w"), "full", ()))
    memory = membudget.deployment_memory_limit()
    monkeypatch.setattr(skills_engine.threading, "Thread", _Thread)
    monkeypatch.setattr(skills_engine.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(skills_engine, "_parent_death_signal", lambda: None)
    monkeypatch.setattr(skills_engine, "_JOB", None)
    monkeypatch.setattr(skills_engine, "_WORKER_SCOPE", None)
    try:
        skills_engine._worker_start(4, 1234, job)
        assert membudget.deployment_memory_limit() == memory // 4
    finally:
        membudget.set_process_share(1)
    assert started == [(skills_engine._watch_parent, (1234,))]
    assert skills_engine._JOB is job


def test_the_model_cache_budget_follows_the_limit_of_now() -> None:
    from shared.ast import cache
    from shared.ast.pool import model_cache_budget
    from shared.tools import membudget

    whole = cache.budget()
    assert whole == model_cache_budget(membudget.deployment_memory_limit())
    membudget.set_process_share(4)
    try:
        assert cache.budget() == model_cache_budget(membudget.deployment_memory_limit())
    finally:
        membudget.set_process_share(1)
    assert cache.budget() == whole


def test_a_text_only_store_never_replaces_stored_lines(tmp_path: Path) -> None:
    """The race of two readers: one stored text and lines; the other, which read the text
    on a miss a moment earlier, stores text only. The lines stay."""
    from shared.tools import file_scanner

    path = write(tmp_path, "a.py", "x = 1\ny = 2\n")
    lines = file_scanner._splitlines_cached(str(path), file_scanner.MAX_FILE_SIZE)
    held = file_scanner.read_cache_held_bytes()
    key = (str(path), file_scanner.MAX_FILE_SIZE)
    text = "x = 1\ny = 2\n"
    file_scanner._READ_CACHE._put(key, file_scanner._ReadEntry(text, None, len(text)))
    assert file_scanner.read_cache_held_bytes() == held
    assert file_scanner._READ_CACHE._get(key).lines == lines
