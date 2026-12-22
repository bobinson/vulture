"""A generic engine of `vulture check` over an agent's skill map (design §4.2).

``SkillEngine("cwe_agent.skills:SKILL_MAP")`` runs each skill of the map on the
selected files in map order, finalizes the rows as a server audit does, makes
their paths root-relative, and measures which selected files no skill read.

- Engine errors (exit 2): the map cannot be imported, the AST audit context
  cannot be entered, a skill raises (after ``retry_skill``), finalize raises.
  Each is one line ``"<type> ... failed: " + exception_detail(exc)`` (redacted,
  at most 200 characters). After a failed finalize the engine reports no rows.
- ``partial`` (a status; the exit code does not change): the selection lists
  an unreadable folder, a selected file was not read for a reason of its own
  (``too_large``, ``minified``, ``truncated``, ``unreadable``, or ``deleted``
  during the run), a skill skipped long lines, or the AST tier fell back to
  regex for a fault of its worker pool.

Parallel skills (feature 0114): ``skill_workers`` decides how many processes
run the skills. With one (a selection under ``MIN_PARALLEL_FILES`` files, one
skill, or a box with no room) the skills run here, one after another, as
before. With more, each skill is one task of a ``spawn`` process pool; an
engine's ``order`` (slowest first) decides what is sent first, and the results
are merged in map order, so the report is the in-process report. Each worker
takes its share of the memory and CPU limits (``membudget.set_process_share``)
and ends itself when its parent goes (``PR_SET_PDEATHSIG`` on Linux, and a watch
thread everywhere). Workers never write to stderr: a worker sends back the log
records and Python warnings of its task, and the parent prints every note and
each distinct record, once, in map order (a run in one process prints them the
same way). A pool that cannot start runs the skills here with one note. The
skills a pool did not give back (a worker that ended, a result that could not
be sent) run once more in a fresh pool of one worker fewer, and here only when
that pool fails too or would have fewer than two workers; one note says so. A
stopped parent sends its workers SIGTERM, which ends each through its exit
handlers (the AST helpers and their temp folders go with it), waits for them,
and kills only those still running.

Heavy modules (the audit runner, the AST context, the process pool) are
imported only once there is a file to check, so a hook with nothing staged
pays for none of them.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import time
import warnings
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from dataclasses import dataclass, field, replace
from functools import cache, partial
from pathlib import Path
from typing import Any, NoReturn, get_args

from shared.offline.engines import EngineResult, failed, resolve
from shared.offline.output import note
from shared.offline.selection import (
    DELETED,
    MINIFIED,
    TOO_LARGE,
    TRUNCATED,
    UNREADABLE,
    Selection,
    root_relative,
)
from shared.tools import file_scanner, membudget, run_scope

_MAX_DETAIL = 200
_MIB = 1 << 20

# Feature 0114 P1: when the skills run in a pool of worker processes.
# Below this many selected files the skills run here. Measured (cwe, 24 CPUs, median of 3
# runs, one process vs 8 workers): juice-shop's first 32 .ts/.js files 1.37 s vs 0.93 s, 64
# files 1.78 s vs 1.23 s, 256 files 4.60 s vs 1.77 s; trees of 4-line files: 64 files 0.90 s
# vs 1.07 s, 256 files 2.26 s vs 2.66 s. Real code gains from 32 files on; only trees of tiny
# files lose (0.2 to 0.4 s), and a floor high enough to spare them would cost real code
# seconds. (The frozen 0114 tests force a pool on 70 tiny files, so a byte floor is not used.)
MIN_PARALLEL_FILES = 64
MAX_SKILL_WORKERS = 8  # past 8 workers the longest skill decides the time
# The memory set aside for each worker covers the worker and one AST helper at their measured
# peaks (VmHWM) on a 44k-file tree, 8 workers with full cache shares: 679 MiB + 58 MiB =
# 737 MiB, rounded up to 768 MiB.
SKILL_WORKER_PEAK = 679 * _MIB
AST_HELPER_PEAK = 58 * _MIB
SKILL_WORKER_RESERVE = 768 * _MIB
_WATCH_SECONDS = 0.5  # how often a worker checks that its parent is still there
_REAP_SECONDS = 2.0  # how long a stopped run waits for its workers, after SIGTERM and SIGKILL
_STOPPED = 2  # a worker's exit code after SIGTERM
_PR_SET_PDEATHSIG = 1  # linux/prctl.h
# Why a pool cannot start (no working /dev/shm or sem_open; RuntimeError: "can't start new
# thread" for its manager thread under a pids limit): the skills run here instead.
_NO_POOL = (OSError, NotImplementedError, ImportError, RuntimeError)


def skill_workers(skills: int, files: int, limits: membudget.Limits) -> int:
    """How many worker processes run the skills: 1 (in process) below
    ``MIN_PARALLEL_FILES`` files or with one skill, else
    ``min(skills, membudget.workers(limits, SKILL_WORKER_RESERVE, MAX_SKILL_WORKERS))``."""
    if files < MIN_PARALLEL_FILES or skills < 2:
        return 1
    return min(skills, membudget.workers(limits, SKILL_WORKER_RESERVE, MAX_SKILL_WORKERS))


def submission_order(names: Iterable[str], order: Iterable[str]) -> list[str]:
    """The skill ``names`` in the order a pool gets them: the names of ``order`` that are
    in ``names``, in that order, then the rest in ``names``' order. An unknown name in
    ``order`` is ignored."""
    rank = {name: i for i, name in enumerate(dict.fromkeys(order))}
    return sorted(names, key=lambda name: rank.get(name, len(rank)))  # stable: map order


def extract(result: object) -> list[dict]:
    """Normalise a skill's return (``{"findings": [...]}`` or a bare list)."""
    if isinstance(result, dict):
        return result.get("findings", [])
    if isinstance(result, list):
        return result
    return []


@dataclass(frozen=True)
class SkillEngine:
    """An offline engine over the skill map ``skills`` (``"<module>:<attribute>"``).
    ``default_gate`` is a severity name, or ``None`` (alert-only). ``order`` names
    skills, slowest first: a parallel run submits them first, then the rest in
    map order (the report keeps map order)."""

    skills: str
    default_gate: str | None = None
    # Feature 0114 A1: skill names, slowest first; submitted first to the worker pool.
    order: tuple[str, ...] = ()

    @property
    def type(self) -> str:
        """The engine's type: ``"cwe_agent.skills:SKILL_MAP"`` -> ``"cwe"``."""
        return self.skills.partition(".")[0].removesuffix("_agent")

    def run(self, selection: Selection) -> EngineResult:
        """Run every skill of the map on ``selection``."""
        if not selection.files:
            return EngineResult([], {}, {}, [], [])
        try:
            skill_map = resolve(self.skills)
        except Exception as exc:  # a map that cannot be loaded is an engine error
            return failed(f"{self.type} skills failed to load: {_detail(exc)}")
        job = _Job(self, selection, file_scanner.warned_truncations())
        return _run(_Tally(self.type), job, skill_map)


@dataclass(frozen=True, slots=True)
class _Job:
    """What a worker process needs to run any skill of the map: plain, picklable data.
    ``warned``: the truncation warnings this process logged already (the selection's walk),
    which a worker must not log again."""

    engine: SkillEngine
    selection: Selection
    warned: frozenset[str] = frozenset()

    @property
    def root(self) -> str:
        return str(self.selection.root)


@dataclass(frozen=True, slots=True)
class _Outcome:
    """What one skill gave, as plain data a worker process can send back (``error``:
    empty when it ran). ``reads``, ``ast_faults``, ``tripped`` and ``cut`` are filled
    only by a worker: in this process the reads go to the active recorder and the AST
    signal is read once, at the end. ``logs``: the ``(logger, level, text)`` of each log
    record and Python warning the skill gave, for the parent to print."""

    name: str
    rows: list[dict]
    error: str
    seconds: float
    skipped: bool
    notes: tuple[str, ...]
    reads: frozenset[str] = frozenset()
    ast_faults: frozenset[tuple[str, str]] = frozenset()
    tripped: bool = False
    cut: frozenset[str] = frozenset()
    logs: tuple[tuple[str, int, str], ...] = ()


@dataclass
class _Tally:
    """What the skills of one run gave: their rows, errors and per-skill record, and what
    worker processes saw of the AST tier and of truncated walks."""

    kind: str
    rows: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    per_skill: dict[str, dict] = field(default_factory=dict)
    partial: bool = False
    ast_faults: set[tuple[str, str]] = field(default_factory=set)
    tripped: bool = False
    cut: set[str] = field(default_factory=set)
    printed: set[tuple[str, int, str]] = field(default_factory=set)

    def add(self, outcome: _Outcome) -> None:
        """Merge one skill's outcome; its log records (each distinct one once a run) and
        its notes go to stderr now, from this process."""
        self._print(outcome.logs)
        self.rows.extend(outcome.rows)
        if outcome.error:
            self.errors.append(outcome.error)
        for text in outcome.notes:
            note(f"{self.kind} skill {outcome.name}: {text}")
        self.partial |= outcome.skipped
        self.per_skill[outcome.name] = {
            "findings": len(outcome.rows), "seconds": outcome.seconds,
            "status": "failed" if outcome.error else "ok",
        }
        file_scanner.note_reads(outcome.reads)
        self.ast_faults |= outcome.ast_faults
        self.tripped |= outcome.tripped
        self.cut |= outcome.cut

    def _print(self, logs: Iterable[tuple[str, int, str]]) -> None:
        """Each record of ``logs`` not yet printed in this run, through its own logger."""
        for entry in logs:
            if entry not in self.printed:
                self.printed.add(entry)
                logging.getLogger(entry[0]).log(entry[1], "%s", entry[2])


def _detail(exc: BaseException) -> str:
    from shared.llm.errors import exception_detail

    return exception_detail(exc, max_len=_MAX_DETAIL)


def _scope(selection: Selection) -> AbstractContextManager[None]:
    """A changed-files run lists from its selected files (design §4.3); a full
    run walks as the server does."""
    if selection.mode == "full":
        return nullcontext()
    return run_scope.scan_only(selection.root, selection.files)


def _run(tally: _Tally, job: _Job, skill_map: dict[str, Callable[[str], Any]]) -> EngineResult:
    from shared.ast import context

    selection = job.selection
    workers = _worker_count(job, len(skill_map))
    try:
        token = context.enter(job.root)
    except Exception as exc:  # no audit context: no skill may run
        return failed(f"{tally.kind} AST context failed: {_detail(exc)}")
    mark = _skills_in_audit(tally, skill_map, job, workers, token)
    findings = _finalize(tally, job.root)
    _relative_paths(findings, selection.root)
    outside, entries = _unread(selection, mark, tally.cut)
    inventory = {
        "skills": len(skill_map),
        "outside_file_set": outside,
        "partial": tally.partial or bool(entries) or bool(selection.unreadable_folders),
        "per_skill": tally.per_skill,
    }
    return EngineResult(findings, inventory, {}, tally.errors, entries)


def _worker_count(job: _Job, skills: int) -> int:
    """How many processes run the skills: ``skill_workers``' answer for this selection
    and the platform limits, or 1 when a worker could not import the map (a module built
    in memory has no spec to import it by)."""
    workers = skill_workers(skills, len(job.selection.files), membudget.Limits.read())
    module = sys.modules.get(job.engine.skills.partition(":")[0])
    return workers if getattr(module, "__spec__", None) is not None else 1


def _skills_in_audit(
    tally: _Tally, skill_map: dict[str, Callable[[str], Any]], job: _Job, workers: int,
    token: Any,
) -> int:
    """Run the skills in one audit and read its AST signal; the truncation mark, taken
    before the first skill (design §4.4). With more than one worker the pool runs them;
    any skill without a pool result runs here, in map order, in the selection's scope."""
    mark = run_scope.truncation_mark()
    with _audit(token) as ast_signal:
        found = _from_pool(tally.kind, job, list(skill_map), workers) if workers > 1 else {}
        _merge(tally, skill_map, job, found)
    faults, tripped = ast_signal
    tally.partial |= _ast_fell_back(
        tally.kind, len(faults | tally.ast_faults), tripped or tally.tripped
    )
    return mark


def _enter(root: str) -> Any:
    from shared.ast import context

    return context.enter(root)


def _merge(
    tally: _Tally, skill_map: dict[str, Callable[[str], Any]], job: _Job,
    found: dict[str, _Outcome],
) -> None:
    """Each skill's outcome, in map order: the pool's, else the skill run here, in the
    selection's scope (entered only when a skill runs here)."""
    with _scope(job.selection) if len(found) < len(skill_map) else nullcontext():
        for name, fn in skill_map.items():
            tally.add(found.get(name) or _logged(partial(_call, tally.kind, name, fn, job.root)))


@contextmanager
def _audit(token: Any) -> Iterator[list]:
    """The block runs in the entered AST audit ``token``. Once it ends, the
    list it gave holds the audit's AST signal (files that fell back for a pool fault,
    breaker tripped), read before the audit is left."""
    from shared.ast import context

    seen: list = []
    try:
        yield seen
        seen.extend(_ast_now())
    finally:
        context.leave(token)


def _call(kind: str, name: str, fn: Callable[[str], Any], root: str) -> _Outcome:
    """One skill through the audit's own retry; a raise is one engine error."""
    from shared.llm.errors import retry_skill

    start, output, error = time.perf_counter(), None, ""
    try:
        output = retry_skill(fn, root)
    except Exception as exc:  # one crashed skill: the others still run
        error = _failed(kind, name, exc)
    skipped, notes = _skipped_lines(output)
    seconds = round(time.perf_counter() - start, 2)
    return _Outcome(name, extract(output), error, seconds, skipped, notes)


class _Held(logging.Handler):
    """Keeps each record as ``(logger, level, text)`` and prints nothing."""

    def __init__(self) -> None:
        super().__init__()
        self.held: list[tuple[str, int, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.held.append((record.name, record.levelno, self.format(record)))
        except Exception:  # a record that cannot be formatted: logging's own report
            self.handleError(record)


def _warning(caught: warnings.WarningMessage) -> tuple[str, int, str]:
    text = warnings.formatwarning(
        caught.message, caught.category, caught.filename, caught.lineno, caught.line
    )
    return "py.warnings", logging.WARNING, text.rstrip("\n")


@contextmanager
def _held_logs() -> Iterator[list[tuple[str, int, str]]]:
    """For the block, the log records that reach the root logger and the Python warnings
    are kept in the list it gives (records first, then warnings), not printed."""
    root = logging.getLogger()
    held, saved = _Held(), root.handlers[:]
    root.handlers = [held]
    try:
        with warnings.catch_warnings(record=True) as caught:
            yield held.held
    finally:
        root.handlers = saved
    held.held.extend(map(_warning, caught))


def _logged(run: Callable[[], _Outcome]) -> _Outcome:
    """``run()``'s outcome with the log records and warnings it gave, unprinted."""
    with _held_logs() as logs:
        outcome = run()
    return replace(outcome, logs=tuple(logs))


def _failed(kind: str, name: str, exc: BaseException) -> str:
    return f"{kind} skill {name} failed: {_detail(exc)}"


def _skipped_lines(output: object) -> tuple[bool, tuple[str, ...]]:
    """Whether a skill skipped over-long lines (only a total), and its notes for stderr."""
    if not isinstance(output, dict) or not output.get("skipped_long_lines"):
        return False, ()
    return True, tuple(output.get("notes", ()))


# ── the process pool (feature 0114 P1) ───────────────────────────────────────


def _from_pool(kind: str, job: _Job, names: list[str], workers: int) -> dict[str, _Outcome]:
    """The outcome of each skill a pool gave back. A pool that cannot start gives none (one
    note). The skills it did not give back run once more in a fresh pool of one worker
    fewer (``_retry``); one note counts them and says where they ran."""
    try:
        found = _pool_outcomes(job, names, workers)
    except _NO_POOL as exc:
        note(f"{kind}: running skills in one process: {_detail(exc)}")
        return {}
    lost = [name for name in names if name not in found]
    found |= _retry(job, lost, workers - 1)
    _note_lost(kind, len(lost), len(names) - len(found), workers - 1)
    return found


def _pool_outcomes(job: _Job, names: list[str], workers: int) -> dict[str, _Outcome]:
    """What a pool of ``workers`` gave back of the skills ``names``."""
    with _pool(job, workers) as pool:
        return _collect(_submit(pool, submission_order(names, job.engine.order)))


def _retry(job: _Job, lost: list[str], workers: int) -> dict[str, _Outcome]:
    """The ``lost`` skills in a fresh pool of ``workers``; none when there is nothing to
    run, the pool would have fewer than two workers, or it cannot start."""
    if not lost or workers < 2:
        return {}
    try:
        return _pool_outcomes(job, lost, workers)
    except _NO_POOL:
        return {}


def _note_lost(kind: str, lost: int, here: int, workers: int) -> None:
    """One note when ``lost`` skills had no result from the first pool: ``here`` of them
    ran again in this process, or (none) all of them in the fresh pool of ``workers``."""
    if not lost:
        return
    where = "in one process" if here else f"in {workers} worker processes"
    note(f"{kind}: a worker process ended; {here or lost} skill(s) ran again {where}")


@contextmanager
def _pool(job: _Job, workers: int) -> Iterator[Any]:
    """A ``spawn`` pool of ``workers`` processes (never fork: this process holds threads and
    the AST pool). Shut down cleanly once every result is in; on anything else (a stop,
    an error) its workers are stopped and reaped (``_stop``)."""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    pool = ProcessPoolExecutor(
        max_workers=workers, mp_context=multiprocessing.get_context("spawn"),
        initializer=_worker_start, initargs=(workers, os.getpid(), job),
    )
    clean = False
    try:
        yield pool
        clean = True
    finally:
        _stop(pool, clean)


def _submit(pool: Any, names: list[str]) -> dict[str, Any]:
    """A future for each skill, in ``names`` order, until the pool breaks."""
    from concurrent.futures.process import BrokenProcessPool

    futures: dict[str, Any] = {}
    for name in names:
        try:
            futures[name] = pool.submit(_task, name)
        except BrokenProcessPool:  # a worker ended: the rest run again
            break
    return futures


def _collect(futures: dict[str, Any]) -> dict[str, _Outcome]:
    """Each result a worker sent. A task with no result (its worker ended, or the task
    failed outside its skill: a result that could not be sent, a map that would not load)
    is lost and runs again; a skill's own raise is already its outcome's error."""
    found: dict[str, _Outcome] = {}
    for name, future in futures.items():
        with suppress(Exception):
            found[name] = future.result()
    return found


def _stop(pool: Any, clean: bool) -> None:
    """Shut ``pool`` down. When the run did not finish cleanly: SIGTERM to its workers (each
    ends through its exit handlers), at most ``_REAP_SECONDS`` for them to end, then SIGKILL
    to any still running and as long again to reap them, so none is left behind (or a
    zombie of PID 1)."""
    if clean:
        pool.shutdown(wait=True)
        return
    processes = list(pool._processes.values())
    pool.terminate_workers()
    _kill(_reap(processes))


def _reap(processes: list[Any]) -> list[Any]:
    """Wait at most ``_REAP_SECONDS`` in all for ``processes``; those still running."""
    deadline = time.monotonic() + _REAP_SECONDS
    for process in processes:
        process.join(max(0.0, deadline - time.monotonic()))
    return [process for process in processes if process.is_alive()]


def _kill(processes: list[Any]) -> None:
    """SIGKILL each of ``processes`` and reap them (``terminate_workers`` already shut the
    pool down, so its ``kill_workers`` would see no process)."""
    for process in processes:
        process.kill()
    _reap(processes)


# ── in a worker process ──────────────────────────────────────────────────────

_JOB: _Job | None = None  # set once per worker by ``_worker_start``
_WORKER_SCOPE: AbstractContextManager[None] | None = None  # held for the worker's life
# The worker's one AST audit (``context.enter``'s token), held for its life: its breaker and
# its per-file memo span every skill the worker runs, as the parent's one audit does.
_WORKER_AUDIT: Any = None


def _worker_start(workers: int, parent: int, job: _Job) -> None:
    """The pool's initializer. A stop while the worker is still starting ends it here,
    through its exit handlers (the pool would log the ``SystemExit`` with a traceback)."""
    try:
        _worker_setup(workers, parent, job)
    except SystemExit:
        _end_worker()


def _worker_setup(workers: int, parent: int, job: _Job) -> None:
    """Once per worker: SIGTERM ends it through its exit handlers, it ends when its parent
    goes, it takes a share of the limits, keeps the job and enters its selection's scope
    (the initializer and every task run on this thread)."""
    global _JOB, _WORKER_SCOPE, _WORKER_AUDIT
    signal.signal(signal.SIGTERM, _worker_stop)
    _parent_death_signal()
    threading.Thread(target=_watch_parent, args=(parent,), daemon=True).start()
    membudget.set_process_share(workers)
    file_scanner.note_warned(job.warned)
    _JOB, _WORKER_SCOPE, _WORKER_AUDIT = job, _scope(job.selection), _enter(job.root)
    _WORKER_SCOPE.__enter__()


def _worker_stop(_signum: int, _frame: object) -> NoReturn:
    """SIGTERM in a worker (as ``check._stopped_cleanly`` in the parent): ``finally`` blocks
    and the exit handlers run (the AST helpers end and their temp folders go). Any later
    SIGTERM (a broken pool terminates its workers again) is ignored, so it cannot cut the
    exit handlers short. The stop is bounded here, not only by the parent's SIGKILL: code
    that swallows the ``SystemExit`` cannot keep the worker alive."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    threading.Thread(target=_exit_after_grace, daemon=True).start()
    raise SystemExit(_STOPPED)


def _exit_after_grace() -> None:
    """End this worker ``_REAP_SECONDS`` from now, whatever it is doing: the time a stop
    gives the exit handlers (the parent's own wait before SIGKILL)."""
    time.sleep(_REAP_SECONDS)
    os._exit(_STOPPED)


def _parent_death_signal() -> None:
    """Linux: the kernel sends this worker SIGTERM when its parent ends, even while a skill
    holds the GIL so long the watch thread cannot run. Elsewhere, or when the platform
    refuses, only the watch thread does it."""
    if not sys.platform.startswith("linux"):
        return
    import ctypes

    with suppress(OSError, AttributeError):
        ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)


def _watch_parent(parent: int) -> None:
    """Stop this worker once the process that started it is gone (killed with no chance to
    stop its workers; every supported OS reparents an orphan): SIGTERM to itself, so it
    ends through its exit handlers, and a bounded exit in case that stop does not end it
    (no parent is left to send SIGKILL)."""
    while os.getppid() == parent:
        time.sleep(_WATCH_SECONDS)
    os.kill(os.getpid(), signal.SIGTERM)
    _exit_after_grace()


def _task(name: str) -> _Outcome:
    """Run the skill ``name`` as the parent would and send back its outcome with the log
    records and warnings it gave. Stopped mid-skill (SIGTERM), the worker ends here: the
    pool would only send the stop back and wait for more work."""
    try:
        return _logged(partial(_run_task, name))
    except SystemExit:
        _end_worker()


def _end_worker() -> NoReturn:
    """End this worker as a normal exit would: the exit handlers first (the AST helpers'
    ``weakref.finalize``: end each helper and remove its temp folder)."""
    import atexit

    atexit._run_exitfuncs()
    os._exit(_STOPPED)


def _run_task(name: str) -> _Outcome:
    """One skill of the job's map, with what it read, the AST faults it added to the
    worker's audit (and whether its breaker is open) and the selected files a truncated
    walk cut."""
    job = _JOB
    assert job is not None, "a skill task outside a worker"
    fn = resolve(job.engine.skills)[name]
    mark = run_scope.truncation_mark()
    before, _ = _ast_now()
    with file_scanner.record_reads() as reads:
        outcome = _call(job.engine.type, name, fn, job.root)
    faults, tripped = _ast_now()
    cut = _cut_paths(job.selection, mark)
    return replace(outcome, reads=frozenset(reads), ast_faults=faults - before,
                   tripped=tripped, cut=cut)


def _ast_now() -> tuple[frozenset[tuple[str, str]], bool]:
    """The current AST audit's signal so far: each (reason, file) that fell back for a pool
    fault, and whether its breaker is open. Files, not a count: a file that fell back in
    two workers is one file."""
    from shared.ast import context

    audit = context.current()
    return audit.coverage.fallen_back(_pool_faults()), audit.breaker.tripped


def _cut_paths(selection: Selection, mark: int) -> frozenset[str]:
    """The selected files a walk truncated since ``mark`` took and did not keep."""
    if run_scope.truncation_mark() == mark:
        return frozenset()
    cut = run_scope.truncated_since(selection.root, mark)
    return frozenset(str(path) for path in selection.files if cut(path))


@cache
def _pool_faults() -> frozenset[str]:
    """The fallback reasons that are a fault of the AST worker pool, not of the
    file: the breaker's faults, and the pool answers an audit does not memoise."""
    from shared.ast.coverage import BREAKER_FAULTS, MEMOISED_REASONS, FallbackReason

    return frozenset(BREAKER_FAULTS) | (frozenset(get_args(FallbackReason)) - MEMOISED_REASONS)


def _ast_fell_back(kind: str, count: int, tripped: bool) -> bool:
    """Whether the AST tier fell back to regex for a fault of its pool; one line if so."""
    if not (count or tripped):
        return False
    note(f"{kind}: the AST tier fell back to regex for {count} file(s)")
    return True


def _finalize(tally: _Tally, root: str) -> list[dict]:
    """The rows as a server audit with the LLM off gives them; none on a raise,
    since finalize redacts in place and some rows never reached it."""
    from shared import audit_runner

    try:
        return audit_runner.finalize_skill_findings(tally.rows, root, f"vulture-check-{tally.kind}")
    except Exception as exc:  # a failed finalize is an engine error with no rows
        tally.errors.append(f"{tally.kind} finalize failed: {_detail(exc)}")
        return []


def _relative_paths(findings: list[dict], root: Path) -> None:
    """Each non-empty absolute ``file_path`` under ``root`` made root-relative, in
    place; any other value (``""``, ``None``, ``"."``, a missing key) kept."""
    for row in findings:
        path = row.get("file_path")
        if isinstance(path, str) and (rel := _under(path, root)):
            row["file_path"] = rel


def _under(path: str, root: Path) -> str:
    """``path`` root-relative when it is absolute and under ``root``, else ``""``."""
    candidate = Path(path)
    if not candidate.is_absolute():
        return ""
    try:
        return candidate.relative_to(root).as_posix()
    except ValueError:
        return ""


def _unread(selection: Selection, mark: int, worker_cut: set[str]) -> tuple[int, list[dict]]:
    """The selected files this engine did not read: the count outside its file
    set, and a ``not_scanned`` entry for each it should have read. A file is cut
    when a walk here, or one in a worker (``worker_cut``), truncated it."""
    read = file_scanner.recorded_reads()
    here = run_scope.truncated_since(selection.root, mark)
    unread = [path for path in selection.files if str(path) not in read]
    entries = list(_entries(unread, selection.root,
                            lambda path: here(path) or str(path) in worker_cut))
    return len(unread) - len(entries), entries


def _entries(unread: list[Path], root: Path, cut: Callable[[Path], bool]) -> Iterator[dict]:
    for path in unread:
        if reason := _reason(path, cut):
            yield {"path": root_relative(path, root), "reason": reason}


def _reason(path: Path, cut: Callable[[Path], bool]) -> str:
    """Why an unread selected file is listed, or ``""`` when it is only counted
    (design §4.2 step 7, in that order). A file that went away during the run
    is ``deleted``, and one this user cannot read is ``unreadable``: neither
    fails the engine, and neither is only counted."""
    exclusion = file_scanner.scan_set_exclusion(path)
    if exclusion == file_scanner.OUTSIDE_SCAN_SET:
        return ""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return DELETED if isinstance(exc, FileNotFoundError) else UNREADABLE
    return _sized_reason(path, size, exclusion, cut)


def _sized_reason(path: Path, size: int, exclusion: str, cut: Callable[[Path], bool]) -> str:
    if size > file_scanner.MAX_FILE_SIZE:
        return TOO_LARGE
    if exclusion:
        return MINIFIED
    return _truncated(path, cut) or _unreadable(path)


def _truncated(path: Path, cut: Callable[[Path], bool]) -> str:
    return TRUNCATED if cut(path) else ""


def _unreadable(path: Path) -> str:
    """``unreadable`` for a file in the scan set this user may not read: a
    reader's ``OSError`` gave ``None``, so no skill saw it. One check, made
    only for a file no skill read."""
    return "" if os.access(path, os.R_OK) else UNREADABLE
