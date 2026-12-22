"""0114 P1 E2E: ``vulture check`` runs a skill engine's skills in worker processes.

The skill maps are real, importable ones (``tests.support.parallel_skills_0114``), because
a ``spawn``ed worker imports the map by name. Each in-process case runs
``shared.offline.check.main`` with the engine registered as type ``par`` and the worker
count forced by answering ``skills_engine.skill_workers``. The skills write their pid
under ``ctl(root)``, so a test sees which process ran which skill. stderr is captured at
file descriptor 2, so a note a worker printed would be seen.

The in-process baseline and the 3-worker run of ``SKILL_MAP`` are made once per module
(``runs``); each test still asserts its own contract on them.

- E1 a parallel run gives the in-process report and exit code (times removed);
- E2 the skills ran in at least two processes other than the parent, each skill once;
- E3 a skill that raises in a worker is one redacted engine error; the others' rows stay;
- E4 a worker that ends hard: its lost skills run again in process, the report is the
  in-process report, one note says so; no hang;
- E4b a skill that ends its worker and fails in process too: one engine error, exit 2;
- E5 files read only in workers count as scanned;
- E6 skipped-line notes are printed once each, by the parent, in map order; partial;
- E7/E14 SIGTERM to a parallel ``check``: exit 2, no verdict, and every worker has exited
  and been reaped before the parent ends;
- E8 SIGKILL to the parent: its workers end within a few seconds (the parent watch);
- E9 each worker sizes every budget from its share of the parent's limits;
- E10 the real cwe engine: the parallel report equals the in-process report;
- E11 a pool that cannot start (no working ``sem_open``): one note, in process, same report;
- E12 2 and 8 workers give the in-process report;
- E13 an engine with a cost ``order`` still reports in map order.

Every case is bounded: SIGALRM ends an in-process case that hangs, and every child
process is waited on with a timeout.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from shared.ast.pool import Limits, model_cache_budget, worker_count
from shared.testing.isolation import isolate
from shared.tools import membudget
from tests.support import parallel_skills_0114 as par
from tests.support.fake_skills import TLS_OFF, engine_block, neutral_root
from tests.support.isolated_child import agent_dirs
from tests.support.parallel_launch_0114 import BOOTSTRAP
from tests.support.parallel_skills_0114 import MARK, SKILL_MAP, TOKEN, ctl, mark_parent, ran_in
from tests.support.runs_0114 import assert_same_report, force_workers, run_captured
from tests.unit.offline._support import CheckRun, child_env, install_engine, rels, write

KIND = par.ENGINE.type
WORKERS = 3
SHARE_WORKERS = 8  # E9: a share small enough to change the AST pool size on any box
FILES = 70  # at least MIN_PARALLEL_FILES, so a forced count is also a real one
CWE_FILES = 72
CASE_SECONDS = 30  # a hung case fails after this long instead of hanging the suite
RUNS_SECONDS = 60  # the module's shared runs
RUN_SECONDS = 15  # a parallel run that loses a worker still ends within this
WAIT_SECONDS = 15  # for a child's workers to start
TERM_SECONDS = 10  # for a child to end after SIGTERM or SIGKILL
GONE_SECONDS = 5.0  # how long a worker may outlive its parent
GIB = 1 << 30


class _Hung(BaseException):
    """Raised by SIGALRM. A BaseException, so no ``except Exception`` can swallow it."""


@contextmanager
def deadline(seconds: int) -> Iterator[None]:
    def hung(_signum: int, _frame: object) -> None:
        raise _Hung(f"ran past {seconds} s")

    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture(autouse=True)
def _bounded() -> Iterator[None]:
    with deadline(CASE_SECONDS):
        yield


def make_tree(base: Path) -> Path:
    """``FILES`` small files (every third holds a ``MARK`` line), this process its parent."""
    root = base / "repo"
    for i in range(FILES):
        body = f"import os\n\n\ndef run_{i}(cmd):\n    {MARK}cmd)\n" if i % 3 == 0 else (
            f"def add_{i}(a, b):\n    return a + b\n"
        )
        write(root, f"pkg{i % 4}/m{i:02}.py", body)
    mark_parent(root)
    return root


class Par(NamedTuple):
    run: CheckRun
    pids: dict[str, set[int]]


def run_par(monkeypatch: Any, root: Path, engine: Any, workers: int) -> Par:
    """``check --types par`` over ``engine`` with ``workers`` forced; its pid record."""
    for entry in (ctl(root) / "pids").glob("*"):
        entry.unlink()
    install_engine(monkeypatch, "par", engine)
    force_workers(monkeypatch, workers)
    run = run_captured(["--types", "par", "--root", str(root)])
    return Par(run, ran_in(ctl(root)))


class Runs(NamedTuple):
    root: Path
    serial: Par
    parallel: Par


@pytest.fixture(scope="module")
def tree() -> Iterator[Path]:
    with neutral_root() as base:
        yield make_tree(base)


@pytest.fixture(scope="module")
def runs(tree: Path, tmp_path_factory: pytest.TempPathFactory) -> Runs:
    """``SKILL_MAP`` in process and with ``WORKERS`` workers, once for the module."""
    with pytest.MonkeyPatch.context() as mp, deadline(RUNS_SECONDS):
        isolate(mp, tmp_path_factory.mktemp("home"))
        serial = run_par(mp, tree, par.ENGINE, 1)
        parallel = run_par(mp, tree, par.ENGINE, WORKERS)
    return Runs(tree, serial, parallel)


@pytest.fixture
def root(tree: Path) -> Path:
    return tree


def workers_of(pids: dict[str, set[int]]) -> set[int]:
    """The worker pids of a pid record: at least two, the test process not among them."""
    found = set().union(*pids.values())
    assert found, "no skill ran"
    assert os.getpid() not in found, f"skills ran in the parent process: {pids}"
    assert len(found) >= 2, f"the skills ran in only one worker: {pids}"
    return found


# --- E1, E2, E5, E6: one parallel run ----------------------------------------------------


def test_e1_a_parallel_run_reports_what_an_in_process_run_reports(runs: Runs) -> None:
    assert set().union(*runs.serial.pids.values()) == {os.getpid()}
    workers_of(runs.parallel.pids)
    assert runs.serial.run.report["findings"], "the fixture must give findings"
    assert_same_report(runs.serial.run, runs.parallel.run)


def test_e2_the_skills_run_in_two_or_more_worker_processes(runs: Runs) -> None:
    workers_of(runs.parallel.pids)
    assert set(runs.parallel.pids) == set(SKILL_MAP)
    assert all(len(pids) == 1 for pids in runs.parallel.pids.values()), "a skill ran twice"


def test_e5_files_read_only_in_workers_count_as_scanned(runs: Runs) -> None:
    workers_of(runs.parallel.pids)
    report = runs.parallel.run.report
    every = {path.relative_to(runs.root).as_posix() for path in runs.root.rglob("*.py")}
    assert len(every) == FILES
    assert rels(report["scanned"], runs.root) == every
    assert report["not_scanned"] == []
    assert engine_block(report, "par")["inventory"]["outside_file_set"] == 0


def test_e6_skipped_line_notes_are_printed_once_in_map_order(runs: Runs) -> None:
    workers_of(runs.parallel.pids)
    run = runs.parallel.run
    notes = [line for line in run.err.splitlines() if line.startswith(f"{KIND} skill ")]
    assert notes == [
        f"{KIND} skill longy: 2 line(s) skipped",
        f"{KIND} skill longer: 1 line(s) skipped",
    ]
    assert (run.code, engine_block(run.report, "par")["status"]) == (0, "partial"), run.text


# --- E3, E4, E4b: failures ---------------------------------------------------------------


def test_e3_a_skill_that_raises_in_a_worker_is_one_redacted_error(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    run, pids = run_par(monkeypatch, root, par.RAISING_ENGINE, WORKERS)
    workers_of(pids)
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    engine = engine_block(run.report, "par")
    assert len(engine["errors"]) == 1, engine["errors"]
    assert engine["errors"][0].startswith(f"{KIND} skill boom failed: RuntimeError: failed near")
    assert TOKEN not in run.text
    assert [line for line in run.err.splitlines() if line.startswith("ERROR:")] == [
        f"ERROR: {engine['errors'][0]}"
    ]
    per_skill = engine["inventory"]["per_skill"]
    assert [(name, record["status"]) for name, record in per_skill.items()] == [
        ("alpha", "ok"), ("boom", "failed"), ("beta", "ok"),
    ]
    assert {"par.alpha", "par.beta"} <= {row["check_id"] for row in run.report["findings"]}


_RERUN = re.compile(rf"{KIND}: a worker process ended; (\d+) skill\(s\) ran again in one process")


def rerun_counts(err: str) -> list[int]:
    """The skill count of each "a worker process ended" note."""
    return [int(found.group(1)) for line in err.splitlines() if (found := _RERUN.fullmatch(line))]


def ended_a_worker(pids: dict[str, set[int]], name: str) -> None:
    """``name`` started in a worker (and ended it), then ran again in this process."""
    seen = pids.get(name, set())
    assert seen - {os.getpid()}, f"{name} never ran in a worker: {seen}"
    assert os.getpid() in seen, f"{name} did not run again in this process: {seen}"


def test_e4_a_dead_workers_skills_run_again_in_process(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    serial = run_par(monkeypatch, root, par.DIES_ONCE_ENGINE, 1).run
    assert serial.report["findings"] and serial.code == 0, serial.text
    started = time.monotonic()
    parallel, pids = run_par(monkeypatch, root, par.DIES_ONCE_ENGINE, WORKERS)
    assert time.monotonic() - started < RUN_SECONDS, "a dead worker must not stall the run"
    ended_a_worker(pids, "dies_once")
    counts = rerun_counts(parallel.err)
    assert len(counts) == 1 and 1 <= counts[0] <= len(par.DIES_ONCE_MAP), parallel.err
    assert_same_report(serial, parallel)


def test_e4b_a_skill_that_fails_again_in_process_is_one_error(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    run, pids = run_par(monkeypatch, root, par.DYING_ENGINE, WORKERS)
    ended_a_worker(pids, "dies")
    assert len(rerun_counts(run.err)) == 1, run.err
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    engine = engine_block(run.report, "par")
    assert engine["errors"] == [
        f"{KIND} skill dies failed: RuntimeError: dies refused to end the parent process"
    ]
    per_skill = engine["inventory"]["per_skill"]
    assert [(name, record["status"]) for name, record in per_skill.items()] == [
        ("alpha", "ok"), ("dies", "failed"), ("beta", "ok"), ("gamma", "ok"),
    ]
    checks = {row["check_id"] for row in run.report["findings"]}
    assert {"par.alpha", "par.beta", "par.gamma"} <= checks


# --- E9: each worker's share -------------------------------------------------------------


def test_e9_each_worker_sizes_every_budget_from_its_share(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    memory = membudget.deployment_memory_limit() // SHARE_WORKERS
    cpus = max(1.0, membudget.cpu_quota() / SHARE_WORKERS)
    # The pool size from the parent's share; a worker's own RSS (0 to 2 GiB) may move it
    # only within these bounds (on a roomy box they are equal).
    pool_sizes = range(
        worker_count(Limits(cpus, memory, 2 * GIB)), worker_count(Limits(cpus, memory, 0)) + 1
    )
    run, pids = run_par(monkeypatch, root, par.BUDGET_ENGINE, SHARE_WORKERS)
    assert engine_block(run.report, "par")["errors"] == [], run.text
    workers = workers_of(pids)
    seen = par.budgets(ctl(root))
    assert set(seen) == workers, seen
    for share in seen.values():
        assert share["memory"] == memory, share
        assert share["cpu"] == pytest.approx(cpus), share
        assert share["read_cache"] == membudget.read_cache_budget(memory), share
        assert share["model_cache"] == model_cache_budget(memory), share
        assert share["pool"] in pool_sizes, (share, pool_sizes)


# --- E11, E12, E13: the pool's start, its size and its order -----------------------------


def test_e11_a_pool_that_cannot_start_runs_in_process_with_one_note(
    monkeypatch: pytest.MonkeyPatch, runs: Runs
) -> None:
    import multiprocessing.synchronize

    def no_sem_open(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("sem_open unavailable")

    monkeypatch.setattr(multiprocessing.synchronize.SemLock, "__init__", no_sem_open)
    fallback, pids = run_par(monkeypatch, runs.root, par.ENGINE, WORKERS)
    assert set().union(*pids.values()) == {os.getpid()}
    notes = [line for line in fallback.err.splitlines() if "running skills in one process" in line]
    assert len(notes) == 1, fallback.err
    assert notes[0].startswith(f"{KIND}: running skills in one process: ")
    assert "sem_open unavailable" in notes[0]
    assert_same_report(runs.serial.run, fallback)


@pytest.mark.parametrize("workers", [2, 8])
def test_e12_two_and_eight_workers_give_the_same_report(
    monkeypatch: pytest.MonkeyPatch, runs: Runs, workers: int
) -> None:
    run, pids = run_par(monkeypatch, runs.root, par.ENGINE, workers)
    workers_of(pids)
    assert_same_report(runs.serial.run, run)


def test_e13_an_engine_with_a_cost_order_reports_in_map_order(
    monkeypatch: pytest.MonkeyPatch, runs: Runs
) -> None:
    run, pids = run_par(monkeypatch, runs.root, par.ORDERED_ENGINE, WORKERS)
    workers_of(pids)
    assert list(engine_block(run.report, "par")["inventory"]["per_skill"]) == list(SKILL_MAP)
    assert_same_report(runs.serial.run, run)


# --- E7/E14, E8: a stopped parent leaves no worker ----------------------------------------


def _alive(pid: int) -> bool:
    """Whether ``pid`` is a live process (a zombie has ended)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError:
        return True
    return stat.rpartition(")")[2].split()[0] != "Z"


def _wait_until(done: Callable[[], bool], seconds: float) -> bool:
    deadline_at = time.monotonic() + seconds
    while not done() and time.monotonic() < deadline_at:
        time.sleep(0.05)
    return done()


@pytest.fixture
def fresh() -> Iterator[Path]:
    """A tree of its own: a child process names itself its parent."""
    with neutral_root() as base:
        yield make_tree(base)


def _launch(root: Path, reaped: str = "-") -> subprocess.Popen:
    """``check`` over the slow map in a child (``parallel_launch_0114``)."""
    dirs = agent_dirs("shared", "cwe", "cbom")
    argv = [str(WORKERS), "SLOW_ENGINE", reaped, "--types", "par", "--root", str(root)]
    return subprocess.Popen(
        [sys.executable, "-I", "-c", BOOTSTRAP, str(len(dirs)), *dirs, *argv],
        cwd=str(root.parent), env=child_env(), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _workers_of(child: subprocess.Popen, root: Path) -> set[int]:
    """The pids of the child's workers once two slow skills run in them."""
    found: set[int] = set()

    def two_running() -> bool:
        found.clear()
        found.update(*ran_in(ctl(root)).values())
        return child.pid in found or child.poll() is not None or len(found) >= 2

    _wait_until(two_running, WAIT_SECONDS)
    assert child.pid not in found, "the skills ran in the check process, not in workers"
    assert child.poll() is None, child.communicate(timeout=TERM_SECONDS)
    assert len(found) >= 2, f"two workers never started: {found}"
    return set(found)


def _kill_left(child: subprocess.Popen, root: Path) -> None:
    """Clean up after a case: stop the slow skills and kill anything of it left."""
    (ctl(root) / "stop").touch()
    if child.poll() is None:
        child.kill()
        child.communicate(timeout=TERM_SECONDS)
    for pid in set().union(*ran_in(ctl(root)).values()) - {os.getpid()}:
        if _alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_e7_e14_sigterm_exits_2_and_reaps_every_worker_first(fresh: Path) -> None:
    reaped = fresh.parent / "reaped.txt"
    child = _launch(fresh, str(reaped))
    try:
        workers = _workers_of(child, fresh)
        child.send_signal(signal.SIGTERM)
        out, err = child.communicate(timeout=TERM_SECONDS)
        assert child.returncode == 2, err
        assert out == "", "a stopped run delivers no verdict"
        assert reaped.is_file(), err
        left = reaped.read_text()
        assert left == "", f"workers not reaped before the parent ended: {left}"
        assert not any(_alive(pid) for pid in workers), "a worker outlived a stopped run"
    finally:
        _kill_left(child, fresh)


def test_e8_sigkill_to_the_parent_ends_its_workers(fresh: Path) -> None:
    child = _launch(fresh)
    try:
        workers = _workers_of(child, fresh)
        child.kill()
        child.communicate(timeout=TERM_SECONDS)
        assert _wait_until(lambda: not any(_alive(pid) for pid in workers), GONE_SECONDS), (
            f"workers outlived a killed parent: {[p for p in workers if _alive(p)]}"
        )
    finally:
        _kill_left(child, fresh)


# --- E10: the real cwe engine ------------------------------------------------------------

# Fixture text only, never run: small flaws the cwe skills report, in five languages.
_SNIPPETS = {
    "py": "import subprocess\n\n\ndef run_{i}(cmd):\n    return subprocess.call(cmd, shell=True)\n",
    "md5.py": "import hashlib\n\n\ndef digest_{i}(x):\n    return hashlib.md5(x).hexdigest()\n",
    "tls.py": TLS_OFF.replace("def ctx", "def ctx_{i}"),
    "js": "const {{ exec }} = require('child_process');\n"
    "function run{i}(cmd) {{\n  exec(cmd);\n}}\nmodule.exports = run{i};\n",
    "html.js": "function show{i}(el, html) {{\n  el.innerHTML = html;\n}}\n",
    "java": "import java.sql.*;\nclass Q{i} {{\n"
    "  ResultSet q(Statement s, String id) throws Exception {{\n"
    '    return s.executeQuery("SELECT * FROM t WHERE id = " + id);\n  }}\n}}\n',
    "go": 'package main\n\nimport "os/exec"\n\nfunc run{i}(c string) {{\n'
    '\texec.Command("sh", "-c", c).Run()\n}}\n',
    "php": "<?php\nfunction run{i}($c) {{\n  system($_GET['c']);\n}}\n",
    "plain.py": "def add_{i}(a, b):\n    return a + b\n",
}


def _cwe_tree(tree: Path) -> None:
    kinds = list(_SNIPPETS.items())
    for i in range(CWE_FILES):
        suffix, text = kinds[i % len(kinds)]
        stem, _, ext = suffix.rpartition(".")
        name = f"{stem}_{i:02}.{ext}" if stem else f"m{i:02}.{ext}"
        write(tree, f"{('app', 'lib', 'web')[i % 3]}/{name}", text.format(i=i))


def test_e10_the_cwe_engine_reports_the_same_in_parallel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with neutral_root() as base:
        tree = base / "cwe-repo"
        _cwe_tree(tree)
        argv = ["--types", "cwe", "--root", str(tree)]
        asked = force_workers(monkeypatch, 1)
        serial = run_captured(argv)
        assert [args[1] for args, _answer in asked] == [CWE_FILES], (
            "the engine must ask skill_workers how many workers to use"
        )
        force_workers(monkeypatch, WORKERS)
        parallel = run_captured(argv)
    assert serial.report["findings"], "the fixture must give cwe findings"
    assert_same_report(serial, parallel)
    assert parallel.err == serial.err
