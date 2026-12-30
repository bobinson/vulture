"""0114 audit fixes, end to end: real worker processes, real AST helpers.

- F1 SIGTERM to a parallel ``check`` mid-run: exit 2, and no AST helper's private temp
  folder (``ast-worker-*``) is left in the run's ``TMPDIR``: each worker ends through its
  exit handlers instead of being killed outright.
- F3 a worker that ends once: its skills run again in a fresh pool of one worker fewer,
  not in this process; one note says so; the report is the in-process report.
- F5 a run whose walks are cut short (``VULTURE_MAX_FILES=64`` over 120 files) prints the
  same stderr with 3 workers as in one process; a warning every skill logs is printed once.
- FB the real cwe engine runs its skills in workers: the pool gives back every skill.
- FC what workers see reaches the parent: a walk a worker cut is ``truncated`` in
  ``not_scanned``, the AST faults and the breaker a worker saw give the fallback note, and
  the engine is ``partial``.
- FD the engine's cost ``order`` reaches the pool: those skills are submitted first.
- FE a stopped run waits for a worker slow to die and reaps it; and an UNFORCED run
  (the real ``skill_workers`` and limits) of a 70-file tree runs in two or more workers.

Every child process is waited on with a timeout.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.offline import skills_engine
from shared.tools import membudget
from tests.support import audit_fixes_0114 as fix
from tests.support import parallel_skills_0114 as par
from tests.support.audit_fixes_launch_0114 import BOOTSTRAP
from tests.support.fake_skills import neutral_root
from tests.support.isolated_child import agent_dirs
from tests.support.parallel_skills_0114 import ctl, mark_parent, ran_in
from tests.support.runs_0114 import assert_same_report, force_workers, run_captured
from tests.unit.offline._support import child_env, install_engine, write

WORKERS = 3
TERM_SECONDS = 20
RUN_SECONDS = 240

# Fixture text only, never run: small flaws the cwe skills report, in five languages.
_SNIPPETS = {
    "py": "import subprocess\n\n\ndef run_{i}(cmd):\n    return subprocess.call(cmd, shell=True)\n",
    "js": "const {{ exec }} = require('child_process');\n"
    "function run{i}(cmd) {{\n  exec(cmd);\n}}\nmodule.exports = run{i};\n",
    "java": "import java.sql.*;\nclass Q{i} {{\n"
    "  ResultSet q(Statement s, String id) throws Exception {{\n"
    '    return s.executeQuery("SELECT * FROM t WHERE id = " + id);\n  }}\n}}\n',
    "go": 'package main\n\nimport "os/exec"\n\nfunc run{i}(c string) {{\n'
    '\texec.Command("sh", "-c", c).Run()\n}}\n',
    "php": "<?php\nfunction run{i}($c) {{\n  system($_GET['c']);\n}}\n",
}


def _tree(root: Path, count: int) -> Path:
    kinds = list(_SNIPPETS.items())
    for i in range(count):
        ext, text = kinds[i % len(kinds)]
        write(root, f"d{i % 7}/m{i:04}.{ext}", text.format(i=i))
    return root


def _launch(
    root: Path, workers: int, env: dict[str, str], spec: str = "-", reaped: str = "-"
) -> subprocess.Popen:
    """``check`` in a child with ``workers`` forced: the cwe engine, or ``spec`` as ``par``
    (``audit_fixes_launch_0114``)."""
    dirs = agent_dirs("shared", "cwe", "cbom")
    kind = "cwe" if spec == "-" else "par"
    argv = [str(workers), spec, reaped, "--types", kind, "--root", str(root)]
    return subprocess.Popen(
        [sys.executable, "-I", "-c", BOOTSTRAP, str(len(dirs)), *dirs, *argv],
        cwd=str(root.parent), env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _left(tmp: Path) -> list[str]:
    return sorted(entry.name for entry in tmp.glob("ast-worker-*"))


def _wait_until(done: object, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while not done() and time.monotonic() < deadline:  # type: ignore[operator]
        time.sleep(0.05)
    return bool(done())  # type: ignore[operator]


# --- F1 ----------------------------------------------------------------------------------


def test_f1_sigterm_mid_run_leaves_no_ast_helper_folder() -> None:
    with neutral_root() as base:
        tmp = base / "tmp"
        tmp.mkdir()
        root = _tree(base / "repo", 3000)
        child = _launch(root, WORKERS, {**child_env(), "TMPDIR": str(tmp)})
        try:
            started = _wait_until(lambda: len(_left(tmp)) >= 2 or child.poll() is not None, 120)
            assert started and child.poll() is None, "no AST helper started before the run ended"
            child.send_signal(signal.SIGTERM)
            _out, err = child.communicate(timeout=TERM_SECONDS)
            assert child.returncode == 2, err
            assert _wait_until(lambda: not _left(tmp), 3.0), f"left behind: {_left(tmp)}"
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=TERM_SECONDS)


# --- F3 ----------------------------------------------------------------------------------


@pytest.fixture
def tree() -> Iterator[Path]:
    with neutral_root() as base:
        root = base / "repo"
        for i in range(70):
            body = f"import os\n\n\ndef run_{i}(cmd):\n    os.system(cmd)\n" if i % 3 == 0 else (
                f"def add_{i}(a, b):\n    return a + b\n"
            )
            write(root, f"pkg{i % 4}/m{i:02}.py", body)
        mark_parent(root)
        yield root


def _run(monkeypatch: pytest.MonkeyPatch, root: Path, engine: object, workers: int) -> tuple:
    for entry in [*(ctl(root) / "pids").glob("*"), ctl(root) / "died"]:
        entry.unlink(missing_ok=True)
    install_engine(monkeypatch, "par", engine)
    force_workers(monkeypatch, workers)
    run = run_captured(["--types", "par", "--root", str(root)])
    return run, ran_in(ctl(root))


def test_f3_a_worker_that_ends_once_loses_its_skills_to_a_fresh_pool(
    monkeypatch: pytest.MonkeyPatch, tree: Path
) -> None:
    serial, _ = _run(monkeypatch, tree, fix.DIES_FIRST_ENGINE, 1)
    assert serial.code == 0 and serial.report["findings"], serial.text
    started = time.monotonic()
    parallel, pids = _run(monkeypatch, tree, fix.DIES_FIRST_ENGINE, WORKERS)
    assert time.monotonic() - started < 60
    died = fix.died_in(tree)
    assert died is not None and died != os.getpid(), "dies_first never ended a worker"
    ran = pids["dies_first"]
    assert os.getpid() not in ran, f"dies_first ran again in this process: {ran}"
    assert len(ran - {died}) >= 1, f"dies_first did not run in a fresh worker: {ran}"
    notes = [line for line in parallel.err.splitlines() if "a worker process ended" in line]
    assert len(notes) == 1, parallel.err
    assert notes[0].startswith("tests: a worker process ended; ")
    assert notes[0].endswith(f"ran again in {WORKERS - 1} worker processes"), notes[0]
    assert_same_report(serial, parallel)


# --- F5 ----------------------------------------------------------------------------------


def test_f5_a_cut_walk_prints_the_same_stderr_with_workers_as_in_one_process() -> None:
    with neutral_root() as base:
        root = base / "repo"
        for i in range(120):
            write(root, f"p{i % 5}/m{i}.py", f"import os\n\ndef f{i}(c):\n    os.system(c)\n")
        env = {**child_env(), "VULTURE_MAX_FILES": "64"}
        errs = {}
        for workers in (1, WORKERS):
            child = _launch(root, workers, env)
            _out, errs[workers] = child.communicate(timeout=RUN_SECONDS)
    assert "scan_truncated" in errs[1], errs[1]
    assert errs[WORKERS] == errs[1]


def test_f5_a_warning_every_skill_logs_is_printed_once(tree: Path) -> None:
    spec = f"{fix.__name__}:CHATTY_ENGINE"
    errs = {}
    for workers in (1, WORKERS):
        for entry in (ctl(tree) / "pids").glob("*"):
            entry.unlink()
        child = _launch(tree, workers, child_env(), spec)
        _out, errs[workers] = child.communicate(timeout=RUN_SECONDS)
        assert child.returncode == 0, errs[workers]
    pids = set().union(*ran_in(ctl(tree)).values())
    assert pids and child.pid not in pids, f"the parallel run's skills ran in its parent: {pids}"
    for err in errs.values():
        assert err.count(fix.LOG_LINE) == 1, err
        assert err.count(fix.WARN_LINE) == 1, err
    assert errs[WORKERS] == errs[1]


# --- FB, FD: the pool really runs the skills, in the engine's order ----------------------


def _spy(monkeypatch: pytest.MonkeyPatch, name: str, seen: list) -> None:
    real = getattr(skills_engine, name)

    def spy(*args: object) -> object:
        answer = real(*args)
        seen.append((args, answer))
        return answer

    monkeypatch.setattr(skills_engine, name, spy)


def test_fb_the_cwe_engine_really_runs_its_skills_in_workers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cwe_agent.skills import SKILL_MAP

    pooled: list = []
    _spy(monkeypatch, "_from_pool", pooled)
    with neutral_root() as base:
        root = _tree(base / "cwe-repo", 72)
        force_workers(monkeypatch, WORKERS)
        run = run_captured(["--types", "cwe", "--root", str(root)])
    assert run.code in (0, 1), run.text
    assert len(pooled) == 1, "the cwe engine never asked a pool"
    (_kind, _job, names, workers), found = pooled[0]
    assert workers == WORKERS
    assert set(found) == set(names) == set(SKILL_MAP), set(SKILL_MAP) - set(found)


def test_fd_the_cost_order_reaches_the_pool(
    monkeypatch: pytest.MonkeyPatch, tree: Path
) -> None:
    submitted: list = []
    _spy(monkeypatch, "_submit", submitted)
    run, pids = _run(monkeypatch, tree, par.ORDERED_ENGINE, WORKERS)
    assert os.getpid() not in set().union(*pids.values()), pids
    (_pool, names), _futures = submitted[0]
    assert names[: len(par.ORDER)] == list(par.ORDER)
    assert sorted(names) == sorted(par.SKILL_MAP)
    assert list(run.report["engines"][0]["inventory"]["per_skill"]) == list(par.SKILL_MAP)


# --- FC: what workers saw reaches the parent ---------------------------------------------


def test_fc_cut_walks_and_ast_faults_seen_in_workers_reach_the_report(
    monkeypatch: pytest.MonkeyPatch, tree: Path
) -> None:
    run, pids = _run(monkeypatch, tree, fix.SIGNAL_ENGINE, WORKERS)
    assert os.getpid() not in set().union(*pids.values()), pids
    engine = run.report["engines"][0]
    assert engine["status"] == "partial", run.text
    truncated = [e for e in run.report["not_scanned"] if e["reason"] == "truncated"]
    assert len(truncated) == 70 - fix.KEPT, run.report["not_scanned"]
    notes = [line for line in run.err.splitlines() if "the AST tier fell back to regex" in line]
    assert notes == ["tests: the AST tier fell back to regex for 70 file(s)"], run.err


# --- FE: a stopped run reaps a worker slow to die; an unforced run uses workers ----------


def test_fe_a_stopped_run_waits_for_a_worker_slow_to_die(tree: Path) -> None:
    reaped = tree.parent / "reaped.txt"
    spec = f"{fix.__name__}:SLOW_TO_DIE_ENGINE"
    child = _launch(tree, 2, child_env(), spec, str(reaped))
    try:
        def two_running() -> bool:
            return len(set().union(*ran_in(ctl(tree)).values())) >= 2 or child.poll() is not None

        assert _wait_until(two_running, 30) and child.poll() is None, "workers never started"
        child.send_signal(signal.SIGTERM)
        _out, err = child.communicate(timeout=TERM_SECONDS)
        assert child.returncode == 2, err
        assert reaped.read_text() == "", f"a worker was not reaped: {reaped.read_text()}"
    finally:
        (ctl(tree) / "stop").touch()
        if child.poll() is None:
            child.kill()
            child.communicate(timeout=TERM_SECONDS)


def test_fe_an_unforced_run_of_a_large_selection_uses_workers(
    monkeypatch: pytest.MonkeyPatch, tree: Path
) -> None:
    room = membudget.workers(
        membudget.Limits.read(), skills_engine.SKILL_WORKER_RESERVE, skills_engine.MAX_SKILL_WORKERS
    )
    if room < 2:
        pytest.skip("this box has room for one worker only (CPU or memory)")
    for entry in (ctl(tree) / "pids").glob("*"):
        entry.unlink()
    install_engine(monkeypatch, "par", par.ENGINE)
    run = run_captured(["--types", "par", "--root", str(tree)])
    workers = set().union(*ran_in(ctl(tree)).values())
    assert os.getpid() not in workers, workers
    assert len(workers) >= 2, workers
    assert run.code == 0, run.text
