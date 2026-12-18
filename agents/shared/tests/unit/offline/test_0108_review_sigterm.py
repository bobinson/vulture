"""0108 review: SIGTERM ends ``vulture check`` cleanly (design §5.7).

The Go client sends SIGTERM when its deadline passes, then SIGKILL after a
short grace. Python's default action for SIGTERM ends the process at once:
no ``finally`` block, no ``atexit`` hook and no ``weakref.finalize`` runs, so
each AST worker's private temp folder stayed behind, and a baseline write cut
between its temp file and the rename left the temp file in the repository.

``check.main`` now turns SIGTERM into ``SystemExit(2)`` for the length of the
run (exit 2: never a pass, never "blocked"), so the clean-up runs within the
grace, and puts the old handler back when it returns.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.unit.offline._support import (
    SHARED_DIR,
    FakeEngine,
    FakeResult,
    child_env,
    install_engine,
    write,
)

# The launch of the Go client (BOOTSTRAP), with one fake engine registered
# before the run: it makes a temp folder that only weakref.finalize removes,
# says it is ready, then waits to be stopped.
_LAUNCH = """\
import sys; n = int(sys.argv[1]); sys.path[:0] = sys.argv[2:2 + n]
import shutil, tempfile, time, types, weakref
from pathlib import Path
from shared.offline import engines
ready = Path(sys.argv[2 + n])
class Pool: pass
def run(selection):
    pool = Pool()
    folder = tempfile.mkdtemp(prefix="sigterm-worker-")
    weakref.finalize(pool, shutil.rmtree, folder, True)
    globals()["held"] = pool
    ready.write_text(folder)
    time.sleep(60)
    return [], {}, {}, [], []
module = types.ModuleType("sigterm_engine")
module.ENGINE = run
sys.modules["sigterm_engine"] = module
engines.ENGINES["slow"] = "sigterm_engine:ENGINE"
from shared.offline.check import main; raise SystemExit(main(sys.argv[3 + n:]))
"""


def test_sigterm_runs_the_clean_up_and_exits_2(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    ready = neutral_dir / "ready"
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", _LAUNCH, "1", str(SHARED_DIR), str(ready),
         "--types", "slow", "--root", str(root)],
        cwd=str(neutral_dir), env=child_env(), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 120
        while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready.exists(), child.communicate(timeout=30)
        folder = Path(ready.read_text())
        assert folder.is_dir()
        child.send_signal(signal.SIGTERM)
        out, err = child.communicate(timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
    assert child.returncode == 2, err
    assert out == "", "a stopped run delivers no verdict"
    assert not folder.exists(), "the worker's temp folder outlived the run"


class _NotCheck(Exception):
    """Raised by the test's own SIGTERM handler: check did not handle it."""


def _not_check(_signum: int, _frame: object) -> None:
    raise _NotCheck


def test_sigterm_in_process_raises_exit_2_and_the_handler_is_put_back(
    monkeypatch: pytest.MonkeyPatch, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    cleaned: list[str] = []

    def stopped(_selection: object) -> FakeResult:
        try:
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)
        finally:
            cleaned.append("finally")
        return FakeResult([], {}, {}, [], [])

    install_engine(monkeypatch, "stopped", FakeEngine(stopped))
    from shared.offline.check import main

    # pytest's own handler: without the fix it would get the signal (and the
    # default action would end pytest itself).
    before = signal.signal(signal.SIGTERM, _not_check)
    try:
        with pytest.raises(SystemExit) as raised:
            main(["--types", "stopped", "--root", str(root)])
        assert signal.getsignal(signal.SIGTERM) is _not_check
    finally:
        signal.signal(signal.SIGTERM, before)
    assert raised.value.code == 2
    assert cleaned == ["finally"]


def test_a_normal_run_leaves_the_sigterm_handler_as_it_was(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    install_engine(monkeypatch, "quiet", FakeEngine(lambda _s: FakeResult([], {}, {}, [], [])))
    before = signal.getsignal(signal.SIGTERM)
    from shared.offline.check import main

    assert main(["--types", "quiet", "--root", str(root)]) == 0
    assert signal.getsignal(signal.SIGTERM) is before


def test_a_run_off_the_main_thread_sets_no_handler(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    """Only the main thread may set a signal handler: a run in another thread
    leaves SIGTERM alone and still gives its exit code."""
    import threading

    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    install_engine(monkeypatch, "quiet", FakeEngine(lambda _s: FakeResult([], {}, {}, [], [])))
    before = signal.getsignal(signal.SIGTERM)
    from shared.offline.check import main

    codes: list[int] = []
    worker = threading.Thread(target=lambda: codes.append(main(["--types", "quiet", "--root", str(root)])))
    worker.start()
    worker.join(timeout=120)
    assert codes == [0]
    assert signal.getsignal(signal.SIGTERM) is before
