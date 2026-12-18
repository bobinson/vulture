"""0108 re-audit R1: a SIGTERM that stops the engine says so on stderr.

The SIGTERM handler ends the run with exit 2 and no report, and the Go client
stays silent on exit 2 with an empty stdout (the engine has printed its own
"vulture check: error:" line). So the handler must print that line itself:
before the fix a SIGTERM sent to the engine alone ended ``vulture check`` with
exit 2 and nothing on stderr.
"""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

import pytest

from tests.unit.offline._support import FakeEngine, FakeResult, install_engine, write


def test_sigterm_prints_one_error_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")

    def stopped(_selection: object) -> FakeResult:
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)
        return FakeResult([], {}, {}, [], [])

    install_engine(monkeypatch, "stopped", FakeEngine(stopped))
    from shared.offline.check import main

    with pytest.raises(SystemExit) as raised:
        main(["--types", "stopped", "--root", str(root)])
    out, err = capsys.readouterr()
    assert raised.value.code == 2
    assert out == ""
    assert err.splitlines() == ["vulture check: error: stopped by SIGTERM before the report was written"]
