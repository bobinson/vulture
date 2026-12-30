"""0108 review: a gated full run that selects no file writes no baseline
(design §4.9, §7; P24, F22).

The run is verdict ``error`` (F22). It writes no baseline either: an existing
file stays byte for byte, and the refusal names the cause. Before, an empty
baseline replaced it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.baseline_runs import engine, run
from tests.unit.offline._support import write

CODE = "def a():\n    return 1\n"


@pytest.fixture
def out(neutral_dir: Path) -> Path:
    folder = neutral_dir / "out"
    folder.mkdir()
    return folder


# --- an empty gated full run writes no baseline -------------------------------------------


def test_an_empty_gated_full_run_keeps_the_existing_baseline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, out: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, ".vultureignore", "*\n")
    write(root, "x.py", CODE)
    kept = out / "b.json"
    kept.write_bytes(b'{"keep": "me"}\n')
    engine(monkeypatch, "gate", [])
    done = run(capsys, root, "gate", "--write-baseline", str(kept))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert kept.read_bytes() == b'{"keep": "me"}\n'
    refusal = [line for line in done.err.splitlines() if "not written" in line]
    assert len(refusal) == 1, done.err
    assert "no file was selected, yet a gate applies" in done.err.split(refusal[0], 1)[1]


def test_an_empty_gated_full_run_writes_no_new_baseline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, out: Path
) -> None:
    root = neutral_dir / "empty"
    root.mkdir()
    target = out / "b.json"
    engine(monkeypatch, "gate", [])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.code == 2, done.text
    assert not target.exists()


def test_an_empty_ungated_full_run_still_writes_its_empty_baseline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, out: Path
) -> None:
    """Without a floor an empty run is ``no_files`` / 0, not an error: it records
    one complete run, so the write goes ahead."""
    root = neutral_dir / "empty"
    root.mkdir()
    target = out / "b.json"
    engine(monkeypatch, "gate", [])
    done = run(capsys, root, "gate", "--exit-on", "none", "--write-baseline", str(target))
    assert done.code == 0, done.text
    assert target.is_file()
