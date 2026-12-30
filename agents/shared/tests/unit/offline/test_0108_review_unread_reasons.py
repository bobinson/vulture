"""0108 review: an unread selected file the engine cannot read, or that goes away
during the run (design §4.2 step 7, P16).

- A selected code file no skill could read (no read permission) is listed as
  ``unreadable``, so the engine is ``partial`` and ``--write-baseline`` refuses
  with a remedy that fits a file. Before, it was only counted as outside the
  file set, and a baseline was written that left its findings out.
- A selected file deleted while the skills run is one ``deleted`` entry: the
  engine keeps the rows of the other files. Before, ``stat`` raised and the
  whole engine failed.
- The reason names are one constant each (the scanner's text for a file outside
  the scan set, the selection's ``not_scanned`` reasons), and one helper builds
  a failed engine result.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.tools.file_scanner import clear_caches, read_file_safe, scan_code_files
from tests.support.fake_skills import PNG, engine_block, register
from tests.unit.offline._support import finding, not_scanned_reasons, run_check, write


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


def reads_code(source_path: str) -> list:
    for path in scan_code_files(source_path):
        read_file_safe(path)
    return []


@pytest.fixture
def locked(neutral_dir: Path) -> Iterator[Path]:
    root = neutral_dir / "repo"
    write(root, "ok.py", "def ok():\n    return 1\n")
    hidden = write(root, "hidden.py", "def h():\n    return 3\n")
    hidden.chmod(0)
    assert not os.access(hidden, os.R_OK), "the test needs a file this user cannot read"
    yield root
    hidden.chmod(0o644)


def test_an_unreadable_selected_file_is_listed_and_the_engine_is_partial(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, locked: Path
) -> None:
    register(monkeypatch, "unread", {"read": reads_code})
    run = run_check(["--types", "unread", "--root", str(locked)], capsys)
    assert run.report is not None, run.text
    engine = engine_block(run.report, "unread")
    assert engine["errors"] == [], run.text
    assert not_scanned_reasons(run.report, locked) == {"hidden.py": "unreadable"}
    assert engine["inventory"]["outside_file_set"] == 0
    assert engine["status"] == "partial"
    assert run.code == 0


def test_an_unreadable_selected_file_refuses_the_baseline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, locked: Path, neutral_dir: Path
) -> None:
    register(monkeypatch, "unread", {"read": reads_code})
    out = neutral_dir / "b.json"
    run = run_check(["--types", "unread", "--root", str(locked), "--write-baseline", str(out)], capsys)
    assert run.code == 2, run.text
    assert not out.exists()
    assert "hidden.py (unreadable): make it readable, or exclude it in .vultureignore" in run.err


def test_a_file_deleted_during_the_run_is_one_entry_not_a_failed_engine(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    gone = write(root, "b.py", "def b():\n    return 2\n")

    def deletes_b(source_path: str) -> list:
        gone.unlink()
        read_file_safe(Path(source_path) / "a.py")
        return [finding("high", file_path=str(Path(source_path) / "a.py"))]

    register(monkeypatch, "race", {"deletes": deletes_b})
    run = run_check(["--types", "race", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    engine = engine_block(run.report, "race")
    assert engine["errors"] == [], run.text
    assert not_scanned_reasons(run.report, root) == {"b.py": "deleted"}
    assert engine["status"] == "partial"
    assert [row["file_path"] for row in run.report["findings"]] == ["a.py"]
    assert run.code == 0


def test_a_file_deleted_during_the_run_refuses_the_baseline_with_a_remedy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    gone = write(root, "b.py", "def b():\n    return 2\n")

    def deletes_b(source_path: str) -> list:
        gone.unlink()
        return []

    register(monkeypatch, "race", {"deletes": deletes_b})
    out = neutral_dir / "b.json"
    run = run_check(["--types", "race", "--root", str(root), "--write-baseline", str(out)], capsys)
    assert run.code == 2, run.text
    assert not out.exists()
    assert "b.py (deleted): " in run.err


def test_a_permission_error_on_stat_is_unreadable_not_a_crash(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    stuck = write(root, "b.py", "def b():\n    return 2\n")
    real_stat = Path.stat

    def stat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self == stuck and not kwargs and not args:
            raise PermissionError(13, "Permission denied", str(self))
        return real_stat(self, *args, **kwargs)

    def reads_a_then_blocks_stat(source_path: str) -> list:
        read_file_safe(Path(source_path) / "a.py")
        monkeypatch.setattr(Path, "stat", stat)
        return []

    register(monkeypatch, "perm", {"read": reads_a_then_blocks_stat})
    run = run_check(["--types", "perm", "--root", str(root), str(root / "a.py"), str(stuck)], capsys)
    monkeypatch.setattr(Path, "stat", real_stat)
    assert run.report is not None, run.text
    engine = engine_block(run.report, "perm")
    assert engine["errors"] == [], run.text
    assert not_scanned_reasons(run.report, root) == {"b.py": "unreadable"}


def test_an_image_stays_counted_through_the_one_constant(neutral_dir: Path) -> None:
    from shared.tools.file_scanner import OUTSIDE_SCAN_SET, scan_set_exclusion

    image = neutral_dir / "logo.png"
    image.write_bytes(PNG)
    assert scan_set_exclusion(image) == OUTSIDE_SCAN_SET


def test_the_selection_names_its_reasons_once_and_lists_its_unreadable_folders() -> None:
    from shared.offline import selection

    assert (selection.UNREADABLE, selection.DELETED, selection.IGNORED) == (
        "unreadable", "deleted", "ignored",
    )
    assert (selection.TOO_LARGE, selection.MINIFIED, selection.TRUNCATED) == (
        "too_large", "minified", "truncated",
    )
    picked = selection.Selection(
        Path("/r"), "full", (),
        not_scanned=({"path": "a", "reason": "unreadable"}, {"path": "b", "reason": "deleted"}),
    )
    assert picked.unreadable_folders == ["a"]


def test_one_helper_builds_a_failed_engine_result() -> None:
    from shared.offline.engines import EngineResult, failed

    assert failed("x failed") == EngineResult([], {}, {}, ["x failed"], [])
