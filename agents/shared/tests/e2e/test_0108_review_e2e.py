"""0108 review E2E: paths the earlier E2E suite did not reach (design §4.2,
§4.4, §4.9).

In process through ``shared.offline.check.main`` on real trees:

- two skill engines in one full run whose skills get the same cut listing
  (the scanner's cached tuple) each list the files it lost, and the path set
  of that listing is built once for both;
- a partial engine whose ``not_scanned`` holds a reason with no remedy
  (``parse_error``) refuses ``--write-baseline`` naming only the entries that
  have one, plus the unlisted cause;
- a file deleted while the skills run is one ``deleted`` entry;
- the model's ``list_files`` tool reads a final ``**`` as every file below
  (Python 3.13 on).

Coverage of ``shared.testing.offline_engines`` line 34 (the skip after a fast
rollback) stays unit-only by design: an E2E run with the engine rolled back
would test the rollback, not the product.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.tools import run_scope
from shared.tools.file_lister import list_files
from shared.tools.file_scanner import clear_caches, read_file_safe, scan_code_files
from tests.support.fake_skills import engine_block, neutral_root, register
from tests.unit.offline._support import (
    FakeEngine,
    FakeResult,
    install_engine,
    not_scanned_reasons,
    run_check,
    write,
)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


@pytest.fixture
def base() -> Iterator[Path]:
    with neutral_root() as folder:
        yield folder


def reads_two(source_path: str) -> list:
    for path in scan_code_files(source_path, max_files=2):
        read_file_safe(path)
    return []


def test_two_engines_sharing_one_cut_listing_both_list_its_lost_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    for name in ("a.py", "b.py", "c.py"):
        write(root, name, "x = 1\n")
    register(monkeypatch, "one", {"two": reads_two})
    register(monkeypatch, "other", {"two": reads_two})
    built: list[int] = []
    real = run_scope._path_set

    def counting(listing: tuple[Path, ...]) -> frozenset[Path]:
        built.append(id(listing))
        return real(listing)

    monkeypatch.setattr(run_scope, "_path_set", counting)
    run = run_check(["--types", "one,other", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert not_scanned_reasons(run.report, root) == {"c.py": "truncated"}
    assert [engine_block(run.report, k)["status"] for k in ("one", "other")] == ["partial"] * 2
    assert len(built) == 2 and len(set(built)) == 1, "one listing, asked about by each engine"
    assert len(run_scope._KEPT) == 1


def test_a_partial_engine_names_only_the_entries_that_have_a_remedy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")
    entries = [{"path": "a.py", "reason": "parse_error"}, {"path": "b.py", "reason": "too_large"}]
    install_engine(monkeypatch, "half", FakeEngine(
        lambda _s: FakeResult([], {"partial": True}, {}, [], [dict(e) for e in entries])
    ))
    target = base / "b.json"
    run = run_check(["--types", "half", "--root", str(root), "--write-baseline", str(target)], capsys)
    assert run.code == 2, run.text
    assert not target.exists()
    causes = [line.strip() for line in run.err.splitlines() if line.startswith("  half is partial")]
    assert causes[0] == (
        "half is partial: b.py (too_large): raise VULTURE_MAX_FILE_SIZE, or exclude it in .vultureignore"
    )
    assert len(causes) == 2 and "VULTURE_CWE778_MAX_LINE_CHARS" in causes[1], run.err
    assert not any("parse_error" in line for line in causes)


def test_a_file_deleted_during_the_run_is_one_entry(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")
    gone = write(root, "b.py", "x = 2\n")

    def deletes(source_path: str) -> list:
        gone.unlink()
        read_file_safe(Path(source_path) / "a.py")
        return []

    register(monkeypatch, "race", {"deletes": deletes})
    run = run_check(["--types", "race", "--root", str(root)], capsys)
    assert run.report is not None, run.text
    assert engine_block(run.report, "race")["errors"] == [], run.text
    assert not_scanned_reasons(run.report, root) == {"b.py": "deleted"}
    assert run.code == 0


def test_list_files_reads_a_final_globstar_as_every_file_below(base: Path) -> None:
    root = base / "repo"
    for rel in ("src/a.py", "src/pkg/b.py", "lib/c.py"):
        write(root, rel, "x = 1\n")
    listed = {Path(p).relative_to(root).as_posix() for p in list_files(str(root), "src/**")}
    assert listed == {"src/a.py", "src/pkg/b.py"}
