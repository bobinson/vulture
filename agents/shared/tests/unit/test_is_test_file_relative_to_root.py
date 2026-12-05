"""A project kept under a folder named like a test folder is not all tests.

`is_test_file` matched folder names (`tests`, `e2e`, `__tests__`) anywhere in
the absolute path, so a project stored at `~/tests/app` or `/work/e2e/app` had
every file treated as a test and skipped by the skills and the LLM tier. Only
the part of the path below the scan root may decide.
"""

from __future__ import annotations

import contextvars
from pathlib import Path

import pytest

from shared.tools.file_scanner import is_test_file, scan_all_files, scan_code_files, tree_files


def _project(root: Path) -> Path:
    for rel in ("src/service.py", "tests/test_x.py", "e2e/flow.py", "src/helper_test.py"):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x = 1\n", encoding="utf-8")
    return root


def _tests_of(files: list[Path], root: Path) -> set[str]:
    return {f.relative_to(root).as_posix() for f in files if is_test_file(f)}


EXPECTED = {"tests/test_x.py", "e2e/flow.py", "src/helper_test.py"}


@pytest.mark.parametrize("above", ["tests", "e2e", "__tests__", "test-utils"])
def test_scan_code_files_reads_only_below_the_root(tmp_path: Path, above: str) -> None:
    root = _project(tmp_path / above / "app")

    def run() -> set[str]:
        return _tests_of(scan_code_files(str(root)), root)

    assert contextvars.copy_context().run(run) == EXPECTED


def test_scan_all_files_binds_the_root(tmp_path: Path) -> None:
    root = _project(tmp_path / "tests" / "app")

    def run() -> set[str]:
        return _tests_of(scan_all_files(str(root)), root)

    assert contextvars.copy_context().run(run) == EXPECTED


def test_tree_files_binds_the_root(tmp_path: Path) -> None:
    root = _project(tmp_path / "e2e" / "app")

    def run() -> set[str]:
        return _tests_of(list(tree_files(str(root))), root)

    assert contextvars.copy_context().run(run) == EXPECTED


def test_a_path_outside_the_bound_root_is_read_whole(tmp_path: Path) -> None:
    root = _project(tmp_path / "app")
    other = tmp_path / "tests" / "other.py"

    def run() -> bool:
        scan_code_files(str(root))
        return is_test_file(other)

    assert contextvars.copy_context().run(run) is True


def test_with_no_walk_the_whole_path_is_read() -> None:
    assert contextvars.copy_context().run(is_test_file, Path("/srv/tests/app/x.py")) is True


def test_the_same_path_under_two_roots_is_classified_per_root(tmp_path: Path) -> None:
    outer = _project(tmp_path / "tests")
    inner = _project(outer / "pkg")
    target = inner / "src" / "service.py"

    def under(root: Path) -> bool:
        scan_code_files(str(root))
        return is_test_file(target)

    assert contextvars.copy_context().run(under, inner) is False
    assert contextvars.copy_context().run(under, outer) is False
    assert contextvars.copy_context().run(under, tmp_path) is True
