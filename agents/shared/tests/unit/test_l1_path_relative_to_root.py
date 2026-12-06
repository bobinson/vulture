"""L1's path check reads the path INSIDE the scanned project, never above it.

Rule findings carry absolute paths. The demote rule matches folder names such as
`build`, `data`, `docs`, `tests`, `cache` and `.cache`, so a project kept under a
folder with one of those names (`/srv/data/app`, `~/build/app`, `~/.cache/x`) had
every finding demoted as if it were test or vendored code. Only the part of the
path below the scan root may decide.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.validate.context_heuristics import run_l1


def _path_result(root: Path, rel: str) -> str:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x = 1\n", encoding="utf-8")
    finding = {"file_path": str(target), "line_start": 1, "category": "CWE-798"}
    (checks,) = run_l1([finding], source_root=str(root))
    return next(c.result for c in checks if c.id == "path")


@pytest.mark.parametrize("above", ["build", "data", "docs", "tests", ".cache", "out/target"])
def test_a_folder_above_the_root_does_not_demote(tmp_path: Path, above: str) -> None:
    assert _path_result(tmp_path / above / "app", "src/service.py") == "neutral"


@pytest.mark.parametrize("inside", ["tests/test_x.py", "vendor/lib.py", "docs/a.py", "build/gen.py"])
def test_a_folder_inside_the_root_still_demotes(tmp_path: Path, inside: str) -> None:
    assert _path_result(tmp_path / "data" / "app", inside) == "demoted"


def test_an_entry_point_inside_the_root_still_promotes(tmp_path: Path) -> None:
    assert _path_result(tmp_path / "build" / "app", "cmd/main.go") == "promoted"


def test_a_relative_path_is_read_as_it_is(tmp_path: Path) -> None:
    (checks,) = run_l1([{"file_path": "tests/x.py", "line_start": 1}], source_root=str(tmp_path))
    assert next(c.result for c in checks if c.id == "path") == "demoted"


def test_with_no_root_an_absolute_path_is_read_whole() -> None:
    (checks,) = run_l1([{"file_path": "/repo/tests/x.py", "line_start": 1}], source_root="")
    assert next(c.result for c in checks if c.id == "path") == "demoted"


def test_a_path_outside_the_root_is_read_whole(tmp_path: Path) -> None:
    other = tmp_path / "elsewhere" / "tests" / "x.py"
    (checks,) = run_l1([{"file_path": str(other), "line_start": 1}],
                       source_root=str(tmp_path / "app"))
    assert next(c.result for c in checks if c.id == "path") == "demoted"
