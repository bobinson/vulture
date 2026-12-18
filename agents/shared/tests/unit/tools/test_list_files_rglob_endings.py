"""``list_files`` reads the end of a pattern as ``Path.rglob`` does from Python
3.13 on: a final ``**`` or ``.`` lists the files below, a final ``/`` only
directories, so no file."""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.tools import file_scanner
from shared.tools.file_lister import list_files


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    file_scanner.clear_caches()
    for rel in ("src/s.py", "d/src", "m.py", ".hidden.py"):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    return tmp_path


@pytest.mark.parametrize(("pattern", "want"), [
    (".", [".hidden.py", "d/src", "m.py", "src/s.py"]),
    ("**/.", [".hidden.py", "d/src", "m.py", "src/s.py"]),
    ("src/**", ["src/s.py"]),            # never the FILE named src
    ("src/**/**", ["src/s.py"]),
    ("*/**", ["d/src", "src/s.py"]),     # ``**`` needs a name below ``*``
    ("m.py/**", []),
    ("src/.", ["d/src"]),
    ("src/", []),
    ("src/**/", []),
    ("./", []),
])
def test_the_end_of_a_pattern(tree: Path, pattern: str, want: list[str]) -> None:
    got = [Path(p).relative_to(tree).as_posix() for p in list_files(str(tree), pattern)]
    assert got == want
    assert got == sorted(p.relative_to(tree).as_posix() for p in tree.rglob(pattern) if p.is_file())
