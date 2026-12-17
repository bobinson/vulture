#!/usr/bin/env python3
"""Coverage gate: every file named in the gate list is fully covered.

`make coverage-gate` runs the tests; this script reads the gate list
(scripts/coverage-gate.txt, whose header gives its format) and judges the data:

    coverage_gate.py paths LIST           print the listed paths (for the Makefile)
    coverage_gate.py check LIST           before the tests: every path names a file
    coverage_gate.py verify LIST DIR      after them: every listed file was measured,
                                          and every Go statement ran

DIR holds `python.coverage` and `go.out`. The percentages of the Python files are
judged by `coverage report`, which leaves out a file it has no data for; `verify`
fails on such a file. `verify` needs `coverage` (agents/.venv-dev) and go.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain, filterfalse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GO_MODULES = ("backend", "cli")
SUFFIXES = {"agents": ".py", **dict.fromkeys(GO_MODULES, ".go")}


def read_list(path: Path) -> list[str]:
    """The listed paths: comments and blank lines dropped."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def expand(entry: str) -> list[Path]:
    """The source files an entry stands for."""
    pattern = f"{entry.removesuffix('*')}**/*" if entry.endswith("/*") else entry
    return list(filter(_is_gated, ROOT.glob(pattern)))


def _is_gated(path: Path) -> bool:
    """A source file of its tree's language; Go test files are not gated."""
    suffix = SUFFIXES.get(path.relative_to(ROOT).parts[0])
    return path.suffix == suffix and not path.name.endswith("_test.go")


# ── the list ──────────────────────────────────────────────────────────────


def check(gate_list: Path) -> list[str]:
    entries = read_list(gate_list)
    if not entries:
        return [f"{gate_list}: the list names no path"]
    return [f"{entry}: {_NO_FILE}" for entry in entries if not expand(entry)]


_NO_FILE = "no such source file (agents/: .py; backend/ and cli/: .go)"


# ── the data ──────────────────────────────────────────────────────────────


def verify(gate_list: Path, data: Path) -> list[str]:
    entries = set(read_list(gate_list))
    files = sorted(set(chain.from_iterable(map(expand, entries))))
    python = list(filter(_is_python, files))
    go = list(filterfalse(_is_python, files))
    return verify_python(python, data / "python.coverage") + verify_go(go, data / "go.out", entries)


def _is_python(path: Path) -> bool:
    return path.suffix == ".py"


def verify_python(files: list[Path], data_file: Path) -> list[str]:
    if not files:
        return []
    from coverage import CoverageData

    data = CoverageData(str(data_file))
    data.read()
    measured = data.measured_files()
    return [f"{_rel(path)}: no coverage data" for path in files if str(path) not in measured]


def verify_go(files: list[Path], profile: Path, entries: set[str]) -> list[str]:
    if not files:
        return []
    names = dict(chain.from_iterable(_built(module, files) for module in GO_MODULES))
    data = GoData(names, read_profile(profile))
    return list(filter(None, (data.judge(path, entries) for path in files)))


@dataclass
class GoData:
    names: dict[Path, str]  # file -> its name in the profile; only files this platform builds
    missed: dict[str, set[int]]  # name -> first lines of its blocks that never ran

    def __post_init__(self) -> None:
        self.packages = set(map(_package, self.missed))

    def judge(self, path: Path, entries: set[str]) -> str:
        """What is wrong with *path*; empty when nothing is."""
        rel = _rel(path)
        name = self.names.get(path)
        if name is None:
            return _unbuilt(rel, listed=rel in entries)
        if _package(name) not in self.packages:
            return f"{rel}: no coverage data: no test ran its package"
        # No row in a measured package: the file holds no statement.
        lines = ", ".join(map(str, sorted(self.missed.get(name, ()))))
        return lines and f"{rel}: no test reaches the statements at line {lines}"


def _unbuilt(rel: str, *, listed: bool) -> str:
    """A file this platform does not build has no data. That is a problem only
    when the list names the file itself, not when a pattern matches it."""
    if listed:
        return f"{rel}: no coverage data: this platform does not build it"
    print(f"note: {rel}: not measured: this platform does not build it")
    return ""


def _package(name: str) -> str:
    return name.rpartition("/")[0]


def _built(module: str, files: list[Path]) -> Iterator[tuple[Path, str]]:
    """(file, its name in a coverage profile) for the files this platform builds."""
    folders = {str(path.parent) for path in files if ROOT / module in path.parents}
    if folders:
        yield from _go_list(module, sorted(folders))


def _go_list(module: str, folders: list[str]) -> Iterator[tuple[Path, str]]:
    template = '{{range .GoFiles}}{{$.Dir}}/{{.}}\t{{$.ImportPath}}/{{.}}{{"\\n"}}{{end}}'
    argv = ["go", "list", "-e", "-f", template, *folders]
    proc = subprocess.run(argv, cwd=ROOT / module, stdout=subprocess.PIPE, text=True, check=True)
    for line in filter(None, proc.stdout.splitlines()):
        path, name = line.split("\t")
        yield Path(path), name


def read_profile(profile: Path) -> dict[str, set[int]]:
    """{file: first lines of its blocks that never ran}, from the profile's
    `file:start.col,end.col statements count` rows."""
    missed: dict[str, set[int]] = {}
    for block, hit in _blocks(profile).items():
        name, _, span = block.rpartition(":")
        lines = missed.setdefault(name, set())
        if not hit:
            lines.add(int(span.split(".", 1)[0]))
    return missed


def _blocks(profile: Path) -> dict[str, bool]:
    """{block: it ran}. A block can have one row per test binary: one run is enough."""
    ran: dict[str, bool] = {}
    for row in profile.read_text().splitlines()[1:]:
        block, _statements, count = row.rsplit(" ", 2)
        ran[block] = ran.get(block, False) or count != "0"
    return ran


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


# ── entry point ───────────────────────────────────────────────────────────


def _report(problems: list[str]) -> int:
    for problem in problems:
        print(f"FAIL {problem}")
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    command, gate_list, *rest = argv
    if command == "paths":
        print("\n".join(read_list(Path(gate_list))))
        return 0
    if command == "check":
        return _report(check(Path(gate_list)))
    return _report(verify(Path(gate_list), Path(rest[0])))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
