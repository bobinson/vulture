#!/usr/bin/env python3
"""Cyclomatic complexity ratchet: product code stays below 5.

Every product function (tests excluded) must have cyclomatic complexity below
LIMIT. Functions that were already at LIMIT or more when the rule began are
listed, with their complexity, in scripts/complexity_baseline.txt. The gate
fails on a function at LIMIT or more that the list does not name, on a listed
function whose complexity went up, and on a listed function that is now below
LIMIT or gone, so the list shrinks as the code improves and never grows.

Go is measured with gocyclo (backend/ and cli/), Python with radon (agents/).
Run it with a Python that has radon, such as agents/.venv-dev/bin/python:

    complexity_gate.py            check (what `make complexity` runs)
    complexity_gate.py --update   drop fixed entries, lower improved ones
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

LIMIT = 5
ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "complexity_baseline.txt"
GO_MODULES = ("backend", "cli")
PY_TREE = "agents"
_SKIP_PARTS = frozenset({"tests", "__pycache__", ".venv", ".venv-dev", ".venv-tools", "node_modules"})
_HEADER = (
    "# Functions at cyclomatic complexity 5 or more when the < 5 rule began.\n"
    "# `make complexity` fails on any other function at 5+, and on an entry that grew.\n"
    "# Never add a line by hand: refactor instead. `make complexity-update` drops fixed entries.\n"
)


@dataclass
class Result:
    new: list[str] = field(default_factory=list)
    grown: list[tuple[str, int, int]] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.new or self.grown or self.stale)


def compare(current: dict[str, int], baseline: dict[str, int]) -> Result:
    """Check *current* (functions at LIMIT or more) against *baseline*."""
    result = Result()
    for key, cc in sorted(current.items()):
        _place(result, key, cc, baseline.get(key))
    result.stale = sorted(k for k in baseline if k not in current)
    return result


def _place(result: Result, key: str, cc: int, allowed: int | None) -> None:
    if allowed is None:
        result.new.append(key)
    elif cc > allowed:
        result.grown.append((key, allowed, cc))


def shrink(baseline: dict[str, int], current: dict[str, int]) -> dict[str, int]:
    """The baseline with fixed entries dropped and improved ones lowered."""
    return {k: min(v, current[k]) for k, v in baseline.items() if k in current}


def read_baseline(path: Path) -> dict[str, int]:
    if not path.exists():
        return {}
    return dict(_entry(line) for line in _entry_lines(path))


def _entry_lines(path: Path) -> Iterator[str]:
    return filter(lambda line: line and not line.startswith("#"), path.read_text().splitlines())


def _entry(line: str) -> tuple[str, int]:
    cc, key = line.split("\t", 1)
    return key, int(cc)


def write_baseline(path: Path, entries: dict[str, int]) -> None:
    ordered = sorted(entries.items(), key=lambda kv: (-kv[1], kv[0]))
    path.write_text(_HEADER + "".join(f"{cc}\t{key}\n" for key, cc in ordered))


# ── Go ────────────────────────────────────────────────────────────────────


def parse_gocyclo(output: str, module: str) -> dict[str, int]:
    """`<cc> <pkg> <func> <file>:<line>:<col>` lines -> {key: cc}."""
    entries: dict[str, int] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            path = parts[-1].rsplit(":", 2)[0]
            entries[f"go:{module}/{path}:{' '.join(parts[2:-1])}"] = int(parts[0])
    return entries


def go_entries(module: str) -> dict[str, int]:
    gocyclo = shutil.which("gocyclo") or str(Path.home() / "go" / "bin" / "gocyclo")
    argv = [gocyclo, "-over", str(LIMIT - 1), "-ignore", r"_test\.go$", "."]
    proc = subprocess.run(argv, cwd=ROOT / module, capture_output=True, text=True, check=False)
    if proc.returncode not in (0, 1):
        sys.exit(f"gocyclo failed in {module}: {proc.stderr.strip()}")
    return parse_gocyclo(proc.stdout, module)


# ── Python ────────────────────────────────────────────────────────────────


def python_entries(tree: Path, label: str) -> dict[str, int]:
    """{key: cc} for every product function in *tree* at LIMIT or more."""
    entries: dict[str, int] = {}
    for path in sorted(_product_files(tree)):
        rel = f"{label}/{path.relative_to(tree).as_posix()}"
        _add_unique(entries, rel, _measure(path))
    return entries


def _product_files(tree: Path) -> Iterator[Path]:
    for path in tree.rglob("*.py"):
        rel = path.relative_to(tree)
        if not (_SKIP_PARTS & set(rel.parts[:-1]) or _is_test_name(path.name)):
            yield path


def _is_test_name(name: str) -> bool:
    return name.startswith("test_") or name == "conftest.py"


def _measure(path: Path) -> list[tuple[str, int]]:
    from radon.complexity import cc_visit

    return list(_flatten(cc_visit(path.read_text(encoding="utf-8"))))


def _flatten(blocks: list) -> Iterator[tuple[str, int]]:
    for block in blocks:
        if hasattr(block, "methods"):
            yield from _flatten(block.methods)
            continue
        yield block.fullname, block.complexity
        yield from _flatten(block.closures)


def _add_unique(entries: dict[str, int], rel: str, measured: list[tuple[str, int]]) -> None:
    seen: dict[str, int] = {}
    for name, cc in measured:
        seen[name] = seen.get(name, 0) + 1
        suffix = f"#{seen[name]}" if seen[name] > 1 else ""
        if cc >= LIMIT:
            entries[f"py:{rel}:{name}{suffix}"] = cc


# ── report and entry point ────────────────────────────────────────────────


def report(result: Result) -> str:
    lines = [f"NEW (must be below {LIMIT}): {key}" for key in result.new]
    lines += [f"GREW {old} -> {now}: {key}" for key, old, now in result.grown]
    lines += [f"FIXED or gone, still listed: {key}" for key in result.stale]
    return "\n".join([*lines, _RULE])


_RULE = (
    f"Rule: product functions must be below {LIMIT}. Refactor new or grown ones; "
    "for fixed ones run `make complexity-update` and commit the baseline."
)


def measure_all() -> dict[str, int]:
    entries: dict[str, int] = {}
    for module in GO_MODULES:
        entries.update(go_entries(module))
    entries.update(python_entries(ROOT / PY_TREE, PY_TREE))
    return entries


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)
    current, baseline = measure_all(), read_baseline(BASELINE)
    if args.init:
        return _init(current)
    if args.update:
        write_baseline(BASELINE, shrink(baseline, current))
        return 0
    return _check(current, baseline)


def _check(current: dict[str, int], baseline: dict[str, int]) -> int:
    result = compare(current, baseline)
    if result.ok:
        print(f"complexity OK ({len(baseline)} listed functions to burn down)")
        return 0
    print(report(result))
    return 1


def _init(current: dict[str, int]) -> int:
    if BASELINE.exists():
        sys.exit("baseline exists; --init only starts the rule. Use --update.")
    write_baseline(BASELINE, current)
    return 0


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update", action="store_true", help="drop fixed entries, lower improved ones")
    parser.add_argument("--init", action="store_true", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


if __name__ == "__main__":
    sys.exit(main())
