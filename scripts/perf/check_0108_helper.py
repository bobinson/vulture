#!/usr/bin/env python3
"""In-process measurements for scripts/perf/check_0108.sh (feature 0108).

Run it as `python -I check_0108_helper.py <command>`. It always measures the
agents of the checkout it lives in, so the copy in a worktree of an older
commit measures that commit's code. Each command prints one JSON object.

  baseline      the CWE skills run one by one, then finalize: the code path
                `check --types cwe` is compared with
  engine-times  the seconds each engine takes inside one `check` run
  walks         the walks of the whole tree one `check` run makes, by phase
                and caller, and its findings that need the route model
  large-tree    write the generated tree of the worst-case memory gate
  parity        the rows only `check --types cwe` has and the rows only the
                server path (an LLM-off audit) has, by the keys of
                shared.testing.parity: both lists empty is a pass (G4)
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
import traceback
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

AGENTS = Path(__file__).resolve().parents[2] / "agents"
sys.path[:0] = [str(AGENTS / name) for name in ("shared", "cwe", "cbom")]

LARGE_TREE_FILES = 1500
LARGE_TREE_BYTES = 500 * 1000  # under the scanner's 512 KB read cap
# The memory limit was set for files that take 1.48 MB each in the read caches.
# The line length decides that: 22 characters take 2.04 MB, 79 take 1.30 MB.
LARGE_TREE_LINE = "# a comment line of the worst-case memory fixture\n"
_FILE_SCANNER = "shared.tools.file_scanner"
_PHASES = {
    ("shared.audit_runner", "finalize_skill_findings"): "finalize",
    ("shared.offline.selection", "select"): "selection",
}


# --- the walk spy ----------------------------------------------------------


def _callers() -> list[tuple[str, str]]:
    """``(module, function)`` of each caller outside this file, innermost first."""
    frames = (frame for frame, _ in traceback.walk_stack(sys._getframe()))
    stack = [(frame.f_globals.get("__name__", ""), frame.f_code.co_name) for frame in frames]
    return [c for c in stack if c[0] != __name__]


def _walk_record(stack: list[tuple[str, str]]) -> tuple[str, str]:
    """The phase a walk belongs to, and the first caller outside the scanner."""
    phase = next((_PHASES[c] for c in stack if c in _PHASES), "skills")
    caller = next((c for c in stack if c[0] != _FILE_SCANNER), ("", "?"))
    return phase, ".".join(caller)


@contextmanager
def spy_walks() -> Iterator[list[tuple[str, str]]]:
    """Record every top-level walk: the walk calls itself once per folder, so
    only a call that starts at the scan root counts."""
    from shared.tools import file_scanner

    seen: list[tuple[str, str]] = []
    walk = file_scanner._walk_tree

    def spy(root: Path, scan_root: Path, *args: Any, **kwargs: Any) -> Any:
        if root == scan_root:
            seen.append(_walk_record(_callers()))
        return walk(root, scan_root, *args, **kwargs)

    with patch.object(file_scanner, "_walk_tree", spy):
        yield seen


def _walk_summary(seen: list[tuple[str, str]]) -> dict:
    """The number of walks per phase, and who made them."""
    counts = Counter(phase for phase, _ in seen)
    return {
        "walks": {phase: counts[phase] for phase in ("selection", "skills", "finalize")},
        "walk_callers": [f"{phase}: {caller}" for phase, caller in seen],
    }


# --- commands --------------------------------------------------------------


def _timed(fn: Callable[[], Any]) -> tuple[Any, float]:
    start = time.perf_counter()
    result = fn()
    return result, round(time.perf_counter() - start, 3)


def _skill_rows(root: str, errors: list[dict]) -> list[dict]:
    """Every CWE skill over ``root``, in an audit context of its own."""
    from cwe_agent.offline import _run_skills
    from shared.ast import context

    token = context.enter(root)
    try:
        return _run_skills(root, errors)
    finally:
        context.leave(token)


def baseline(args: argparse.Namespace) -> dict:
    from shared.audit_runner import finalize_skill_findings

    errors: list[dict] = []
    with spy_walks() as seen:
        rows, skills_s = _timed(lambda: _skill_rows(args.root, errors))
        found, finalize_s = _timed(lambda: finalize_skill_findings(rows, args.root, "perf-baseline"))
    return {"skills_s": skills_s, "finalize_s": finalize_s, "findings": len(found),
            "errors": errors, **_walk_summary(seen)}


def _check_report(args: argparse.Namespace) -> dict:
    """The report of one in-process `check` run. Exit code 2 is a failure."""
    from shared.offline import check

    out = io.StringIO()
    with redirect_stdout(out):
        code = check.main(["--types", args.types, "--root", args.root, *args.mode])
    if code == check.EXIT_ERROR:
        raise SystemExit(f"check --types {args.types} failed (exit {code})")
    return json.loads(out.getvalue())


def engine_times(args: argparse.Namespace) -> dict:
    from shared.offline import check

    times: dict[str, float] = {}
    run_engine = check.run_engine

    def clocked(name: str, selection: Any) -> Any:
        run, times[name] = _timed(lambda: run_engine(name, selection))
        return run

    with patch.object(check, "run_engine", clocked):
        _check_report(args)
    return {"engine_s": times}


def _wiring_rows(findings: list[dict]) -> list[str]:
    """The findings whose mitigation lives in the route wiring: they make
    finalize build the route model."""
    from shared.validate.refutation import REFUTATION_MAP, Scope

    wiring = {cwe for cwe, rule in REFUTATION_MAP.items() if rule.scope is Scope.WIRING}
    return [f"{f['category']} {f['file_path']}:{f['line_start']}"
            for f in findings if f.get("category") in wiring]


def walks(args: argparse.Namespace) -> dict:
    with spy_walks() as seen:
        report = _check_report(args)
    return {**_walk_summary(seen), "findings": len(report["findings"]),
            "wiring_rows": _wiring_rows(report["findings"])}


def _server_rows(root: str) -> list[dict]:
    """The findings of an LLM-off cwe audit of ``root``: the server path."""
    from cwe_agent.config import ALL_CATEGORIES
    from cwe_agent.skills import SKILL_MAP
    from shared.audit_runner import run_combined_audit
    from shared.tools.file_scanner import clear_caches

    clear_caches()
    events = run_combined_audit(run_id="perf-parity", source_path=root,
                                categories=list(ALL_CATEGORIES), skill_map=SKILL_MAP,
                                use_llm=False, validate_use_llm=False)
    for event in events:
        lines = event.split("\n")
        if "event: result" in lines:
            data = json.loads(next(ln for ln in lines if ln.startswith("data:"))[5:])
            return [row for row in data["findings"] if not row.get("is_rollup")]
    raise SystemExit("the server path gave no result event")


def parity(args: argparse.Namespace) -> dict:
    from shared.testing.parity import parity_keys

    root = Path(args.root)
    server = parity_keys(_server_rows(args.root), root)
    args.types, args.mode = "cwe", []
    check = parity_keys(_check_report(args)["findings"], root)
    return {"check_only": sorted(map(list, check - server), key=str),
            "server_only": sorted(map(list, server - check), key=str)}


def large_tree(args: argparse.Namespace) -> dict:
    """Many files just under the read cap: every file is read and split, there
    are more of them than the read caches keep, and comments are cheap to scan."""
    out = Path(args.dir)
    out.mkdir(parents=True)  # never write into a folder that exists
    text = LARGE_TREE_LINE * (LARGE_TREE_BYTES // len(LARGE_TREE_LINE))
    for n in range(LARGE_TREE_FILES):
        (out / f"m{n:04}.py").write_text(text, encoding="utf-8")
    return {"files": LARGE_TREE_FILES, "bytes_per_file": len(text)}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="command")

    def add(name: str, run: Callable[[argparse.Namespace], dict], *flags: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name)
        sub.set_defaults(run=run)
        for flag in flags:
            sub.add_argument(flag, required=True)
        return sub

    add("baseline", baseline, "--root")
    for name, run in (("engine-times", engine_times), ("walks", walks)):
        add(name, run, "--types", "--root").add_argument(
            "--changed", dest="mode", action="store_const", const=["--changed"], default=[])
    add("large-tree", large_tree, "--dir")
    add("parity", parity, "--root")
    return parser


def main() -> int:
    args = _parser().parse_args()
    result = args.run(args)
    print(json.dumps(result, indent=2))
    return 1 if result.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
