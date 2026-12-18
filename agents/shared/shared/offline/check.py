"""``vulture check``: the offline entry ``main(argv)`` (design §5.14).

Selects the files (whole repository by default, D29), runs each type named in
``--types`` through the engine registry, concatenates their findings and
prints ONE ``vulture-check/1`` JSON document on stdout; notes go to stderr.
No network call is made (D19) and nothing is written under the root.

Exit codes: 0 pass / no files, 1 blocked (only with an explicit
``--exit-on``, D9), 2 usage, git or engine error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from itertools import chain
from typing import Any, NoReturn

from shared.offline.engines import ENGINES, EngineRun, run_engine
from shared.offline.output import note as _note
from shared.offline.selection import CheckError, Selection, find_root, root_relative, select
from shared.offline.verdict import EXIT_ERROR, SEVERITIES, blocking_findings, decide
from shared.tools.file_scanner import clear_caches

PROG = "vulture check"
SCHEMA = "vulture-check/1"
_NETWORK = "--server, --api-key and --publish are not part of check: publishing arrives in 0111"
LONG_LINES = "long_lines_skipped"
_COUNT = re.compile(r"[0-9]{1,9}")  # a skipped-lines count, ASCII digits only


class _Parser(argparse.ArgumentParser):
    """argparse whose errors raise :class:`CheckError` instead of exiting."""

    def error(self, message: str) -> NoReturn:
        raise CheckError(message)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog=PROG, allow_abbrev=False,
                description="Check a repository offline (no server, no LLM).")
    p.add_argument("files", nargs="*", metavar="FILE", help="Check exactly these files.")
    p.add_argument("--types", help="Comma list of engines to run (required).")
    p.add_argument("--exit-on", type=str.lower, choices=SEVERITIES,
                   help="Exit 1 on a finding at or above this severity.")
    p.add_argument("--changed", action="store_true", help="Check the staged files.")
    p.add_argument("--base", metavar="REF", help="Check the files changed since the merge base with REF.")
    p.add_argument("--root", help="Repository root (default: the git top level, else the cwd).")
    p.add_argument("--document", action="store_true", help="Include each engine's documents.")
    p.add_argument("--tool-version", default="dev", help=argparse.SUPPRESS)
    for flag in ("--server", "--api-key"):
        p.add_argument(flag, help=argparse.SUPPRESS)
    p.add_argument("--publish", action="store_true", help=argparse.SUPPRESS)
    return p


def _available() -> str:
    return ", ".join(sorted(ENGINES))


def _types(raw: str | None) -> list[str]:
    if raw is None:
        raise CheckError(f"pass --types (available: {_available()})")
    names = list(dict.fromkeys(name.strip() for name in raw.split(",")))
    if not ENGINES.keys() >= set(names):
        raise CheckError(f"unknown --types {raw!r} (available: {_available()})")
    return names


def _mode(args: argparse.Namespace) -> str:
    chosen = [m for m, on in (("files", args.files), ("changed", args.changed),
                              ("base", args.base is not None)) if on]
    if len(chosen) > 1:
        raise CheckError("pass only one of: file names, --changed, --base")
    return next(iter(chosen), "full")


def _parse(argv: list[str] | None) -> argparse.Namespace:
    args = _parser().parse_intermixed_args(argv)
    if args.server is not None or args.api_key is not None or args.publish:
        raise CheckError(_NETWORK)
    args.types = _types(args.types)
    args.mode = _mode(args)
    return args


# --- the report ----------------------------------------------------------------


def _lines_skipped(entry: dict) -> int:
    """How many long lines a ``long_lines_skipped`` entry skipped: the count its
    engine gives as ``detail``. 0 for any other entry, or one without a count."""
    detail = str(entry.get("detail")) if entry.get("reason") == LONG_LINES else ""
    return int(detail) if _COUNT.fullmatch(detail) else 0


def _report_entry(path: str, entry: dict) -> dict:
    """One ``not_scanned`` row: ``{path, reason}``. A file whose engine skipped only
    its long lines was partly scanned, so it also gets ``partial`` and
    ``lines_skipped`` (D35)."""
    row: dict[str, Any] = {"path": path, "reason": entry.get("reason")}
    if count := _lines_skipped(entry):
        row |= {"partial": True, "lines_skipped": count}
    return row


def _not_scanned(selection: Selection, runs: list[EngineRun]) -> list[dict]:
    """Every dropped or unreadable path once, first entry wins."""
    merged: dict[str, dict] = {}
    entries = chain(selection.not_scanned, *(run.result.not_scanned for run in runs))
    for entry in entries:
        merged.setdefault(root_relative(entry["path"], selection.root), entry)
    return [_report_entry(path, entry) for path, entry in merged.items()]


def _coverage(selection: Selection, runs: list[EngineRun], listed: set[str]) -> tuple[list[str], int]:
    """Measured coverage: ``scanned`` = the selected files an engine read and did not
    list as not scanned; ``files_skipped`` = those no engine read and none listed.
    The three buckets (scanned, not_scanned, skipped) are disjoint."""
    read = frozenset().union(*(run.read for run in runs))
    scanned: list[str] = []
    skipped = 0
    for path in selection.files:
        rel = root_relative(path, selection.root)
        if rel in listed:
            continue
        if str(path) in read:
            scanned.append(rel)
        else:
            skipped += 1
    return scanned, skipped


def _status(run: EngineRun) -> str:
    """``failed`` on an engine error; else ``partial`` when the engine says so
    (a skill engine, design §4.2 step 8; cbom has no such key); else ``complete``."""
    if run.result.errors:
        return "failed"
    return "partial" if run.result.inventory.get("partial") else "complete"


def _engine_block(run: EngineRun) -> dict:
    return {"type": run.type, "status": _status(run),
            "errors": list(run.result.errors), "inventory": run.result.inventory}


def _section_policy(section: Any) -> Any:
    return section.get("policy") if isinstance(section, dict) else None


def _policy(runs: list[EngineRun]) -> Any:
    """The policy an engine's inventory names (``{id, sha256}``), else ``None``."""
    found = (_section_policy(v) for run in runs for v in run.result.inventory.values())
    return next(filter(None, found), None)


def _selection_block(selection: Selection) -> dict:
    block: dict[str, Any] = {"mode": selection.mode}
    if selection.base_ref is not None:
        block["base_ref"] = selection.base_ref
    if selection.unstaged:
        block["unstaged"] = list(selection.unstaged)
    return block


def _blocking(findings: list[dict], exit_on: str | None) -> list[dict]:
    """No ``--exit-on``, no gate (D9: CBOM alerts, it does not block)."""
    return blocking_findings(findings, exit_on) if exit_on else []


def _failed(runs: list[EngineRun]) -> bool:
    return any(run.result.errors for run in runs)


def _findings(runs: list[EngineRun]) -> list[dict]:
    """All engines' findings, concatenated: no cross-engine merge in 0110. A rollup
    parent of the validate stage is left out: its members are all in the list, so
    every row keeps its own identity and nothing is counted twice."""
    return [row for run in runs for row in run.result.findings if not row.get("is_rollup")]


def _documents(runs: list[EngineRun]) -> dict:
    return {run.type: run.result.documents for run in runs if run.result.documents}


def build_report(args: argparse.Namespace, selection: Selection, runs: list[EngineRun]) -> tuple[dict, int]:
    """The ``vulture-check/1`` document and the exit code."""
    findings = _findings(runs)
    not_scanned = _not_scanned(selection, runs)
    scanned, skipped = _coverage(selection, runs, {e["path"] for e in not_scanned})
    verdict, code = decide(_failed(runs), _blocking(findings, args.exit_on), len(selection.files))
    report = {
        "schema": SCHEMA, "tool_version": args.tool_version, "policy": _policy(runs),
        "verdict": verdict, "exit_on": args.exit_on, "selection": _selection_block(selection),
        "files_selected": len(selection.files), "scanned": scanned, "not_scanned": not_scanned,
        "engines": [_engine_block(run) for run in runs], "files_skipped": skipped,
        "findings": findings,
    }
    if args.document:
        report["documents"] = _documents(runs)
    return report, code


# --- output ----------------------------------------------------------------------


def _not_scanned_note(entry: dict) -> str:
    if entry.get("partial"):
        n = entry["lines_skipped"]
        return f"partly scanned: {entry['path']} ({n} long line{'s' * (n != 1)} skipped)"
    return f"not scanned: {entry['path']} ({entry['reason']})"


def _outside_note(engine: dict) -> str:
    """One line for an engine that counted selected files outside its file set."""
    n = engine["inventory"].get("outside_file_set")
    return f"{engine['type']}: {n} selected files are outside its file set" if n else ""


_NAMED = 10  # staged files named in the unstaged note; the rest are counted


def _unstaged_notes(selection: dict) -> list[str]:
    """The one note for staged files that also have unstaged changes (design §4.11)."""
    names = selection.get("unstaged") or []
    return [_unstaged_note(names)] if names else []


def _unstaged_note(names: list[str]) -> str:
    files = "file also has" if len(names) == 1 else "files also have"
    return (f"note: {len(names)} staged {files} unstaged changes; their working-tree copies "
            f"were checked, not the staged ones: {_named(names)}")


def _named(names: list[str]) -> str:
    """At most ``_NAMED`` names, then how many more."""
    more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
    return ", ".join(names[:_NAMED]) + more


def _notes(report: dict) -> Iterable[str]:
    errors = (f"ERROR: {e}" for engine in report["engines"] for e in engine["errors"])
    outside = filter(None, map(_outside_note, report["engines"]))
    return chain(errors, outside, _unstaged_notes(report["selection"]),
                 map(_not_scanned_note, report["not_scanned"]))


def _emit(report: dict, code: int) -> int:
    for line in _notes(report):
        _note(line)
    try:
        sys.stdout.write(json.dumps(report, indent=2, default=str) + "\n")
        sys.stdout.flush()
    except (OSError, ValueError, AttributeError) as exc:  # stdout closed: no verdict was delivered
        _note(f"{PROG}: error: cannot write the report: {exc}")
        return EXIT_ERROR
    return code


def _check(argv: list[str] | None) -> int:
    args = _parse(argv)
    selection = select(find_root(args.root), args.mode, base_ref=args.base,
                       names=args.files, document=args.document)
    runs = [run_engine(name, selection) for name in args.types]
    return _emit(*build_report(args, selection, runs))


def main(argv: list[str] | None = None) -> int:
    """Run ``vulture check``; the exit code (never raises for a usage error)."""
    clear_caches()
    try:
        return _check(argv)
    except CheckError as exc:
        _note(f"{PROG}: error: {exc}")
    except Exception as exc:  # a broken check is exit 2: never a pass, never "blocked"
        _note(f"{PROG}: error: {type(exc).__name__}: {exc}")
    return EXIT_ERROR
