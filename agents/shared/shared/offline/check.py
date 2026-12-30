"""``vulture check``: the offline entry ``main(argv)`` (design §5.14).

Selects the files (whole repository by default, D29), runs each type named in
``--types`` through the engine registry, concatenates their findings and
prints ONE ``vulture-check/1`` JSON document on stdout; notes go to stderr.
No network call is made (D19) and nothing is written under the root, with
one exception (P24): ``--write-baseline FILE`` writes exactly that file,
atomically, after a full run with no failed or partial engine (design §4.9).

Exit codes: 0 pass / no files, 1 blocked, 2 usage, git or engine error. The
gate (design §7): ``--exit-on <severity>`` is the floor of every engine,
``--exit-on none`` blocks nothing, and without it each engine blocks at its own
``default_gate`` (none: it only alerts, 0110 D9). A full run that selects no
file while a floor applies is an error too: an ignore file that hides every
file cannot turn a gated step into a pass (§4.10).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from shared.offline import baseline
from shared.offline.engines import ENGINES, EngineRun, run_engine
from shared.offline.output import note as _note
from shared.offline.selection import (
    DELETED,
    MINIFIED,
    OUTSIDE_ROOT,
    TOO_LARGE,
    TRUNCATED,
    UNREADABLE,
    CheckError,
    Selection,
    find_root,
    real_path,
    root_relative,
    select,
)
from shared.offline.verdict import (
    EXIT_ERROR,
    SEVERITIES,
    blocking_positions,
    decide,
    is_rollup_parent,
    severity_of,
)
from shared.tools.file_scanner import clear_caches

PROG = "vulture check"
SCHEMA = "vulture-check/1"
_NETWORK = "--server, --api-key and --publish are not part of check: publishing arrives in 0111"
LONG_LINES = "long_lines_skipped"
_COUNT = re.compile(r"[0-9]{1,9}")  # a skipped-lines count, ASCII digits only
NO_GATE = "none"  # --exit-on none: no engine blocks


class _Parser(argparse.ArgumentParser):
    """argparse whose errors raise :class:`CheckError` instead of exiting."""

    def error(self, message: str) -> NoReturn:
        raise CheckError(message)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog=PROG, allow_abbrev=False,
                description="Check a repository offline (no server, no LLM).")
    p.add_argument("files", nargs="*", metavar="FILE", help="Check exactly these files.")
    p.add_argument("--types", help="Comma list of engines to run (required).")
    p.add_argument("--exit-on", type=str.lower, choices=(*SEVERITIES, NO_GATE),
                   help="Exit 1 on a finding at or above this severity, in every engine "
                        "(none: never). Default: each engine's own gate.")
    p.add_argument("--changed", action="store_true", help="Check the staged files.")
    p.add_argument("--base", metavar="REF", help="Check the files changed since the merge base with REF.")
    p.add_argument("--root", help="Repository root (default: the git top level, else the cwd).")
    p.add_argument("--document", action="store_true", help="Include each engine's documents.")
    p.add_argument("--baseline", metavar="FILE",
                   help="Mark the findings FILE knows; only new findings block.")
    p.add_argument("--write-baseline", metavar="FILE",
                   help="Write the findings of this full run to FILE as a baseline.")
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


def _split(argv: list[str] | None) -> tuple[list[str], list[str]]:
    """The flags before the first ``--`` and the file names after it. The names
    never reach the parser: some Python 3.12 releases read a name such as
    ``--exit-on=none`` after ``--`` as a flag (§4.8)."""
    given = sys.argv[1:] if argv is None else argv
    cut = given.index("--") if "--" in given else len(given)
    return given[:cut], given[cut + 1 :]


def _parse(argv: list[str] | None) -> argparse.Namespace:
    flags, names = _split(argv)
    args = _parser().parse_intermixed_args(flags)
    args.files = [*args.files, *names]
    if args.server is not None or args.api_key is not None or args.publish:
        raise CheckError(_NETWORK)
    args.types = _types(args.types)
    args.mode = _mode(args)
    _write_rules(args)
    args.known = _known(args)
    return args


def _known(args: argparse.Namespace) -> dict[str, list[int]] | None:
    """The line lists of the ``--baseline`` file (``None`` without it). A bad
    file is a usage error."""
    return None if args.baseline is None else baseline.load(args.baseline)


def _write_rules(args: argparse.Namespace) -> None:
    """``--write-baseline`` goes with neither ``--baseline`` nor a run that is
    not full: a baseline of a change set would cover only its files (§4.9)."""
    if args.write_baseline is None:
        return
    if args.baseline is not None:
        raise CheckError("--baseline and --write-baseline cannot be used together")
    if args.mode != "full":
        raise CheckError("--write-baseline needs a full run (no file names, --changed or --base)")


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


class _Judged(NamedTuple):
    """One engine's rows in the report and what its gate made of them."""

    run: EngineRun
    rows: list[dict]  # its rows of the report's findings, rollups out
    floor: str | None  # the floor that applied; None: no floor
    blocking: list[int]  # positions in the report's findings of its rows that block


def _engine_block(judged: _Judged, selected: frozenset[str]) -> dict:
    run = judged.run
    return {"type": run.type, "status": _status(run), "errors": list(run.result.errors),
            "inventory": run.result.inventory, "summary": _summary(judged, selected),
            "exit_on": judged.floor}


def _summary(judged: _Judged, selected: frozenset[str]) -> dict:
    """``engines[].summary`` (design §6): counts over this engine's rows; ``scanned``
    = the selected files it read."""
    counts = Counter(map(severity_of, judged.rows))
    inventory = judged.run.result.inventory
    return {"findings": len(judged.rows), "by_severity": {s: counts[s] for s in SEVERITIES},
            "blocking": len(judged.blocking), "scanned": len(judged.run.read & selected),
            "outside_file_set": inventory.get("outside_file_set") or 0}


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


def _floor(gate: str | None, exit_on: str | None) -> str | None:
    """The floor of an engine whose own gate is ``gate`` (design §7)."""
    if exit_on is None:
        return gate
    return None if exit_on == NO_GATE else exit_on


def _judge(runs: list[EngineRun], exit_on: str | None, selected_count: int) -> list[_Judged]:
    """Each engine's rows, floor and blocking positions. The verdict, every
    ``summary.blocking`` and ``blocking_rows`` all come from here, so they agree."""
    judged: list[_Judged] = []
    start = 0
    for run in runs:
        rows, floor = _rows(run), _floor(run.gate, exit_on)
        judged.append(_Judged(run, rows, floor, _positions(rows, floor, start, selected_count)))
        start += len(rows)
    return judged


def _positions(rows: list[dict], floor: str | None, start: int, selected_count: int) -> list[int]:
    """The positions of ``rows`` (the first at ``start``) that block. Nothing blocks
    without a floor, nor in a run that selected no file (F13: verdict ``no_files``)."""
    if not (floor and selected_count):
        return []
    return [start + i for i in _new_blocking(rows, floor)]


def _new_blocking(rows: list[dict], floor: str) -> list[int]:
    """The positions in ``rows`` that block at ``floor``, a row the baseline
    knows (``baseline: true``) left out: only new findings block (§4.8)."""
    return [i for i in blocking_positions(rows, floor) if not rows[i].get("baseline")]


def _gated_but_empty(mode: str, selected_count: int, floors: Iterable[str | None]) -> bool:
    """A full run that selected no file while a floor applies (design §7, F22)."""
    return mode == "full" and not selected_count and any(floors)


def _error(selection: Selection, judged: list[_Judged]) -> bool:
    """Verdict ``error``: an engine error, or a gated full run that selected no file."""
    failed = any(j.run.result.errors for j in judged)
    floors = (j.floor for j in judged)
    return failed or _gated_but_empty(selection.mode, len(selection.files), floors)


def _rows(run: EngineRun) -> list[dict]:
    """One engine's findings without the rollup parents of the validate stage:
    their members are all in the list, so nothing is counted twice."""
    return [row for row in run.result.findings if not is_rollup_parent(row)]


def _findings(runs: list[EngineRun]) -> list[dict]:
    """All engines' findings, concatenated in ``--types`` order, rollups out: no
    cross-engine merge, so every row keeps its own identity."""
    return [row for run in runs for row in _rows(run)]


# The note on files that can hide findings, per change-set mode (design §4.10).
_CHANGE_WORDS = ("this change edits", "have them reviewed")
_HIDE_WORDS = {
    "changed": _CHANGE_WORDS,
    "base": _CHANGE_WORDS,
    "files": ("the files checked include", "have changes to them reviewed"),
}


_ROOT_IGNORE = ".vultureignore"  # the scanner reads only the root one
# Files that hide findings at any depth: a .gitignore rules its folder, and a
# pyvenv.cfg makes the walk prune its folder (no negation brings it back).
_HIDING_NAMES = frozenset({".gitignore", "pyvenv.cfg"})


def _suppressors(selection: Selection, baselines: frozenset[str]) -> list[str]:
    """The root ``.vultureignore``, every ``.gitignore`` and ``pyvenv.cfg``, and
    the ``--baseline`` file (``baselines``: its root-relative names) among a
    change set's candidates under the root, sorted; ``[]`` in a full run, which
    cannot know what changed. A git deletion is never a candidate
    (``--diff-filter=d``)."""
    if selection.mode not in _HIDE_WORDS:
        return []
    found = _candidates(selection, _hiding_names(baselines))
    return sorted(rel for rel in found if _hides(rel, baselines))


def _hiding_names(baselines: frozenset[str]) -> frozenset[str]:
    """The file names that can hide findings, the ``--baseline`` file's included."""
    return _HIDING_NAMES | {_ROOT_IGNORE} | {rel.rpartition("/")[2] for rel in baselines}


def _candidates(selection: Selection, names: frozenset[str]) -> Iterator[str]:
    """The candidates under the root that may hide findings, root-relative: the
    selected files with one of ``names`` (tested first, so only those few are
    made root-relative) and the dropped ones (a file an ignore rule hides,
    itself included, is ``ignored``)."""
    yield from _named_files(selection, names)
    yield from (e["path"] for e in selection.not_scanned if e["reason"] != OUTSIDE_ROOT)


def _named_files(selection: Selection, names: frozenset[str]) -> Iterator[str]:
    root = selection.root
    return (root_relative(path, root) for path in selection.files if path.name in names)


def _hides(rel: str, baselines: frozenset[str]) -> bool:
    """The root ``.vultureignore``, a ``.gitignore`` or ``pyvenv.cfg`` at any
    depth, or a name of the ``--baseline`` file."""
    return rel == _ROOT_IGNORE or rel in baselines or rel.rpartition("/")[2] in _HIDING_NAMES


def _rel_under(path: Path, root: Path) -> str | None:
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else None


def _baseline_rel(args: argparse.Namespace, root: Path) -> str | None:
    """The ``--baseline`` file root-relative, compared after ``real_path`` (a
    link is named as itself); ``None`` without the flag or when the file is
    outside the root."""
    return None if args.baseline is None else _rel_under(real_path(args.baseline), root)


def _baseline_names(args: argparse.Namespace, root: Path) -> frozenset[str]:
    """The ``--baseline`` file's root-relative names: its own (``real_path``)
    and, for a link, its target's, each only when under the root.
    ``baseline.load`` reads through a link, so a change to either can hide
    findings."""
    if args.baseline is None:
        return frozenset()
    spellings = (real_path(args.baseline), Path(os.path.realpath(args.baseline)))
    return frozenset(filter(None, (_rel_under(path, root) for path in spellings)))


def _marked(args: argparse.Namespace, rows: list[dict], mode: str, given: str | None) -> dict:
    """With ``--baseline``: mark every report row (``rows``) in place, before
    the gate reads them, and return the ``baseline`` key (§6): its path
    root-relative when the file is under the root (``given``), else as given;
    ``{}`` without it."""
    if args.known is None:
        return {}
    counts = baseline.mark(rows, args.known, mode == "full")
    return {"baseline": {"path": given or args.baseline, **counts}}


def _documents(runs: list[EngineRun]) -> dict:
    return {run.type: run.result.documents for run in runs if run.result.documents}


def build_report(args: argparse.Namespace, selection: Selection, runs: list[EngineRun]) -> tuple[dict, int]:
    """The ``vulture-check/1`` document and the exit code."""
    given = _baseline_rel(args, selection.root)
    rows = _findings(runs)
    marked = _marked(args, rows, selection.mode, given)
    judged = _judge(runs, args.exit_on, len(selection.files))
    blocking_rows = list(chain.from_iterable(j.blocking for j in judged))
    not_scanned = _not_scanned(selection, runs)
    scanned, skipped = _coverage(selection, runs, {e["path"] for e in not_scanned})
    verdict, code = decide(_error(selection, judged), blocking_rows, len(selection.files))
    selected = frozenset(map(str, selection.files))
    report = {
        "schema": SCHEMA, "tool_version": args.tool_version, "policy": _policy(runs),
        "verdict": verdict, "exit_on": args.exit_on, "selection": _selection_block(selection),
        "files_selected": len(selection.files), "scanned": scanned, "not_scanned": not_scanned,
        "engines": [_engine_block(j, selected) for j in judged], "files_skipped": skipped,
        "findings": rows, "blocking_rows": blocking_rows,
    }
    return report | marked | _optional(args, selection, runs), code


def _optional(args: argparse.Namespace, selection: Selection, runs: list[EngineRun]) -> dict:
    """The keys a report holds only sometimes: ``documents`` with ``--document``,
    ``suppressors_changed`` when a change set holds such a file (§6)."""
    extra: dict[str, Any] = {}
    if args.document:
        extra["documents"] = _documents(runs)
    if names := _suppressors(selection, _baseline_names(args, selection.root)):
        extra["suppressors_changed"] = names
    return extra


# --- --write-baseline (design §4.9, P24) ------------------------------------------

# A not_scanned reason that leaves a file out of a baseline, and its fix (§11).
_REMEDIES = {
    TOO_LARGE: "raise VULTURE_MAX_FILE_SIZE, or exclude it in .vultureignore",
    MINIFIED: "set VULTURE_SCAN_MINIFIED=true, or exclude it in .vultureignore",
    TRUNCATED: "raise VULTURE_MAX_FILES, or exclude files in .vultureignore",
    UNREADABLE: "make it readable, or exclude it in .vultureignore",
    DELETED: "it went away during the run: run again",
}
# The two causes of a partial engine that have no not_scanned entry (F18, F12).
_UNLISTED = ("lines it skipped or an AST fallback, as its note above says: raise "
             "VULTURE_CWE778_MAX_LINE_CHARS (or 0 to turn the guard off), or run again")


_NO_FILE = ("no file was selected, yet a gate applies: check that .vultureignore and "
            ".gitignore do not hide every file")


def _refusal(selection: Selection, runs: list[EngineRun], report: dict) -> list[str]:
    """Why no baseline may be written: one line per cause of each engine that is
    not complete, with its remedy, else the error of a gated full run that
    selected no file (F22). Empty: the run is complete."""
    causes = [line for run in runs for line in _engine_causes(run, selection)]
    return causes or _no_file_cause(report)


def _no_file_cause(report: dict) -> list[str]:
    return [_NO_FILE] if _empty_notes(report) else []


def _engine_causes(run: EngineRun, selection: Selection) -> list[str]:
    status = _status(run)
    if status == "complete":
        return []
    errors = (f"{error} (fix it and run again)" for error in run.result.errors)
    causes = chain(errors, _entry_causes(run, selection), _unlisted(run))
    return [f"{run.type} is {status}: {cause}" for cause in causes]


def _entry_causes(run: EngineRun, selection: Selection) -> Iterator[str]:
    """Each ``not_scanned`` entry (the engine's, and an unreadable folder of the
    selection) that left a file out, with its remedy."""
    for entry in chain(selection.not_scanned, run.result.not_scanned):
        if fix := _REMEDIES.get(entry.get("reason")):
            yield f"{root_relative(entry['path'], selection.root)} ({entry['reason']}): {fix}"


def _unlisted(run: EngineRun) -> list[str]:
    return [_UNLISTED] if run.result.inventory.get("partial") else []


def _write_baseline(args: argparse.Namespace, selection: Selection, runs: list[EngineRun],
                    report: dict) -> bool:
    """Write the ``--write-baseline`` file from the report's rows; False (each
    cause on stderr) when a failed or partial engine, or a gated run with no
    file, refuses it, or the write fails. A refused write leaves the file as it was."""
    head = f"{PROG}: error: --write-baseline {args.write_baseline}: not written"
    if causes := _refusal(selection, runs, report):
        _note(f"{head}: a baseline records one complete run")
        for cause in causes:
            _note(f"  {cause}")
        return False
    try:
        baseline.write(Path(args.write_baseline), report["findings"], args.tool_version)
    except OSError as exc:
        _note(f"{head}: {exc}")
        return False
    return True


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
            f"were checked, not the staged ones: {_name_list(names)}")


def _name_list(names: list[str]) -> str:
    """At most ``_NAMED`` names, then how many more."""
    more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
    return ", ".join(names[:_NAMED]) + more


_EMPTY = f"ERROR: {_NO_FILE} (--exit-on none allows a run with no file)"


def _empty_notes(report: dict) -> list[str]:
    """The ``ERROR:`` line of a gated full run that selected no file (design §7)."""
    floors = (engine["exit_on"] for engine in report["engines"])
    empty = _gated_but_empty(report["selection"]["mode"], report["files_selected"], floors)
    return [_EMPTY] if empty else []


def _suppressor_notes(report: dict) -> list[str]:
    """The one note naming the files of a change set that can hide findings (§4.10)."""
    names = report.get("suppressors_changed")
    if not names:
        return []
    lead, ask = _HIDE_WORDS[report["selection"]["mode"]]
    return [f"note: {lead} files that can hide findings: {', '.join(names)}; {ask}"]


def _notes(report: dict) -> Iterable[str]:
    errors = (f"ERROR: {e}" for engine in report["engines"] for e in engine["errors"])
    outside = filter(None, map(_outside_note, report["engines"]))
    return chain(errors, _empty_notes(report), outside, _unstaged_notes(report["selection"]),
                 _suppressor_notes(report), map(_not_scanned_note, report["not_scanned"]))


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
    report, code = build_report(args, selection, runs)
    if args.write_baseline is not None and not _write_baseline(args, selection, runs, report):
        report["verdict"], code = "error", EXIT_ERROR
    return _emit(report, code)


def _terminate(_signum: int, _frame: object) -> NoReturn:
    # The Go client is silent on exit 2 with no report (the engine says why).
    _note(f"{PROG}: error: stopped by SIGTERM before the report was written")
    raise SystemExit(EXIT_ERROR)


@contextmanager
def _stopped_cleanly() -> Iterator[None]:
    """For the length of the block, SIGTERM (the Go client's stop at its
    deadline) raises ``SystemExit(2)``, so ``finally`` blocks, ``atexit`` and
    ``weakref.finalize`` (the AST workers' temp folders, a baseline's temp
    file) run before the process ends; SIGKILL after the grace still bounds a
    call stuck in C code. Only the main thread may set a handler."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(signal.SIGTERM, _terminate)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def main(argv: list[str] | None = None) -> int:
    """Run ``vulture check``; the exit code (never raises for a usage error;
    SIGTERM raises ``SystemExit(2)``).

    A Python caller that runs this from a script must launch it under
    ``if __name__ == "__main__":``. On a large selection the skills run in
    worker processes started with the ``spawn`` method, and each worker
    imports the caller's main module again: unguarded, that import would
    start ``check`` once more in every worker. (``python -c`` and the Go
    client's launch have no main module file, so nothing is imported again.)"""
    clear_caches()
    with _stopped_cleanly():
        return _guarded(argv)


def _guarded(argv: list[str] | None) -> int:
    try:
        return _check(argv)
    except CheckError as exc:
        _note(f"{PROG}: error: {exc}")
    except Exception as exc:  # a broken check is exit 2: never a pass, never "blocked"
        _note(f"{PROG}: error: {type(exc).__name__}: {exc}")
    return EXIT_ERROR
