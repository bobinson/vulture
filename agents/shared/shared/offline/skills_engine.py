"""A generic engine of `vulture check` over an agent's skill map (design §4.2).

``SkillEngine("cwe_agent.skills:SKILL_MAP")`` runs each skill of the map on the
selected files in map order, finalizes the rows as a server audit does, makes
their paths root-relative, and measures which selected files no skill read.

- Engine errors (exit 2): the map cannot be imported, the AST audit context
  cannot be entered, a skill raises (after ``retry_skill``), finalize raises.
  Each is one line ``"<type> ... failed: " + exception_detail(exc)`` (redacted,
  at most 200 characters). After a failed finalize the engine reports no rows.
- ``partial`` (a status; the exit code does not change): the selection lists
  an unreadable folder, a selected file was not read for a reason of its own
  (``too_large``, ``minified``, ``truncated``, ``unreadable``, or ``deleted``
  during the run), a skill skipped long lines, or the AST tier fell back to
  regex for a fault of its worker pool.

Heavy modules (the audit runner, the AST context) are imported only once there
is a file to check, so a hook with nothing staged pays for none of them.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, get_args

from shared.offline.engines import EngineResult, failed, resolve
from shared.offline.output import note
from shared.offline.selection import (
    DELETED,
    MINIFIED,
    TOO_LARGE,
    TRUNCATED,
    UNREADABLE,
    Selection,
    root_relative,
)
from shared.tools import file_scanner, membudget, run_scope

_MAX_DETAIL = 200

# Feature 0114 P1: when the skills run in a pool of worker processes.
MIN_PARALLEL_FILES = 64  # below this many selected files, start-up costs more than it saves
MAX_SKILL_WORKERS = 8  # past 8 workers the longest skill decides the time
SKILL_WORKER_RESERVE = 512 * 1024 * 1024  # the memory set aside for each worker


def skill_workers(skills: int, files: int, limits: membudget.Limits) -> int:
    """How many worker processes run the skills: 1 (in process) below
    ``MIN_PARALLEL_FILES`` files or with one skill, else
    ``min(skills, membudget.workers(limits, SKILL_WORKER_RESERVE, MAX_SKILL_WORKERS))``."""
    raise NotImplementedError("0114: skill_workers")


def submission_order(names: Iterable[str], order: Iterable[str]) -> list[str]:
    """The skill ``names`` in the order a pool gets them: the names of ``order`` that are
    in ``names``, in that order, then the rest in ``names``' order. An unknown name in
    ``order`` is ignored."""
    raise NotImplementedError("0114: submission_order")


def extract(result: object) -> list[dict]:
    """Normalise a skill's return (``{"findings": [...]}`` or a bare list)."""
    if isinstance(result, dict):
        return result.get("findings", [])
    if isinstance(result, list):
        return result
    return []


@dataclass(frozen=True)
class SkillEngine:
    """An offline engine over the skill map ``skills`` (``"<module>:<attribute>"``).
    ``default_gate`` is a severity name, or ``None`` (alert-only). ``order`` names
    skills, slowest first: a parallel run submits them first, then the rest in
    map order (the report keeps map order)."""

    skills: str
    default_gate: str | None = None
    # Feature 0114 A1: skill names, slowest first; submitted first to the worker pool.
    order: tuple[str, ...] = ()

    @property
    def type(self) -> str:
        """The engine's type: ``"cwe_agent.skills:SKILL_MAP"`` -> ``"cwe"``."""
        return self.skills.partition(".")[0].removesuffix("_agent")

    def run(self, selection: Selection) -> EngineResult:
        """Run every skill of the map on ``selection``."""
        if not selection.files:
            return EngineResult([], {}, {}, [], [])
        try:
            skill_map = resolve(self.skills)
        except Exception as exc:  # a map that cannot be loaded is an engine error
            return failed(f"{self.type} skills failed to load: {_detail(exc)}")
        return _run(_Tally(self.type), selection, skill_map)


@dataclass
class _Tally:
    """What the skills of one run gave: their rows, errors and per-skill record."""

    kind: str
    rows: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    per_skill: dict[str, dict] = field(default_factory=dict)
    partial: bool = False


def _detail(exc: BaseException) -> str:
    from shared.llm.errors import exception_detail

    return exception_detail(exc, max_len=_MAX_DETAIL)


def _scope(selection: Selection) -> AbstractContextManager[None]:
    """A changed-files run lists from its selected files (design §4.3); a full
    run walks as the server does."""
    if selection.mode == "full":
        return nullcontext()
    return run_scope.scan_only(selection.root, selection.files)


def _run(
    tally: _Tally, selection: Selection, skill_map: dict[str, Callable[[str], Any]]
) -> EngineResult:
    from shared.ast import context

    root = str(selection.root)
    with _scope(selection):
        try:
            token = context.enter(root)
        except Exception as exc:  # no audit context: no skill may run
            return failed(f"{tally.kind} AST context failed: {_detail(exc)}")
        mark = _skills_in_audit(tally, skill_map, root, token)
    findings = _finalize(tally, root)
    _relative_paths(findings, selection.root)
    outside, entries = _unread(selection, mark)
    inventory = {
        "skills": len(skill_map),
        "outside_file_set": outside,
        "partial": tally.partial or bool(entries) or bool(selection.unreadable_folders),
        "per_skill": tally.per_skill,
    }
    return EngineResult(findings, inventory, {}, tally.errors, entries)


def _skills_in_audit(
    tally: _Tally, skill_map: dict[str, Callable[[str], Any]], root: str, token: Any
) -> int:
    """Run the skills in the entered audit, read its AST signal, then leave it.
    The truncation mark, taken before the first skill (design §4.4)."""
    from shared.ast import context

    audit = context.current()
    mark = run_scope.truncation_mark()
    try:
        for name, fn in skill_map.items():
            _run_skill(tally, name, fn, root)
        tally.partial |= _ast_fell_back(tally.kind, audit.coverage.snapshot(root)["files"])
    finally:
        context.leave(token)
    return mark


def _run_skill(tally: _Tally, name: str, fn: Callable[[str], Any], root: str) -> None:
    """One skill through the audit's own retry; a raise is one engine error."""
    from shared.llm.errors import retry_skill

    start, output, status = time.perf_counter(), None, "ok"
    try:
        output = retry_skill(fn, root)
    except Exception as exc:  # one crashed skill: the others still run
        tally.errors.append(f"{tally.kind} skill {name} failed: {_detail(exc)}")
        status = "failed"
    rows = extract(output)
    tally.rows.extend(rows)
    tally.partial |= _skipped_lines(tally.kind, name, output)
    seconds = round(time.perf_counter() - start, 2)
    tally.per_skill[name] = {"findings": len(rows), "seconds": seconds, "status": status}


def _skipped_lines(kind: str, name: str, output: object) -> bool:
    """A skill that skipped over-long lines (only a total): its notes go to stderr."""
    if not isinstance(output, dict) or not output.get("skipped_long_lines"):
        return False
    for text in output.get("notes", ()):
        note(f"{kind} skill {name}: {text}")
    return True


@cache
def _pool_faults() -> frozenset[str]:
    """The fallback reasons that are a fault of the AST worker pool, not of the
    file: the breaker's faults, and the pool answers an audit does not memoise."""
    from shared.ast.coverage import BREAKER_FAULTS, MEMOISED_REASONS, FallbackReason

    return frozenset(BREAKER_FAULTS) | (frozenset(get_args(FallbackReason)) - MEMOISED_REASONS)


def _ast_fell_back(kind: str, files: dict) -> bool:
    """Whether the AST tier fell back to regex for a fault of its pool; one line if so."""
    count = _pool_fault_files(files["fallback"])
    if not (count or files["breaker_tripped"]):
        return False
    note(f"{kind}: the AST tier fell back to regex for {count} file(s)")
    return True


def _pool_fault_files(fallback: dict[str, int]) -> int:
    faults = _pool_faults()
    return sum(n for reason, n in fallback.items() if reason in faults)


def _finalize(tally: _Tally, root: str) -> list[dict]:
    """The rows as a server audit with the LLM off gives them; none on a raise,
    since finalize redacts in place and some rows never reached it."""
    from shared import audit_runner

    try:
        return audit_runner.finalize_skill_findings(tally.rows, root, f"vulture-check-{tally.kind}")
    except Exception as exc:  # a failed finalize is an engine error with no rows
        tally.errors.append(f"{tally.kind} finalize failed: {_detail(exc)}")
        return []


def _relative_paths(findings: list[dict], root: Path) -> None:
    """Each non-empty absolute ``file_path`` under ``root`` made root-relative, in
    place; any other value (``""``, ``None``, ``"."``, a missing key) kept."""
    for row in findings:
        path = row.get("file_path")
        if isinstance(path, str) and (rel := _under(path, root)):
            row["file_path"] = rel


def _under(path: str, root: Path) -> str:
    """``path`` root-relative when it is absolute and under ``root``, else ``""``."""
    candidate = Path(path)
    if not candidate.is_absolute():
        return ""
    try:
        return candidate.relative_to(root).as_posix()
    except ValueError:
        return ""


def _unread(selection: Selection, mark: int) -> tuple[int, list[dict]]:
    """The selected files this engine did not read: the count outside its file
    set, and a ``not_scanned`` entry for each it should have read."""
    read = file_scanner.recorded_reads()
    cut = run_scope.truncated_since(selection.root, mark)
    unread = [path for path in selection.files if str(path) not in read]
    entries = list(_entries(unread, selection.root, cut))
    return len(unread) - len(entries), entries


def _entries(unread: list[Path], root: Path, cut: Callable[[Path], bool]) -> Iterator[dict]:
    for path in unread:
        if reason := _reason(path, cut):
            yield {"path": root_relative(path, root), "reason": reason}


def _reason(path: Path, cut: Callable[[Path], bool]) -> str:
    """Why an unread selected file is listed, or ``""`` when it is only counted
    (design §4.2 step 7, in that order). A file that went away during the run
    is ``deleted``, and one this user cannot read is ``unreadable``: neither
    fails the engine, and neither is only counted."""
    exclusion = file_scanner.scan_set_exclusion(path)
    if exclusion == file_scanner.OUTSIDE_SCAN_SET:
        return ""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return DELETED if isinstance(exc, FileNotFoundError) else UNREADABLE
    return _sized_reason(path, size, exclusion, cut)


def _sized_reason(path: Path, size: int, exclusion: str, cut: Callable[[Path], bool]) -> str:
    if size > file_scanner.MAX_FILE_SIZE:
        return TOO_LARGE
    if exclusion:
        return MINIFIED
    return _truncated(path, cut) or _unreadable(path)


def _truncated(path: Path, cut: Callable[[Path], bool]) -> str:
    return TRUNCATED if cut(path) else ""


def _unreadable(path: Path) -> str:
    """``unreadable`` for a file in the scan set this user may not read: a
    reader's ``OSError`` gave ``None``, so no skill saw it. One check, made
    only for a file no skill read."""
    return "" if os.access(path, os.R_OK) else UNREADABLE
