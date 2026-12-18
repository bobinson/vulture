"""A generic engine of `vulture check` over an agent's skill map (design §4.2).

``SkillEngine("cwe_agent.skills:SKILL_MAP")`` runs each skill of the map on the
selected files in map order, finalizes the rows as a server audit does, makes
their paths root-relative, and measures which selected files no skill read.

- Engine errors (exit 2): the map cannot be imported, the AST audit context
  cannot be entered, a skill raises (after ``retry_skill``), finalize raises.
  Each is one line ``"<type> ... failed: " + exception_detail(exc)`` (redacted,
  at most 200 characters). After a failed finalize the engine reports no rows.
- ``partial`` (the verdict's exit code): the selection lists an unreadable
  folder, a selected file was not read for a reason of its own (``too_large``,
  ``minified``, ``truncated``), a skill skipped long lines, or the AST tier fell
  back to regex for a fault of its worker pool.

Heavy modules (the audit runner, the AST context) are imported only once there
is a file to check, so a hook with nothing staged pays for none of them.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, get_args

from shared.offline.engines import EngineResult, resolve
from shared.offline.output import note
from shared.offline.selection import Selection, root_relative
from shared.tools import file_scanner, run_scope

_MAX_DETAIL = 200
# What ``file_scanner.scan_set_exclusion`` answers for a name outside the
# default scan set (``file_scanner._exclusion``): such a file is only counted.
_OUTSIDE_SET = "extension outside the scan set"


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
    ``default_gate`` is a severity name, or ``None`` (alert-only)."""

    skills: str
    default_gate: str | None = None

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
            return _failed(f"{self.type} skills failed to load: {_detail(exc)}")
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


def _failed(message: str) -> EngineResult:
    return EngineResult([], {}, {}, [message], [])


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
            return _failed(f"{tally.kind} AST context failed: {_detail(exc)}")
        mark = _skills_in_audit(tally, skill_map, root, token)
    findings = _finalize(tally, root)
    _relative_paths(findings, selection.root)
    outside, entries = _unread(selection, mark)
    inventory = {
        "skills": len(skill_map),
        "outside_file_set": outside,
        "partial": tally.partial or bool(entries) or _unreadable_folder(selection),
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
        if isinstance(path, str) and _absolute_under(path, root):
            row["file_path"] = root_relative(path, root)


def _absolute_under(path: str, root: Path) -> bool:
    candidate = Path(path)
    return candidate.is_absolute() and candidate.is_relative_to(root)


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
    (design §4.2 step 7, in that order)."""
    exclusion = file_scanner.scan_set_exclusion(path)
    if exclusion == _OUTSIDE_SET:
        return ""
    if path.stat().st_size > file_scanner.MAX_FILE_SIZE:
        return "too_large"
    return "minified" if exclusion else _truncated(path, cut)


def _truncated(path: Path, cut: Callable[[Path], bool]) -> str:
    return "truncated" if cut(path) else ""


def _unreadable_folder(selection: Selection) -> bool:
    return any(entry.get("reason") == "unreadable" for entry in selection.not_scanned)
