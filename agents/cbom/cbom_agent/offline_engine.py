"""The CBOM engine of `vulture check` (design §5.14, D5, D9, D29).

`ENGINE.run(selection)` inventories the selected files with the same `analyze` and `assemble`
as the agent, with scope `full` or `changed-files`, and passes the findings through
`finalize_skill_findings` so they are redacted and shaped as a server audit's are (D25). No
staging copy: the runner has already applied the walker's ignore rules to the selection.

- A problem with one file goes to `not_scanned` (F6-F11) and never changes the exit code.
- An inventory that cannot be built (F1) or a policy that does not load (F2) is an engine
  error: `cbom inventory failed: <ExceptionClass>`, status `failed`, score 0 (D8).
- The CycloneDX document is returned only when the selection asks for documents.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cbom_agent.core.analyze import UNREADABLE, CbomConfig, analyze, with_folders
from cbom_agent.core.assemble import (
    Assembled,
    assemble,
    failed_result,
    source_entry,
    start_status,
)
from cbom_agent.core.model import NotScanned
from cbom_agent.core.policy import Policy, load_policy
from shared.audit_runner import finalize_skill_findings
from shared.offline.engines import EngineResult
from shared.offline.selection import Selection

RUN_ID = "vulture-check-cbom"
FAILED_TEXT = "cbom inventory failed"


def _not_scanned(entries: list[NotScanned]) -> list[dict[str, str]]:
    """Files read incompletely, as `{path, reason, detail?}`, the entry the agent sends (a
    manifest without its lock is read). A long-lines entry hands its count to the runner as
    `detail`, so the report can say the file was partly scanned (D35)."""
    return [source_entry(n) for n in entries]


def _inventory(out: Assembled) -> dict[str, Any]:
    """One home for the score (§5.10): beside `pqc_readiness`, never inside it."""
    return {"pqc_readiness": out.pqc_readiness, "score": out.score}


def _documents(out: Assembled, selection: Selection) -> dict[str, Any]:
    if selection.document and out.document is not None:
        return {"cyclonedx": out.document}
    return {}


def _failed(exc: Exception, policy: Policy | None, selection: Selection) -> EngineResult:
    out = failed_result(policy, scope=selection.scope)
    return EngineResult([], _inventory(out), _documents(out, selection),
                        [f"{FAILED_TEXT}: {type(exc).__name__}"], [])


def _unreadable_folders(selection: Selection) -> list[str]:
    """The folders the selection's walk could not list (its `unreadable` entries). Never the
    scanner's global record: any `clear_caches()` empties it, so an engine that ran before
    this one could turn the run `complete` (design §4.5)."""
    return [e["path"] for e in selection.not_scanned if e.get("reason") == UNREADABLE]


def _build(selection: Selection, policy: Policy) -> Assembled:
    inv = with_folders(analyze(selection.files, selection.root, CbomConfig()),
                       _unreadable_folders(selection))
    return assemble(inv, policy, scope=selection.scope, status=start_status(inv))


def _result(selection: Selection, out: Assembled) -> EngineResult:
    """Rollup parents of the validate stage stay in: the runner leaves them out for every
    engine (`shared.offline.check`)."""
    findings = finalize_skill_findings(out.findings, str(selection.root), RUN_ID)
    return EngineResult(findings, _inventory(out), _documents(out, selection), [],
                        _not_scanned(out.incomplete))


@dataclass(frozen=True, slots=True)
class CbomEngine:
    """The engine object the registry names (`cbom_agent.offline_engine:ENGINE`)."""

    def run(self, selection: Selection) -> EngineResult:
        policy: Policy | None = None
        try:
            policy = load_policy()
            out = _build(selection, policy)
        except Exception as exc:  # F1 / F2: an engine error, never a crash and never ready
            return _failed(exc, policy, selection)
        return _result(selection, out)


ENGINE = CbomEngine()
