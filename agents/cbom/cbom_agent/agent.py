"""CBOM agent (design §5.2, D6, D8): one skill under `run_combined_audit`, skills only.

`run_audit` parses the config (§5.15), binds it for the skill in `CURRENT_RUN`, and runs the
shared runner with the LLM, judge and memory phases off whatever the request or the
environment says. A per-run `InventoryCollector` receives the skill's outcome
(`skill_output_sink`), gives the readiness score (`score_override`) and adds `pqc_readiness`,
`cbom_document` and, when the inventory failed or stopped early, `scan_truncated` and
`degraded_reason` to the result (`result_extra`).

The wrapper re-yields the runner's events. It adds the config notes after the first event,
and, just before the runner's `result` event, the notes on files not fully read, on the size
budget, and at most one `ERROR:` line. It never emits a `result` event of its own.
"""

from __future__ import annotations

from collections.abc import Generator, Iterable, Iterator
from dataclasses import replace
from typing import Any, Protocol

from cbom_agent.config import invalid_note, parse_config
from cbom_agent.core.assemble import (
    FAILED,
    PARTIAL,
    Assembled,
    assemble,
    attach_document,
    failed_result,
)
from cbom_agent.core.cyclonedx import DROPPED_FOR_SIZE
from cbom_agent.core.model import Inventory, NotScanned
from cbom_agent.core.policy import Policy, load_policy
from cbom_agent.skills import SKILL_MAP
from cbom_agent.skills.crypto_inventory import CURRENT_RUN, SCOPE, SkillRun
from shared.audit_kwargs import shared_audit_kwargs
from shared.audit_runner import run_combined_audit
from shared.transport.event_emitter import AgUiEventEmitter

RESULT_HEAD = "event: result\n"
ERROR_PREFIX = "ERROR: "
MAX_NOTED_SOURCES = 20
OK = "ok"

# Sink status -> (readiness status, ERROR text) when the skill gave no usable inventory.
NOT_OK: dict[str | None, tuple[str, str]] = {
    "error": (FAILED, "cbom inventory failed: {error}"),
    "timeout": (PARTIAL, "cbom inventory incomplete: timeout"),
    "cancelled": (PARTIAL, "cbom inventory incomplete: cancelled"),
    None: (PARTIAL, "cbom inventory incomplete: no result"),
}
DEADLINE_TEXT = "cbom inventory incomplete: deadline"

BUDGET_NOTES = {
    "composition:occurrences_trimmed":
        "CBOM document over the size budget: occurrences beyond the first 20 per asset "
        "were trimmed.",
    "composition:transitive_libraries_dropped":
        "CBOM document over the size budget: non-crypto transitive libraries were dropped.",
}
DROPPED_NOTE = ("CBOM document over the size budget: the document was dropped; "
                "findings are kept.")


class SkillOutputLike(Protocol):
    """What the runner hands `skill_output_sink` (D6 `SkillOutput`), read by attribute."""

    status: str
    value: dict[str, Any] | None
    error_class: str | None


def _short(name: str | None) -> str:
    """The class name of a possibly dotted `error_class`."""
    return (name or "Exception").rsplit(".", 1)[-1]


def _source_note(sources: list[NotScanned]) -> list[str]:
    """One note naming the files not fully read (F6-F11), or none."""
    if not sources:
        return []
    named = ", ".join(f"{s.path} ({s.reason})" for s in sources[:MAX_NOTED_SOURCES])
    more = len(sources) - MAX_NOTED_SOURCES
    tail = f" and {more} more" if more > 0 else ""
    return [f"cbom: {len(sources)} file(s) not fully read: {named}{tail}."]


def _refs(document: dict[str, Any] | None) -> list[str]:
    return [c.get("bom-ref", "") for c in (document or {}).get("compositions", [])]


def _budget_notes(out: Assembled) -> list[str]:
    """One note per size-budget step the document went through (§5.11); a dropped document
    went through every step."""
    if out.pqc_readiness.get("document") == DROPPED_FOR_SIZE:
        return [*BUDGET_NOTES.values(), DROPPED_NOTE]
    return [BUDGET_NOTES[ref] for ref in _refs(out.document) if ref in BUDGET_NOTES]


def _safe_policy(policy: Policy | None) -> Policy | None:
    """The run's policy, else a fresh load; None when it does not load (F2)."""
    if policy is not None:
        return policy
    try:
        return load_policy()
    except Exception:  # F2: reported through the skill's own failure
        return None


def _empty(policy: Policy | None, status: str) -> Assembled:
    """D8: no inventory -- status `failed` or `partial`, score 0, never ready."""
    if policy is None:
        out = failed_result(None, scope=SCOPE)
        return replace(out, pqc_readiness={**out.pqc_readiness, "status": status})
    return assemble(Inventory([], [], complete=False), policy, scope=SCOPE, status=status,
                    with_document=False)


class InventoryCollector:
    """Per-run state of one audit; its three methods are the runner options (D6)."""

    def __init__(self, run: SkillRun, notes: Iterable[str] = ()) -> None:
        self._run = run
        self._status: str | None = None
        self._error_class: str | None = None
        self._inventory: Inventory | None = None
        self._findings: list[dict[str, Any]] = []
        self._out: Assembled | None = None
        self._notes = list(notes)

    # ------------------------------------------------------------ runner options

    def sink(self, skill: str, output: SkillOutputLike) -> None:
        self._status, self._error_class = output.status, output.error_class
        self._inventory = (output.value or {}).get("inventory") if output.status == OK else None

    def score(self, findings: list[dict[str, Any]]) -> int:
        self._findings = findings
        return self._base().score

    def extra(self) -> dict[str, Any]:
        out = self._documented(self._base())
        self._notes += _source_note(out.incomplete) + _budget_notes(out)
        extra: dict[str, Any] = {"pqc_readiness": out.pqc_readiness, "cbom_document": out.document}
        error = self.error_text()
        if error is not None:
            extra.update(scan_truncated=True, degraded_reason=error)
        return extra

    # ------------------------------------------------------------ wrapper side

    def error_text(self) -> str | None:
        """The failure text (without `ERROR: `), from the sink's record alone."""
        if self._status != OK:
            return NOT_OK.get(self._status, NOT_OK[None])[1].format(
                error=_short(self._error_class))
        return None if self._inventory is not None and self._inventory.complete else DEADLINE_TEXT

    def drain_notes(self) -> list[str]:
        notes, self._notes = self._notes, []
        return notes

    # ------------------------------------------------------------ assembly

    def _base(self) -> Assembled:
        """The assembly without its document, made once."""
        if self._out is None:
            self._out = self._assembled()
        return self._out

    def _assembled(self) -> Assembled:
        if self._status == OK and self._run.assembled is not None:
            return self._run.assembled
        status = NOT_OK.get(self._status, NOT_OK[None])[0]
        return _empty(_safe_policy(self._run.policy), status)

    def _documented(self, out: Assembled) -> Assembled:
        """`out` with its document, sized against the runner's final findings (§5.11)."""
        policy = _safe_policy(self._run.policy)
        if policy is None:
            return out
        inventory = self._inventory or Inventory([], [], complete=False)
        return attach_document(out, inventory, policy, self._findings, scope=SCOPE)


def _relay(chunks: Iterable[str], collector: InventoryCollector,
           emitter: AgUiEventEmitter) -> Iterator[str]:
    """Re-yield the runner's events; pending notes follow each event, and the closing notes
    and the `ERROR:` line come once, just before the `result` event."""
    for chunk in chunks:
        if chunk.startswith(RESULT_HEAD):
            yield from _closing(collector, emitter)
        yield chunk
        yield from (emitter.text_message(note) for note in collector.drain_notes())


def _closing(collector: InventoryCollector, emitter: AgUiEventEmitter) -> Iterator[str]:
    yield from (emitter.text_message(note) for note in collector.drain_notes())
    error = collector.error_text()
    if error is not None:
        yield emitter.text_message(ERROR_PREFIX + error)


def _reset(token: Any) -> None:
    """Reset `CURRENT_RUN`; a generator closed from another context cannot, so unbind."""
    try:
        CURRENT_RUN.reset(token)
    except ValueError:
        CURRENT_RUN.set(None)


def run_audit(
    run_id: str,
    source_path: str,
    config: dict[str, Any],
    prior_findings: list[dict[str, Any]] | None = None,
) -> Generator[str, None, None]:
    """Run the CBOM audit and yield SSE events. `prior_findings` is not used: no memory."""
    categories, settings, invalid = parse_config(config)
    run = SkillRun(settings)
    collector = InventoryCollector(run, (invalid_note(key) for key in invalid))
    kw = shared_audit_kwargs(config, source_path, None, "cbom", prior_context="")
    kw.update(use_llm=False, validate_use_llm=False, llm_tier3=False)
    token = CURRENT_RUN.set(run)
    try:
        yield from _relay(run_combined_audit(
            run_id=run_id,
            source_path=source_path,
            categories=categories,
            skill_map=SKILL_MAP,
            domain_label="crypto inventory",
            **kw,
            skill_output_sink=collector.sink,
            score_override=collector.score,
            result_extra=collector.extra,
            # `None`, deliberately: categories come from pqc_policy.json (§5.9.9).
            category_enum=None,
        ), collector, AgUiEventEmitter(run_id))
    finally:
        _reset(token)
