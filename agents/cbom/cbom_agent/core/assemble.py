"""Findings, readiness, score and CycloneDX from an Inventory (design §5.9.8-§5.11).

The only place those four are built; the agent and the offline engine both call `assemble`.
Every item is assessed once (`Policy.assess`, cached per distinct item); readiness counts one
unit per `(asset bom-ref, file)` (§5.10), and `counts`, `by_function` and `quantum` use the
same units, so they reconcile with `in_scope_total`.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from cbom_agent.core.analyze import CbomConfig, has_unreadable_folder
from cbom_agent.core.assets import Assessed, asset_ref, incomplete_sources
from cbom_agent.core.cyclonedx import DROPPED_FOR_SIZE, build_document
from cbom_agent.core.findings import build_findings
from cbom_agent.core.infer import Refs, infer
from cbom_agent.core.model import CryptoItem, Inventory, NotScanned
from cbom_agent.core.policy import KE, PQ, PROTOCOL, READY, SHOR, SYM, Assessment, Policy

COMPLETE = "complete"
PARTIAL = "partial"
MAX_LISTED_SOURCES = 50
QUANTUM_KEYS = (SHOR, PQ, SYM)
HNDL_FUNCTIONS = frozenset({KE, PROTOCOL})


@dataclass(frozen=True, slots=True)
class Assembled:
    """What one assembly produces. `document` is None when it was not built or was dropped;
    `incomplete` lists every file read incompletely (`incomplete_sources`), uncapped."""

    findings: list[dict[str, Any]]
    pqc_readiness: dict[str, Any]
    score: int
    document: dict[str, Any] | None
    incomplete: list[NotScanned] = field(default_factory=list)


def _assessed(cache: dict[CryptoItem, Assessment], policy: Policy,
              item: CryptoItem) -> Assessment:
    """The item's assessment, computed once per distinct item."""
    assessment = cache.get(item)
    if assessment is None:
        assessment = cache[item] = policy.assess(item)
    return assessment


def _as_read(cache: dict[CryptoItem, Assessment], policy: Policy, own: CryptoItem,
             item: CryptoItem) -> tuple[CryptoItem | None, Assessment | None]:
    """The item as read on its line and its assessment, when inference changed it."""
    if item == own:
        return None, None
    return own, _assessed(cache, policy, own)


def assess_all(items: Iterable[CryptoItem], policy: Policy, refs: Refs | None = None,
               ) -> list[Assessed]:
    """Each item, its curve and its use inferred where they can be (`infer`; `refs` is
    `Inventory.key_refs`), with its assessment and asset id; equal items are assessed once.
    An inferred item joins the asset of the curve or use it took (the inference is not part
    of the asset id). When inference changed the item, the item as read on its line is kept
    beside it with its own assessment (D36: the finding's identity comes from it). A
    certificate-signing line whose signer resolved to a key joins that key's asset
    (`_joined`, round 3d)."""
    cache: dict[CryptoItem, Assessment] = {}
    found = list(items)
    out = []
    for own, (item, inferred) in zip(found, infer(found, refs), strict=True):
        assessment = _assessed(cache, policy, item)
        curve = inferred.curve.how if inferred.curve else None
        out.append(Assessed(item, assessment, asset_ref(item, assessment.function), curve,
                            inferred.use, *_as_read(cache, policy, own, item)))
    return _joined(out)


Spot = tuple[str, int, str]  # (path, line, family)


def _spot(item: CryptoItem, line: int) -> Spot:
    return item.path, line, item.family


def _key_entries(entries: list[Assessed]) -> dict[Spot, Assessed]:
    """The first key-only entry (its use not on its line) of each family at each place."""
    keys: dict[Spot, Assessed] = {}
    for entry in entries:
        if not entry.own_item.use_seen:
            keys.setdefault(_spot(entry.own_item, entry.own_item.line), entry)
    return keys


def _joined(entries: list[Assessed]) -> list[Assessed]:
    """Round 3d (one key, one finding): an entry whose line signs a certificate with a key of
    the same file (`signed_with`) takes the asset id of that key's entry (the first key-only
    item of its family on that line) and is marked `joined`. Joined entries follow every
    other, so the key's entry speaks for the asset and its readiness unit. A signer whose
    key is not listed stays its own entry. One pass to index the keys, one lookup per entry."""
    keys = _key_entries(entries)
    own, joined = [], []
    for entry in entries:
        key = keys.get(_spot(entry.own_item, entry.own_item.signed_with or -1))
        if key is None:
            own.append(entry)
        else:
            joined.append(replace(entry, ref=key.ref, joined=True))
    return own + joined


def start_status(inv: Inventory) -> str:
    """The status a finished inventory starts from: `partial` when a folder could not be
    listed (feature 0110: it may hold the keys that matter), else `complete`. Not an error:
    the rest of the tree was inventoried."""
    return PARTIAL if has_unreadable_folder(inv) else COMPLETE


def effective_status(inv: Inventory, status: str) -> str:
    """D8: an inventory that stopped early is never `complete`."""
    return PARTIAL if status == COMPLETE and not inv.complete else status


def score_of(ready: int, total: int, status: str) -> int:
    """Half-up `(200 * ready + total) // (2 * total)`; 100 with nothing in scope; 0 unless complete."""
    if status != COMPLETE:
        return 0
    if total == 0:
        return 100
    return (200 * ready + total) // (2 * total)


def _units(entries: list[Assessed]) -> list[Assessed]:
    """One entry per `(asset bom-ref, file)`, so a call repeated in a file counts once."""
    seen: dict[tuple[str, str], Assessed] = {}
    for entry in entries:
        seen.setdefault((entry.ref, entry.item.path), entry)
    return list(seen.values())


def source_entry(entry: NotScanned) -> dict[str, str]:
    out = {"path": entry.path, "reason": entry.reason}
    if entry.detail:
        out["detail"] = entry.detail
    return out


class _Tally:
    """Readiness counters over units (§5.10)."""

    def __init__(self, policy: Policy | None) -> None:
        """`policy` None: the policy did not load, so no class is known and nothing is added."""
        self.policy = policy
        self.counts = dict.fromkeys(policy.class_ids, 0) if policy else {}
        self.by_function: dict[str, dict[str, int]] = {}
        self.quantum = dict.fromkeys(QUANTUM_KEYS, 0)
        self.ready = self.not_ready = self.hndl = 0

    def add(self, entry: Assessed) -> None:
        verdict, function = entry.assessment.verdict, entry.assessment.function
        self.counts[verdict.cls] += 1
        per = self.by_function.setdefault(function, dict.fromkeys(self.policy.class_ids, 0))
        per[verdict.cls] += 1
        self.quantum[verdict.quantum] = self.quantum.get(verdict.quantum, 0) + 1
        if self.policy.in_scope(function):
            self._add_in_scope(verdict.cls, verdict.quantum, function)

    def _add_in_scope(self, cls: str, quantum: str, function: str) -> None:
        bucket = self.policy.bucket(cls)
        self.ready += bucket == READY
        self.not_ready += bucket != READY and bucket != "excluded"
        self.hndl += function in HNDL_FUNCTIONS and quantum == SHOR


def readiness(entries: list[Assessed], inv: Inventory, policy: Policy, *, scope: str,
              status: str, sources: list[NotScanned]) -> tuple[dict[str, Any], int]:
    """The `pqc_readiness` block (without a score: one home for it, §5.10) and the score.
    `sources` is `incomplete_sources(inv.not_scanned)`."""
    tally = _Tally(policy)
    for entry in _units(entries):
        tally.add(entry)
    block = _block(tally, status=status, scope=scope,
                   policy_ref={"id": policy.id, "sha256": policy.sha256},
                   libraries=len({lib.purl for lib in inv.libraries}), sources=sources)
    return block, score_of(tally.ready, tally.ready + tally.not_ready, status)


def _block(tally: _Tally, *, status: str, scope: str, policy_ref: dict[str, str] | None,
           libraries: int, sources: list[NotScanned]) -> dict[str, Any]:
    """Every key of the block, in one order, whatever the run's outcome."""
    return {
        "status": status,
        "scope": scope,
        "policy": policy_ref,
        "in_scope_total": tally.ready + tally.not_ready,
        "ready": tally.ready,
        "not_ready": tally.not_ready,
        "counts": tally.counts,
        "by_function": tally.by_function,
        "quantum": tally.quantum,
        "shor_vulnerable_key_establishment": tally.hndl,
        "libraries": libraries,
        "incomplete_sources": [source_entry(n) for n in sources[:MAX_LISTED_SOURCES]],
        "incomplete_sources_total": len(sources),
        "document": "not_built",
    }


def _fixed_bytes(findings: list[dict[str, Any]], block: dict[str, Any]) -> int:
    """Encoded size of the agent's keys without the document (longest readiness state)."""
    keys = {"findings": findings, "pqc_readiness": {**block, "document": DROPPED_FOR_SIZE},
            "cbom_document": None}
    return len(json.dumps(keys)) - len("null")


def assemble(inv: Inventory, policy: Policy, *, scope: str, status: str,
             config: CbomConfig | None = None, with_document: bool = True) -> Assembled:
    """Turn an Inventory into findings, `pqc_readiness`, the score and the document.

    `config` (optional, keyword-only) carries `finding_functions` and `severity_overrides`
    (§5.15); the default is `CbomConfig()`. With `with_document=False` no document is built
    (`document` None, state `not_built`): the agent builds it later with `attach_document`,
    sized against the runner's final findings (§5.11).
    """
    config = config or CbomConfig()
    status = effective_status(inv, status)
    entries = assess_all(inv.items, policy, inv.key_refs)
    findings = build_findings(entries, policy, frozenset(config.finding_functions),
                              config.severity_overrides, inv.owners)
    sources = incomplete_sources(inv.not_scanned)
    block, score = readiness(entries, inv, policy, scope=scope, status=status, sources=sources)
    out = Assembled(findings, block, score, None, sources)
    if not with_document:
        return out
    return _with_document(out, entries, inv, policy, findings, scope=scope)


def _with_document(out: Assembled, entries: list[Assessed], inv: Inventory, policy: Policy,
                   findings: list[dict[str, Any]], *, scope: str) -> Assembled:
    """`out` with its document, sized against `findings` plus the readiness block."""
    block = out.pqc_readiness
    document, state = build_document(entries, inv, policy, scope=scope, status=block["status"],
                                     sources=out.incomplete,
                                     fixed_bytes=_fixed_bytes(findings, block))
    return replace(out, pqc_readiness={**block, "document": state}, document=document)


def attach_document(out: Assembled, inv: Inventory, policy: Policy,
                    findings: list[dict[str, Any]], *, scope: str) -> Assembled:
    """Build the document for an assembly made with `with_document=False`, within the §5.11
    budget measured with `findings` (the agent passes the runner's final list)."""
    return _with_document(out, assess_all(inv.items, policy, inv.key_refs), inv, policy, findings,
                          scope=scope)


FAILED = "failed"


def failed_result(policy: Policy | None, *, scope: str) -> Assembled:
    """D8: what an inventory that could not be built reports: status `failed`, score 0, no
    finding, never ready. With a policy the block is the one over an empty, incomplete
    inventory; without one (it failed to load) it has the same keys, names no policy, has
    empty tallies and no document."""
    if policy is not None:
        return assemble(Inventory([], [], complete=False), policy, scope=scope, status=FAILED)
    block = _block(_Tally(None), status=FAILED, scope=scope, policy_ref=None, libraries=0,
                   sources=[])
    return Assembled([], block, 0, None)
