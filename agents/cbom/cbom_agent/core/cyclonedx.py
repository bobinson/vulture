"""CycloneDX 1.6 CBOM document, built once, in Python (design §5.11, D6, D8, D29).

Deterministic: components sorted by `(type, bom-ref)`, occurrences by `(file, line)`,
bom-refs content-derived; only `serialNumber` and `metadata.timestamp` change between runs.

Size budget: every component and dependency entry is encoded once with the emitter's
`json.dumps` settings and its length kept, so the document's encoded size is a running sum
(`[a, b]` = 2 + |a| + 2 + |b|). Over budget the steps run in order and are cumulative:
(1) occurrences beyond the first 20 per asset, (2) non-crypto transitive libraries, (3) the
whole document. Each step is recorded in `compositions`.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata as importlib_metadata
from typing import Any

from cbom_agent.core.assets import (
    FIRST_PARTY_ONLY,
    Assessed,
    label,
    mode_of,
    source_text,
    suite_names,
    tls_versions,
)
from cbom_agent.core.model import Inventory, Library, NotScanned
from cbom_agent.core.policy import Policy, bits
from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

TOOL_NAME = "vulture-cbom-agent"
MAX_OCCURRENCES = 20
DROPPED_FOR_SIZE = "dropped_for_size"
INCLUDED = "included"
PRIMITIVES = frozenset({"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
                        "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner"})
FUNCTION_PRIMITIVE = {"signature": "signature", "symmetric": "block-cipher", "hash": "hash",
                      "kdf": "kdf", "mac": "mac", "drbg": "drbg"}
CURVE_FAMILIES = frozenset({"ec", "ecdh", "ecdsa", "eddsa", "bls"})
_KIND_BY_FUNCTION = {"certificate": "certificate", "protocol": "protocol"}
_KIND_BY_SOURCE = {"key": "related-crypto-material"}
PARAMETER_SOURCE = "vulture:parameter_source"
FUNCTION_SOURCE = "vulture:function_source"
FUNCTION_REF = "vulture:function_ref"
VENDORED_PATH = "vulture:vendored_path"
CRYPTO_LIBRARY = "vulture:crypto_library"


def tool_version() -> str:
    """The installed agent's version, `unknown` when it runs from a source tree."""
    try:
        return importlib_metadata.version(TOOL_NAME)
    except importlib_metadata.PackageNotFoundError:
        return "unknown"


def _encoded(value: Any) -> int:
    return len(json.dumps(value))


def _list_size(sizes: Iterable[int]) -> int:
    values = list(sizes)
    return sum(values) + 2 * max(len(values) - 1, 0)


# ---------------------------------------------------------------------- crypto properties


def _primitive(entry: Assessed) -> str:
    given = entry.item.primitive
    if given in PRIMITIVES:
        return str(given)
    return FUNCTION_PRIMITIVE.get(entry.assessment.function, "unknown")


def _parameter_fields(entry: Assessed) -> dict[str, str]:
    item = entry.item
    if item.parameter is None:
        return {}
    is_curve = item.family in CURVE_FAMILIES and bits(item.parameter) is None
    return {"curve" if is_curve else "parameterSetIdentifier": item.parameter}


Details = Mapping[str, str]


def _algorithm(entry: Assessed, policy: Policy, details: Details) -> dict[str, Any]:
    props: dict[str, Any] = {"primitive": _primitive(entry), **_parameter_fields(entry)}
    mode = mode_of(entry.item, details)
    if mode:
        props["mode"] = mode
    level = policy.quantum_level(entry.item, entry.assessment.verdict.quantum)
    if level is not None:
        props["nistQuantumSecurityLevel"] = level
    return {"algorithmProperties": props}


def _certificate(entry: Assessed, policy: Policy, details: Details) -> dict[str, Any]:
    props = {"certificateFormat": "X.509"}
    for key, name in (("not_valid_before", "notValidBefore"), ("not_valid_after", "notValidAfter")):
        if details.get(key):
            props[name] = details[key]
    return {"certificateProperties": props}


def _protocol(entry: Assessed, policy: Policy, details: Details) -> dict[str, Any]:
    props: dict[str, Any] = {"type": "tls"}
    versions = tls_versions(entry.item, details)
    if versions:
        props["version"] = " ".join(versions)
    suites = suite_names(entry.item, details)
    if suites:
        props["cipherSuites"] = [{"name": name} for name in suites]
    return {"protocolProperties": props}


def _material(entry: Assessed, policy: Policy, details: Details) -> dict[str, Any]:
    props: dict[str, Any] = {"type": "key"}
    size = bits(entry.item.parameter)
    if size is not None:
        props["size"] = size
    return {"relatedCryptoMaterialProperties": props}


_PROPERTIES: dict[str, Callable[[Assessed, Policy, Details], dict[str, Any]]] = {
    "algorithm": _algorithm,
    "certificate": _certificate,
    "protocol": _protocol,
    "related-crypto-material": _material,
}


def asset_type(entry: Assessed) -> str:
    by_function = _KIND_BY_FUNCTION.get(entry.assessment.function)
    return by_function or _KIND_BY_SOURCE.get(entry.item.source_kind, "algorithm")


def _crypto_properties(entry: Assessed, policy: Policy) -> dict[str, Any]:
    kind = asset_type(entry)
    details = dict(entry.item.details)
    props = {"assetType": kind, **_PROPERTIES[kind](entry, policy, details)}
    oid = details.get("oid")
    if oid:
        props["oid"] = oid
    return props


def _properties(entry: Assessed) -> list[dict[str, str]]:
    verdict = entry.assessment.verdict
    rows = ",".join(map(str, verdict.row_ids)) or "none"
    found = [("vulture:pqc_class", verdict.cls), ("vulture:quantum", verdict.quantum),
             ("vulture:policy_row", rows), ("vulture:function", entry.assessment.function)]
    if entry.item.library:
        found.append(("vulture:provided_by", "heuristic"))
    return [{"name": name, "value": value} for name, value in found]


Place = tuple[str, int]


def _occurrence(path: str, line: int, owners: Mapping[str, tuple[str, ...]]) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": path, "line": line}
    names = owners.get(path)
    if names:
        occ["additionalContext"] = "owners=" + " ".join(names)
    return occ


def _source_properties(name: str, places: Mapping[Place, str | None]) -> list[dict[str, str]]:
    """One `name` property per place whose fact was inferred: `<how> <path>:<line>`."""
    return [{"name": name, "value": f"{places[place]} {place[0]}:{place[1]}"}
            for place in sorted(places) if places[place]]


def _inferred_properties(places: Mapping[Place, str | None]) -> list[dict[str, str]]:
    """One `vulture:parameter_source` property per place whose parameter was inferred:
    `inferred_file <path>:<line>` or `inferred_dir <path>:<line>`."""
    return _source_properties(PARAMETER_SOURCE, places)


@dataclass(slots=True)
class _Places:
    """An asset's places: whether each one's curve (`parameter`) and use (`function`) was
    inferred (the how) or seen there (None)."""

    parameter: dict[Place, str | None] = field(default_factory=dict)
    function: dict[Place, str | None] = field(default_factory=dict)
    named: dict[Place, Place] = field(default_factory=dict)

    def add(self, entry: Assessed) -> None:
        _add_place(self.parameter, entry)
        _mark(self.function, _place(entry), entry.use.how if entry.use else None)
        if entry.use and entry.use.named:
            self.named.setdefault(_place(entry), entry.use.named)

    def naming(self) -> list[dict[str, str]]:
        """One `vulture:function_ref` property per key place whose use was taken from a file
        naming it: `<key path>:<line> named at <path>:<line>`."""
        return [{"name": FUNCTION_REF, "value": f"{key[0]}:{key[1]} named at {at[0]}:{at[1]}"}
                for key, at in sorted(self.named.items()) if self.function.get(key)]


def _asset(entry: Assessed, places: _Places, policy: Policy,
           owners: Mapping[str, tuple[str, ...]]) -> dict[str, Any]:
    item = entry.item
    return {
        "type": "cryptographic-asset",
        "bom-ref": entry.ref,
        "name": f"{label(item.family, item.parameter)} ({entry.assessment.function})",
        "cryptoProperties": _crypto_properties(entry, policy),
        "evidence": {"occurrences": [_occurrence(p, n, owners) for p, n in sorted(places.parameter)]},
        "properties": (_properties(entry) + _inferred_properties(places.parameter)
                       + _source_properties(FUNCTION_SOURCE, places.function)
                       + places.naming()),
    }


def _library(lib: Library) -> dict[str, Any]:
    comp: dict[str, Any] = {"type": "library", "bom-ref": lib.purl, "name": lib.name,
                            "purl": lib.purl}
    if lib.version:
        comp["version"] = lib.version
    props = _library_properties(lib)
    if props:
        comp["properties"] = props
    return comp


def _library_properties(lib: Library) -> list[dict[str, str]]:
    """The vendored copy's path, and the mark of a catalogued crypto library (§3.5)."""
    pairs = ((VENDORED_PATH, lib.vendored), (CRYPTO_LIBRARY, "true" if lib.crypto else None))
    return [{"name": name, "value": value} for name, value in pairs if value is not None]


# ---------------------------------------------------------------------- the sized document


@dataclass(slots=True)
class _Parts:
    """The document as sized pieces; `size()` is exact for the emitter's encoding."""

    head: dict[str, Any]
    composition: list[dict[str, Any]]
    components: dict[str, dict[str, Any]] = field(default_factory=dict)
    sizes: dict[str, int] = field(default_factory=dict)
    dependencies: dict[str, dict[str, Any]] = field(default_factory=dict)
    dep_sizes: dict[str, int] = field(default_factory=dict)
    droppable: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)

    def add(self, component: dict[str, Any]) -> None:
        self.components[component["bom-ref"]] = component
        self.sizes[component["bom-ref"]] = _encoded(component)

    def depend(self, entry: dict[str, Any]) -> None:
        self.dependencies[entry["ref"]] = entry
        self.dep_sizes[entry["ref"]] = _encoded(entry)

    def drop(self, ref: str) -> None:
        for table in (self.components, self.sizes, self.dependencies, self.dep_sizes):
            table.pop(ref, None)

    def size(self) -> int:
        return (_encoded(self._skeleton()) + _list_size(self.sizes.values())
                + _list_size(self.dep_sizes.values()))

    def _skeleton(self) -> dict[str, Any]:
        return {**self.head, "components": [], "dependencies": [],
                "compositions": self._compositions()}

    def _compositions(self) -> list[dict[str, Any]]:
        steps = [{"bom-ref": f"composition:{step}", "aggregate": "incomplete"}
                 for step in self.steps]
        main = self.composition[0]
        if steps:
            main = {**main, "aggregate": "incomplete"}
        return [main, *self._live(self.composition[1:]), *steps]

    def _live(self, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Scoped entries keep only assemblies that are still components."""
        return [self._live_entry(entry) for entry in entries]

    def _live_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        rest = {**entry}
        refs = [r for r in rest.pop("assemblies", ()) if r in self.components]
        return {**rest, "assemblies": refs} if refs else rest

    def document(self) -> dict[str, Any]:
        comps = sorted(self.components.values(), key=lambda c: (c["type"], c["bom-ref"]))
        deps = [self.dependencies[ref] for ref in sorted(self.dependencies)]
        return {**self._skeleton(), "components": comps, "dependencies": deps}


def _trim_occurrences(parts: _Parts) -> None:
    """Step 1: keep the first 20 occurrences (sorted by file, line) of every asset."""
    parts.steps.append("occurrences_trimmed")
    for ref, comp in list(parts.components.items()):
        occ = comp.get("evidence", {}).get("occurrences", [])
        if len(occ) > MAX_OCCURRENCES:
            parts.add({**comp, "evidence": {"occurrences": occ[:MAX_OCCURRENCES]}})


def _drop_transitive(parts: _Parts) -> None:
    """Step 2: drop transitive libraries that are not crypto and provide no asset."""
    parts.steps.append("transitive_libraries_dropped")
    for ref in parts.droppable:
        parts.drop(ref)


_STEPS: tuple[Callable[[_Parts], None], ...] = (_trim_occurrences, _drop_transitive)


# ---------------------------------------------------------------------- assembly


def _metadata(sources: list[NotScanned], policy: Policy, scope: str, status: str,
              ) -> dict[str, Any]:
    props = [("vulture:scope", scope), ("vulture:status", status),
             ("vulture:policy", f"{policy.id} sha256:{policy.sha256}")]
    props += [("vulture:incomplete_source", source_text(n)) for n in sources]
    return {
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {"components": [{"type": "application", "group": "vulture",
                                  "name": TOOL_NAME, "version": tool_version()}]},
        "component": {"type": "application", "bom-ref": "vulture:scanned-source",
                      "name": "scanned-source"},
        "properties": [{"name": name, "value": value} for name, value in props],
    }


def _is_incomplete(sources: list[NotScanned], scope: str, status: str) -> bool:
    return status != "complete" or scope != "full" or bool(sources)


def _compositions(inv: Inventory, sources: list[NotScanned], scope: str, status: str,
                  ) -> list[dict[str, Any]]:
    aggregate = "incomplete" if _is_incomplete(sources, scope, status) else "complete"
    found = [{"bom-ref": "composition:inventory", "aggregate": aggregate}]
    return found + _first_party(inv)


def _first_party_manifests(inv: Inventory) -> set[str]:
    return {n.path for n in inv.not_scanned if n.reason == FIRST_PARTY_ONLY}


def _first_party(inv: Inventory) -> list[dict[str, Any]]:
    """`incomplete_first_party_only` for the libraries of manifests read without a lock."""
    manifests = _first_party_manifests(inv)
    if not manifests:
        return []
    refs = sorted({lib.purl for lib in inv.libraries if lib.path in manifests})
    return [{"bom-ref": "composition:first-party-only",
             "aggregate": "incomplete_first_party_only", "assemblies": refs}]


def _add_assets(parts: _Parts, entries: list[Assessed], policy: Policy,
                owners: Mapping[str, tuple[str, ...]]) -> None:
    first: dict[str, Assessed] = {}
    places: dict[str, _Places] = {}
    for entry in entries:
        first.setdefault(entry.ref, entry)
        places.setdefault(entry.ref, _Places()).add(entry)
    for ref, entry in first.items():
        parts.add(_asset(entry, places[ref], policy, owners))


def _place(entry: Assessed) -> Place:
    return entry.item.path, entry.item.line


def _mark(places: dict[Place, str | None], place: Place, how: str | None) -> None:
    """Inferred only while no item at that place saw the fact."""
    seen = place in places and places[place] is None
    places[place] = None if seen else how


def _add_place(places: dict[Place, str | None], entry: Assessed) -> None:
    """A place of an asset, inferred only while no item at that place saw the parameter."""
    _mark(places, _place(entry), entry.inferred)


def _provided(entries: list[Assessed]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for entry in entries:
        if entry.item.library:
            out.setdefault(entry.item.library, set()).add(entry.ref)
    return out


def _add_libraries(parts: _Parts, libraries: list[Library], entries: list[Assessed]) -> None:
    provided = _provided(entries)
    for lib in {lib.purl: lib for lib in reversed(libraries)}.values():
        refs = sorted(provided.get(lib.purl, ()))
        parts.add(_library(lib))
        parts.depend({"ref": lib.purl, "provides": refs} if refs else {"ref": lib.purl})
        if _droppable(lib, refs):
            parts.droppable.append(lib.purl)


def _droppable(lib: Library, provides: list[str]) -> bool:
    """Budget step 2 drops a transitive library that is not crypto and provides nothing."""
    return lib.scope == "transitive" and not (provides or lib.crypto)


def _parts(entries: list[Assessed], inv: Inventory, policy: Policy, sources: list[NotScanned],
           scope: str, status: str) -> _Parts:
    head = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": _metadata(sources, policy, scope, status)}
    parts = _Parts(head, _compositions(inv, sources, scope, status))
    _add_assets(parts, entries, policy, inv.owners)
    _add_libraries(parts, inv.libraries, entries)
    return parts


def build_document(entries: list[Assessed], inv: Inventory, policy: Policy, *, scope: str,
                   status: str, sources: list[NotScanned], fixed_bytes: int,
                   limit: int = MAX_RESULT_FRAME_BYTES) -> tuple[dict[str, Any] | None, str]:
    """The document and its state (`included` / `dropped_for_size`), within the budget.

    `sources` is `incomplete_sources(inv.not_scanned)`, computed once by the caller.
    `fixed_bytes` is the encoded size of everything else in the agent's keys (findings and
    readiness), so `fixed_bytes + document size <= limit` is the check.
    """
    parts = _parts(entries, inv, policy, sources, scope, status)
    for step in (None, *_STEPS):
        if step:
            step(parts)
        if fixed_bytes + parts.size() <= limit:
            return parts.document(), INCLUDED
    return None, DROPPED_FOR_SIZE
