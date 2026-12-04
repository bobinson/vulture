"""Finding rows from assessed items (design §5.9.8 which items, §5.9.9 shape, D10, D16).

A finding's identity (`check_id`, `title`, `category`, path, line) comes only from what was
detected. Class wording, advisory quotes, reasons, owners and the recommendation come from
the policy and go into `description`, `recommendation` and `references`, so editing the
policy never changes a fingerprint.

D36: identity, the grouping key and whether a finding exists come from the item as read on
its own line (`Assessed.own_item` / `own_assessment`), never from a curve or use inferred from
another line, so lineage and triage keep their row when evidence elsewhere changes. The
inferred item gives the severity (the line's own when the inferred one has none) and the
prose. A key whose use is not on its line is titled `<label> key`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from cbom_agent.core.assets import Assessed, label, snippet_of, tls_versions
from cbom_agent.core.infer import DIR, FILE, REF, Inference
from cbom_agent.core.keys import CA
from cbom_agent.core.policy import RESTRICTED, Assessment, Policy
from shared.offline.verdict import SEVERITIES

_NO_SIZE = 10**12
CERTIFICATE = "certificate"
SHA1 = "sha-1"
BUNDLE_CHECK = "cbom.certificate.bundle"
KEY = "key"  # the title word of a key whose use is not on its line (D36)

GroupKey = tuple[str, str, str, int]


def _severity(assessment: Assessment, policy: Policy, overrides: Mapping[str, str]) -> str | None:
    """The default severity, or the configured override for `<class>.<function>`."""
    verdict = assessment.verdict
    if not overrides:
        return verdict.severity
    return policy.severity(verdict.cls, assessment.function, verdict.quantum, overrides)


def severity_of(entry: Assessed, policy: Policy, overrides: Mapping[str, str]) -> str | None:
    """The inferred item's severity, else the line's own (D36)."""
    severity = _severity(entry.assessment, policy, overrides)
    return severity if severity is not None else _severity(entry.own_assessment, policy, overrides)


def raises(entry: Assessed, policy: Policy, overrides: Mapping[str, str],
           functions: frozenset[str]) -> bool:
    """D10 on the line's own item (D36): finding functions raise; a `cnsa2_restricted` item
    always does (at info); an item without a severity never does, nor a signing line joined
    to its key's asset (round 3d: the key's finding speaks for it)."""
    own = entry.own_assessment
    if entry.joined or _severity(own, policy, overrides) is None:
        return False
    return own.function in functions or own.verdict.cls == RESTRICTED


def check_id(entry: Assessed) -> str:
    return f"cbom.{entry.own_assessment.function}.{entry.own_item.family}"


def group_key(entry: Assessed) -> GroupKey:
    """One finding per `(check_id, category, file, line)` of the line's own item (§5.9.9, D36)."""
    item = entry.own_item
    return check_id(entry), entry.own_assessment.category, item.path, item.line


# ---------------------------------------------------------------------- titles


def _param_order(parameter: str) -> tuple[int, str]:
    digits = parameter if parameter.isdigit() else ""
    return (int(digits) if digits else _NO_SIZE, parameter)


def _words(function: str) -> str:
    """`key_establishment` -> `key establishment`."""
    return function.replace("_", " ")


def _title_words(group: list[Assessed]) -> str:
    """The function the line shows; `key` when no item of the line shows its use (D36)."""
    if not any(e.own_item.use_seen for e in group):
        return KEY
    return _words(group[0].own_assessment.function)


def _algorithm_title(group: list[Assessed]) -> str:
    """Family, the parameters seen on the line (never an inferred one) and the function."""
    seen = {e.own_item.parameter for e in group if e.own_item.parameter}
    params = sorted(seen, key=_param_order)
    return f"{label(group[0].own_item.family, '/'.join(params) or None)} {_title_words(group)}"


def _certificate_title(group: list[Assessed]) -> str:
    item = group[0].own_item
    signed = "/".join(label(p.family, p.parameter) for p in item.parts[1:])
    head = f"Certificate: {label(item.family, item.parameter)} key"
    return f"{head}, signed with {signed}" if signed else head


def _version_name(version: str) -> str:
    return version if version.upper().startswith("SSL") else f"TLS {version}"


def _protocol_title(group: list[Assessed]) -> str:
    versions = tls_versions(group[0].own_item)
    if not versions:
        return "TLS setting, version not visible"
    return ", ".join(map(_version_name, versions)) + " enabled"


_TITLES: dict[str, Callable[[list[Assessed]], str]] = {
    "certificate": _certificate_title,
    "protocol": _protocol_title,
}


def title_of(group: list[Assessed]) -> str:
    return _TITLES.get(group[0].own_assessment.function, _algorithm_title)(group)


# ---------------------------------------------------------------------- prose


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _class_line(entry: Assessed, policy: Policy) -> str:
    item = entry.item
    return f"{label(item.family, item.parameter)}: {policy.class_label(entry.assessment.verdict.cls)}."


def _reasons(group: list[Assessed]) -> list[str]:
    return _unique(r for e in group for r in e.assessment.reasons)


def _quote_lines(group: list[Assessed]) -> list[str]:
    quotes = _unique(q for e in group for q in e.assessment.verdict.quotes)
    text = "; ".join(f"“{q}”" for q in quotes)
    return [f"Advisory (NSA PP-26-4956): {text}"] if quotes else []


_WHERE = {FILE: "file", DIR: "directory"}
_USE_WHERE = {FILE: "in the same file", REF: "in the files that name this key",
              DIR: "in the same directory"}


def _inferred_lines(group: list[Assessed]) -> list[str]:
    """How an inferred curve was found: it is not on the finding's line."""
    return _unique(f"{label(e.item.family, e.item.parameter)}: curve inferred from the same "
                   f"{_WHERE[e.inferred]} (the only {label(e.item.family, None)} curve seen "
                   f"there), not read on this line." for e in group if e.inferred)


def _naming(use: Inference) -> str:
    """Where the file of the use names the key file (`REF` only)."""
    return f" That file names this key at {use.named[0]}:{use.named[1]}." if use.named else ""


def _use_line(entry: Assessed, use: Inference) -> str:
    item = entry.item
    path, line = use.place
    return (f"{label(item.family, item.parameter)}: use inferred from {path}:{line} (every "
            f"{label(item.family, None)} use seen {_USE_WHERE[use.how]} is "
            f"{_words(entry.assessment.function)}); the line only makes or loads "
            f"the key.{_naming(use)}")


def _unseen_line(entry: Assessed) -> str:
    """Named as the class line names it (an inferred curve included); the default it is
    treated as is the line's own (D36)."""
    item = entry.item
    words = _words(entry.own_assessment.function)
    return f"{label(item.family, item.parameter)}: use not shown in the code, treated as {words}."


def _use_text(entry: Assessed) -> str | None:
    """How an inferred use was found (D34), else, for a key whose use is not on its line,
    that it is not shown and the default it is treated as (D36); None for a seen use."""
    if entry.use:
        return _use_line(entry, entry.use)
    return None if entry.own_item.use_seen else _unseen_line(entry)


def _use_lines(group: list[Assessed]) -> list[str]:
    """The use of every key on the line, so each state of the evidence says it."""
    return _unique(text for e in group if (text := _use_text(e)))


def _owner_lines(owners: tuple[str, ...]) -> list[str]:
    return ["Owner: " + " ".join(owners)] if owners else []


def _description(group: list[Assessed], policy: Policy, owners: tuple[str, ...]) -> str:
    lines = _unique(_class_line(e, policy) for e in group)
    return "\n".join([*lines, *_inferred_lines(group), *_use_lines(group), *_reasons(group),
                      *_quote_lines(group), *_owner_lines(owners)])


def _policy_refs(group: list[Assessed]) -> list[str]:
    return _unique(r for e in group for r in e.assessment.references)


def _references(group: list[Assessed], owners: tuple[str, ...]) -> list[str]:
    refs = [f"cbom:{ref}" for ref in sorted({e.ref for e in group})]
    return [*refs, *_policy_refs(group), *(f"owner:{owner}" for owner in owners)]


def _worst(severities: Iterable[str]) -> str:
    return max(severities, key=SEVERITIES.index)


def build_finding(group: list[Assessed], severities: list[str], policy: Policy,
                  owners: tuple[str, ...]) -> dict[str, Any]:
    """One finding dict, shaped like every agent's skill rows (`shared.models.finding`)."""
    first = group[0]
    item = first.own_item
    return {
        "check_id": check_id(first),
        "title": title_of(group),
        "description": _description(group, policy, owners),
        "severity": _worst(severities),
        "category": first.own_assessment.category,
        "file_path": item.path,
        "line_start": item.line,
        "line_end": item.line,
        "recommendation": "\n".join(_unique(e.assessment.verdict.recommendation for e in group)),
        "references": _references(group, owners),
        "code_snippet": snippet_of(first.item),
    }


# ---------------------------------------------------------------------- CA bundles (D32)


def _is_ca(entry: Assessed) -> bool:
    item = entry.own_item
    return entry.own_assessment.function == CERTIFICATE and (
        item.source_kind == "ca_root" or (CA, "true") in item.details)


def bundles(entries: list[Assessed]) -> dict[str, list[Assessed]]:
    """Path -> its CA certificates, for every file holding two or more (a trust bundle)."""
    by_path: dict[str, list[Assessed]] = {}
    for entry in entries:
        if _is_ca(entry):
            by_path.setdefault(entry.own_item.path, []).append(entry)
    return {path: members for path, members in by_path.items() if len(members) > 1}


def _first(members: list[Assessed]) -> Assessed:
    return min(members, key=lambda e: e.own_item.line)


def _class_counts(members: list[Assessed], policy: Policy) -> list[str]:
    counts: dict[str, int] = {}
    for entry in members:
        cls = entry.assessment.verdict.cls
        counts[cls] = counts.get(cls, 0) + 1
    return [f"{policy.class_label(cls)} ({cls}): {counts[cls]}"
            for cls in policy.class_ids if cls in counts]


def _sha1_lines(members: list[Assessed]) -> list[str]:
    signed = sum(any(p.family == SHA1 for p in e.item.parts) for e in members)
    return [f"Signed with SHA-1: {signed}"] if signed else []


def _bundle_description(members: list[Assessed], policy: Policy, owners: tuple[str, ...]) -> str:
    head = (f"Trust bundle of {len(members)} CA certificates; each is its own asset in the "
            "CBOM. Certificates per class:")
    return "\n".join([head, *_class_counts(members, policy), *_sha1_lines(members),
                      *_reasons(members), *_quote_lines(members), *_owner_lines(owners)])


def build_bundle_finding(members: list[Assessed], severities: list[str], policy: Policy,
                         owners: tuple[str, ...]) -> dict[str, Any]:
    """One finding for a CA bundle (D32): at the first certificate, the worst severity of
    those that raise, citing every certificate asset."""
    first = _first(members)
    item = first.own_item
    return {
        "check_id": BUNDLE_CHECK,
        "title": f"CA bundle: {len(members)} certificates",
        "description": _bundle_description(members, policy, owners),
        "severity": _worst(severities),
        "category": first.own_assessment.category,
        "file_path": item.path,
        "line_start": item.line,
        "line_end": item.line,
        "recommendation": "\n".join(_unique(e.assessment.verdict.recommendation for e in members)),
        "references": _references(members, owners),
        "code_snippet": snippet_of(first.item),
    }


# ---------------------------------------------------------------------- all findings


def _key_of(entry: Assessed, found: Mapping[str, list[Assessed]]) -> GroupKey:
    """The bundle's key for a certificate of a CA bundle, else the item's own (§5.9.9)."""
    item = entry.own_item
    members = found.get(item.path)
    if members is None or not _is_ca(entry):
        return group_key(entry)
    return BUNDLE_CHECK, entry.own_assessment.category, item.path, _first(members).own_item.line


def _built(key: GroupKey, members: list[Assessed], severities: list[str], policy: Policy,
           found: Mapping[str, list[Assessed]], owners: tuple[str, ...]) -> dict[str, Any]:
    if key[0] == BUNDLE_CHECK:
        return build_bundle_finding(found[key[2]], severities, policy, owners)
    return build_finding(members, severities, policy, owners)


def build_findings(entries: list[Assessed], policy: Policy, functions: frozenset[str],
                   overrides: Mapping[str, str],
                   owners: Mapping[str, tuple[str, ...]]) -> list[dict[str, Any]]:
    """Every item whose line raises (D36), merged per `(check_id, category, file, line)`, in a
    stable order; the CA certificates of a bundle file merge into one finding (D32)."""
    found = bundles(entries)
    groups: dict[GroupKey, tuple[list[Assessed], list[str]]] = {}
    for entry in entries:
        if raises(entry, policy, overrides, functions):
            members, severities = groups.setdefault(_key_of(entry, found), ([], []))
            members.append(entry)
            severities.append(str(severity_of(entry, policy, overrides)))
    ordered = sorted(groups.items(), key=lambda kv: (kv[0][2], kv[0][3], kv[0][0], kv[0][1]))
    return [_built(key, members, sevs, policy, found, tuple(owners.get(key[2], ())))
            for key, (members, sevs) in ordered]
