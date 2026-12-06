"""Asset identity and the item facts `assemble` and `cyclonedx` share (§5.9.9, §5.11).

One place computes an item's bom-ref, its display name and the extra facts the document
needs (cipher mode, validity dates, TLS versions and suites), read from `CryptoItem.details`.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from urllib.parse import quote

from cbom_agent.core.infer import Inference
from cbom_agent.core.model import CryptoItem, NotScanned
from cbom_agent.core.policy import Assessment
from shared.crypto.pem import BEGIN

MODES = frozenset({"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"})
_TOKEN = re.compile(r"[a-z0-9]+")
_SUITE = re.compile(r"\b(?:TLS|SSL)_[A-Z0-9_]{3,80}\b")
_BEGIN = BEGIN.rstrip()  # a BEGIN line, whatever follows the word
_SNIPPET_CAP = 200
_DIGEST_CHARS = 12
_FAMILY_NAMES = {"hybrid": "Hybrid", "tls": "TLS"}
_MATERIAL_SOURCES = frozenset({"key"})
_PEM_SOURCES = frozenset({"key", "certificate", "ca_root"})  # snippet: a BEGIN line or nothing
_SYMMETRIC = frozenset({"symmetric", "block-cipher", "stream-cipher", "ae"})  # key files are material, not the algorithm in code


@dataclass(frozen=True, slots=True)
class Assessed:
    """One item with its policy assessment and its content-derived asset id. `inferred`:
    where the item's curve was read when not on its own line (`infer.FILE` / `infer.DIR`),
    else None. `use`: how and where the use of a key-only item was found (D34), else None.

    `item` / `assessment` are the item after inference: the asset, its bom-ref, the readiness
    counts and a finding's severity and prose follow them. `as_read` / `as_read_assessment`
    keep the item as read on its own line when inference changed it (None: `item` is that
    item); a finding's identity and whether it exists come only from `own_item` /
    `own_assessment` (D36), so a fact read on another line never moves a fingerprint.

    `joined`: a certificate-signing line whose signer resolved to a key (round 3d): `ref` is
    the key's own asset, the line one of its occurrences, never a finding of its own."""

    item: CryptoItem
    assessment: Assessment
    ref: str
    inferred: str | None = None
    use: Inference | None = None
    as_read: CryptoItem | None = None
    as_read_assessment: Assessment | None = None
    joined: bool = False

    @property
    def own_item(self) -> CryptoItem:
        """The item as read on its line, before any inference."""
        return self.item if self.as_read is None else self.as_read

    @property
    def own_assessment(self) -> Assessment:
        """The policy assessment of `own_item`."""
        return self.assessment if self.as_read_assessment is None else self.as_read_assessment


# ---------------------------------------------------------------------- item facts


def nodes(item: CryptoItem) -> Iterator[CryptoItem]:
    """The item and every part below it, depth first."""
    yield item
    for part in item.parts:
        yield from nodes(part)


def _facts(item: CryptoItem, details: Mapping[str, str] | None) -> Mapping[str, str]:
    """`item.details` as a mapping: the caller's copy when it already made one."""
    return dict(item.details) if details is None else details


def mode_of(item: CryptoItem, details: Mapping[str, str] | None = None) -> str | None:
    """Cipher mode: `details["mode"]`, else (ciphers only) the first mode token in the evidence."""
    given = _facts(item, details).get("mode")
    if given:
        return given.lower()
    return _evidence_mode(item) if _is_symmetric(item) else None


def _is_symmetric(item: CryptoItem) -> bool:
    """Only a cipher has a mode; a hash call's text (`sha256(ctr)`) never gives one."""
    return item.function in _SYMMETRIC or item.primitive in _SYMMETRIC


def _evidence_mode(item: CryptoItem) -> str | None:
    return next((t for t in _TOKEN.findall(item.evidence.lower()) if t in MODES), None)


def tls_versions(item: CryptoItem, details: Mapping[str, str] | None = None) -> list[str]:
    """Enabled versions: `details["versions"]`, else the item's and its `tls` parts' parameters."""
    given = _facts(item, details).get("versions")
    if given:
        return given.split()
    found = (n.parameter for n in nodes(item) if n.family == "tls" and n.parameter)
    return sorted(dict.fromkeys(found))


def suite_names(item: CryptoItem, details: Mapping[str, str] | None = None) -> list[str]:
    """Named suites: `details["suites"]`, else `TLS_*` / `SSL_*` names in the evidence."""
    given = _facts(item, details).get("suites")
    return _comma_list(given) if given else _evidence_suites(item)


def _comma_list(text: str) -> list[str]:
    return [s.strip() for s in text.split(",") if s.strip()]


def _evidence_suites(item: CryptoItem) -> list[str]:
    found = (name for n in nodes(item) for name in _SUITE.findall(n.evidence))
    return sorted(dict.fromkeys(found))


def snippet_of(item: CryptoItem) -> str:
    """Short evidence for the finding: no snippet at line 0; a PEM block gives its BEGIN line."""
    if item.line <= 0 or not item.evidence:
        return ""
    return _first_line(item.evidence.splitlines(), item.source_kind)[:_SNIPPET_CAP]


def _first_line(lines: list[str], source_kind: str) -> str:
    """The PEM BEGIN line when there is one (never the body); for a key or certificate
    nothing else, otherwise the first line."""
    begin = next((line for line in lines if line.lstrip().startswith(_BEGIN)), None)
    fallback = "" if source_kind in _PEM_SOURCES else lines[0]
    return (begin or fallback).strip()


def label(family: str, parameter: str | None) -> str:
    """`RSA-2048`, `ECDH P-256`, `ML-KEM-768`, `TLS 1.3`: no policy wording, ever (D16)."""
    name = _FAMILY_NAMES.get(family, family.upper())
    if not parameter:
        return name
    joiner = "-" if parameter[:1].isdigit() and family != "tls" else " "
    return f"{name}{joiner}{parameter}"


# ---------------------------------------------------------------------- identity


def _content(item: CryptoItem) -> tuple[dict[str, str], str | None]:
    """The item's details and cipher mode, computed once."""
    details = dict(item.details)
    return details, mode_of(item, details)


def _signature(item: CryptoItem, details: dict[str, str], mode: str | None) -> list[object]:
    parts = [_signature(part, *_content(part)) for part in item.parts]
    return [item.family, item.parameter, item.function, item.primitive, item.source_kind,
            sorted(details.items()), mode, parts]


def _needs_digest(item: CryptoItem, details: dict[str, str], mode: str | None) -> bool:
    content = bool(item.parts) or bool(details) or mode is not None
    return content or item.source_kind in _MATERIAL_SOURCES


def asset_ref(item: CryptoItem, function: str) -> str:
    """`crypto/<family>/<parameter>/<function>`, content-derived, never path-derived (§5.11).

    An item with parts, details or a mode (or a key file) adds a digest of that content to the
    parameter segment, so two TLS settings or certificates that differ in a part are two assets.
    """
    parameter = quote(item.parameter or "none", safe="-._")
    details, mode = _content(item)
    if _needs_digest(item, details, mode):
        text = json.dumps(_signature(item, details, mode), sort_keys=True, default=str)
        parameter += "~" + hashlib.sha256(text.encode()).hexdigest()[:_DIGEST_CHARS]
    return f"crypto/{quote(item.family, safe='-._')}/{parameter}/{function}"


FIRST_PARTY_ONLY = "first_party_only"  # NotScanned reason: a manifest read without its lock


def incomplete_sources(not_scanned: Iterable[NotScanned]) -> list[NotScanned]:
    """Files read incompletely, by path (a manifest without a lock is not one: §5.3)."""
    kept = (n for n in not_scanned if n.reason != FIRST_PARTY_ONLY)
    return sorted(kept, key=lambda n: (n.path, n.reason))


def source_text(entry: NotScanned) -> str:
    """`path: reason (detail)`; the detail is a count or a class name, never a message."""
    text = f"{entry.path}: {entry.reason}"
    return f"{text} ({entry.detail})" if entry.detail else text
