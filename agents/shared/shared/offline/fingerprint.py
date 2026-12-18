"""The v2 finding fingerprint, ported from Go (design §4.9).

``v2(finding)`` gives the same value as ``findingid.V2(check_id, title,
file_path, "", category, agent_type, is_rollup)`` in
``backend/pkg/findingid``, over the strings Go decodes from the
``vulture-check/1`` JSON. A baseline written by Python therefore matches the
``vultureFingerprint/v2`` that Go puts in SARIF.

Each field is first read as Go's decoder gives it: ``None`` or a missing key
is ``""``, a lone surrogate (a file name that is not UTF-8) becomes U+FFFD and
a high+low pair one character (``go_decoded``). Then Go's own rules, not
``str.strip`` / ``str.lower``: trim exactly the runes ``unicode.IsSpace``
accepts, and lowercase rune by rune with the simple mapping (``İ`` -> ``i``,
and no final-sigma rule). With an empty root, Go's ``RelToRoot`` returns the
trimmed path as is.
"""

from __future__ import annotations

import hashlib

from shared.text_safety import go_decoded

# The runes Go's unicode.IsSpace accepts: U+001C-001F are not among them.
_GO_SPACE = (
    "\t\n\v\f\r \x85\xa0\u1680"
    + "".join(map(chr, range(0x2000, 0x200B)))
    + "\u2028\u2029\u202f\u205f\u3000"
)
# Where Python's lowercase of one character differs from Go's simple mapping.
_GO_LOWER = {"\u0130": "i"}


def _field(finding: dict, key: str) -> str:
    """``finding[key]`` as Go decodes and trims it; ``""`` when absent or not a string."""
    value = finding.get(key)
    return go_decoded(value).strip(_GO_SPACE) if isinstance(value, str) else ""


def _lower(s: str) -> str:
    """Go's ``strings.ToLower``: one character at a time, simple mapping."""
    if s.isascii():
        return s.lower()
    return "".join(_GO_LOWER.get(c) or c.lower() for c in s)


def _identity(finding: dict) -> str:
    return _field(finding, "check_id") or "title:" + _lower(_field(finding, "title"))


def _agent(finding: dict) -> str:
    return "rollup-parent" if finding.get("is_rollup") else _lower(_field(finding, "agent_type"))


def v2(finding: dict) -> str:
    """The 32-hex-character v2 fingerprint of ``finding`` (the finding is not changed)."""
    parts = (
        _identity(finding),
        _field(finding, "file_path"),
        _lower(_field(finding, "category")),
        _agent(finding),
    )
    norm = "v2|" + "|".join(parts)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]
