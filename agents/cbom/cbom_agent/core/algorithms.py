"""Algorithm items from the line pass (design §5.5)."""

from __future__ import annotations

from cbom_agent.core import vocab
from cbom_agent.core.detect import Hit, Row
from cbom_agent.core.model import CryptoItem

MAX_EVIDENCE = 120


def _parameter(hit: Hit, family: str) -> tuple[str, str | None]:
    """(family, parameter): a key size, else a curve (an alias may name the family, as
    `X25519` does), else the row's fixed parameter. Only text on the matched line counts."""
    row, match = hit.row, hit.match
    bits = row.group(match, "key_size")
    if bits:
        return family, bits
    curve = row.group(match, "curve")
    if not curve:
        return family, row.extra.get("parameter")
    found = vocab.alias(curve)
    if found and found[0] != vocab.EC:
        return found
    return family, vocab.curve(curve)


def _role(row: Row, family: str) -> tuple[str | None, str | None]:
    """(function, primitive): the row's, or, for a row that names none, the family's role
    (a key whose family another hit confirmed, or a key type read on the line)."""
    if row.function is None:
        return vocab.ROLES.get(family, vocab.ROLES[vocab.UNKNOWN])
    return row.function, row.primitive


def _named(hit: Hit) -> tuple[str, str | None]:
    """(family, parameter) of the hit that names the algorithm: the hit, else the one that
    confirmed it (`via`), else, for a signer, the key's confirming hit. A signer takes the
    key's family only: the key's parameter is not on the signing line."""
    named = hit.via or hit
    named = named.via or named
    family, parameter = _parameter(named, named.row.family_for(named.match))
    return family, None if hit.row.signs else parameter


def algorithm_item(hit: Hit, path: str, source_kind: str) -> CryptoItem:
    """One algorithm use at the hit's line; a confirmed hit (`via`) takes the family and
    parameter of the hit that confirmed it, a signer the family of its key. A row that only
    makes or loads a key gives an item whose use is not seen; a label row's hit on a line
    that calls nothing gives a label (D34); a signer's item records its key's line."""
    row, match = hit.row, hit.match
    family, parameter = _named(hit)
    function, primitive = _role(row, family)
    mode = row.group(match, "mode") or row.extra.get("mode")
    details = (("mode", mode.lower()),) if mode else ()
    return CryptoItem(family, parameter, primitive, function, source_kind, path, hit.line,
                      match.group(0)[:MAX_EVIDENCE], details=details, use_seen=row.use_seen,
                      use_label=row.is_label(match.string), signed_with=_key_line(hit),
                      file_evidence=row.file_evidence)


def _key_line(hit: Hit) -> int:
    """The line of the key a signer resolved to (`via`), 0 for any other hit."""
    return hit.via.line if hit.row.signs and hit.via else 0
