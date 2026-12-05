"""TLS configuration sites from the line pass (design §5.7, D13).

A site is one `protocol` item (family `tls`): its enabled versions, key-exchange groups and
cipher suites, where visible. Adjacent settings of one file form one site; a setting whose
slot (minimum, maximum, version list, groups, suites) is already filled on another line
starts the next site. A minimum without a maximum enables every later version. The item's
`parameter` is the lowest enabled version; each other enabled version is a nested `tls` part
carrying the same groups and suites, so the policy's worst-of rule sees all of them. Suites
are expanded only through the fixed suite table; OpenSSL keywords are never expanded.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from cbom_agent.core import detect, vocab
from cbom_agent.core.detect import Hit
from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import PROTOCOL, norm

ORDER = ("SSL2.0", "SSL3.0", "1.0", "1.1", "1.2", "1.3")
_RANK = {version: rank for rank, version in enumerate(ORDER)}
_FIRST_TLS = _RANK["1.0"]
_VERSION_NAMES = {
    "tls": "1.0", "tls1": "1.0", "tls10": "1.0", "tls11": "1.1", "tls12": "1.2", "tls13": "1.3",
    "ssl2": "SSL2.0", "ssl20": "SSL2.0", "ssl3": "SSL3.0", "ssl30": "SSL3.0",
}
_ALL = "all"
_TOKENS = re.compile(r"[^\s,:;'\"{}()\[\]|]{1,128}")
_SUITE_PREFIX = "tls."


def version_of(token: str) -> str | None:
    """`TLSv1.2`, `TLS1_2`, `Tls12`, `VersionTLS12`, `SSLv3` -> `1.2` / `SSL3.0`; else None."""
    key = norm(token).removeprefix("version").replace("tlsv", "tls").replace("sslv", "ssl")
    return _VERSION_NAMES.get(key)


def tokens(text: str) -> list[str]:
    """The words of a captured list (`a:b`, `{"x", "y"}`, `+A -B`)."""
    return _TOKENS.findall(text)


def _apply(versions: set[str], token: str) -> None:
    """One token of a version list: `-X` removes, `+X` or `X` adds, `all` is TLS 1.0-1.3."""
    sign, name = (token[0], token[1:]) if token[0] in "+-" else ("+", token)
    named = set(ORDER[_FIRST_TLS:]) if name.lower() == _ALL else {version_of(name)} - {None}
    if sign == "-":
        versions.difference_update(named)
    else:
        versions.update(named)


def listed_versions(text: str) -> set[str]:
    versions: set[str] = set()
    for token in tokens(text):
        _apply(versions, token)
    return versions


@dataclass(slots=True)
class _Site:
    path: str
    source_kind: str
    line: int
    evidence: str
    filled: dict[str, int] = field(default_factory=dict)
    minimum: str | None = None
    maximum: str | None = None
    listed: set[str] | None = None
    groups: list[CryptoItem] = field(default_factory=list)
    suites: list[str] = field(default_factory=list)

    def takes(self, slot: str, line: int) -> bool:
        """False when `slot` was already filled on another line (the next site begins)."""
        return self.filled.setdefault(slot, line) == line


def _slot(hit: Hit) -> str:
    return str(hit.row.extra.get("role")) if hit.row.kind == PROTOCOL else hit.row.kind


def _add_protocol(site: _Site, hit: Hit) -> None:
    text = hit.row.group(hit.match, "version") or ""
    role = hit.row.extra.get("role")
    if role == "min":
        site.minimum = version_of(text)
    elif role == "max":
        site.maximum = version_of(text)
    else:
        site.listed = (site.listed or set()) | listed_versions(text)


def _add_groups(site: _Site, hit: Hit) -> None:
    text = hit.row.group(hit.match, "groups") or ""
    site.groups.extend(vocab.group_part(token, site.path, hit.line) for token in tokens(text))


def _add_suites(site: _Site, hit: Hit) -> None:
    site.suites.extend(tokens(hit.row.group(hit.match, "suites") or ""))


_ADD = {PROTOCOL: _add_protocol, "group": _add_groups, "suite": _add_suites}


def _between(versions: Iterable[str], low: int, high: int) -> list[str]:
    return [v for v in ORDER if v in versions and low <= _RANK[v] <= high]


def enabled(site: _Site) -> list[str]:
    """Enabled versions, lowest first: the list, else the min..max range (D13)."""
    if site.listed is not None:
        return _between(site.listed, *_bounds(site))
    if site.minimum:
        return _between(ORDER, *_bounds(site))
    return [site.maximum] if site.maximum else []


def _bounds(site: _Site) -> tuple[int, int]:
    """Ranks of the minimum and maximum; an unset end is open."""
    return _RANK.get(site.minimum or "", 0), _RANK.get(site.maximum or "", len(ORDER) - 1)


def _suite_parts(name: str, path: str, line: int) -> Iterator[CryptoItem]:
    """Cipher, hash and (RSA key transport only) key-exchange parts of a table suite."""
    spec = detect.suites()[name.removeprefix(_SUITE_PREFIX)]
    yield CryptoItem(spec["cipher"], spec["bits"], spec["primitive"], "symmetric", "config", path,
                     line, name, details=(("mode", spec["mode"]),) if spec["mode"] else ())
    yield CryptoItem(spec["hash"], None, "hash", "hash", "config", path, line, name)
    if spec.get("kex"):
        yield CryptoItem(spec["kex"], None, "pke", vocab.KE, "config", path, line, name)


def _named_suites(site: _Site) -> list[str]:
    return [s for s in dict.fromkeys(site.suites) if s.removeprefix(_SUITE_PREFIX) in detect.suites()]


def _details(versions: list[str], suites: list[str]) -> tuple[tuple[str, str], ...]:
    pairs = (("suites", ",".join(suites)), ("versions", " ".join(versions)))
    return tuple((key, value) for key, value in pairs if value)


def site_item(site: _Site) -> CryptoItem:
    """The site as one protocol item (see the module docstring for the shape)."""
    versions, suites = enabled(site), _named_suites(site)
    base = _base_parts(site, suites)
    nested = tuple(_protocol(site, v, base) for v in versions[1:])
    lowest = next(iter(versions), None)
    return CryptoItem("tls", lowest, None, PROTOCOL, site.source_kind, site.path, site.line,
                      site.evidence, parts=base + nested,
                      details=_details(versions, [s.removeprefix(_SUITE_PREFIX) for s in suites]))


def _base_parts(site: _Site, suites: list[str]) -> tuple[CryptoItem, ...]:
    """The groups and suite parts every enabled version shares, each once."""
    found = [*site.groups, *(p for s in suites for p in _suite_parts(s, site.path, site.line))]
    return tuple(dict.fromkeys(found))


def _protocol(site: _Site, version: str, parts: tuple[CryptoItem, ...]) -> CryptoItem:
    return CryptoItem("tls", version, None, PROTOCOL, site.source_kind, site.path, site.line,
                      parts=parts)


def sites(hits: Iterable[Hit], path: str, source_kind: str) -> list[CryptoItem]:
    """The TLS sites of one file, in line order."""
    found: list[_Site] = []
    for hit in hits:
        slot = _slot(hit)
        if not found or not found[-1].takes(slot, hit.line):
            found.append(_Site(path, source_kind, hit.line, hit.match.group(0)[:120]))
            found[-1].takes(slot, hit.line)
        _ADD[hit.row.kind](found[-1], hit)
    return [site_item(site) for site in found]
