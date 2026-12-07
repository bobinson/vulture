"""The parsers' value type, the purl builder and the shared refusals (design §5.3, D25)."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from shared.tools.file_scanner import MAX_MANIFEST_SIZE, read_file_uncached

# D25: a version is kept only when it looks like one; anything else (git URL, file path,
# tarball URL, range) becomes None and the raw text is never stored.
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_~!-]{0,127}")
_PYPI_SEPARATORS = re.compile(r"[-_.]{1,64}")
_SAFE = "/@:"


class ManifestRefused(Exception):
    """A manifest the inventory will not read; `reason` is a short code, never file text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Component:
    """One dependency as one file lists it. `version` is None when not an exact, clean value."""

    ecosystem: str
    name: str
    version: str | None
    purl: str
    scope: str = "unknown"
    locked: bool = True


def clean_version(raw: object) -> str | None:
    """`raw` when it is a plain version string (D25), else None."""
    if isinstance(raw, str) and _VERSION.fullmatch(raw):
        return raw
    return None


def clean_url(url: str) -> str:
    """`url` without user info, query and fragment (D25)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def pypi_name(name: str) -> str:
    """PEP 503 normalised project name."""
    return _PYPI_SEPARATORS.sub("-", name).lower()


def purl(kind: str, name: str, version: str | None, qualifiers: dict[str, str] | None = None) -> str:
    """`pkg:<kind>/<name>@<version>?<qualifiers>`; `name` may hold a `/`-separated namespace."""
    text = f"pkg:{kind}/{quote(name, safe='/')}"
    if version:
        text += "@" + quote(version, safe="")
    if qualifiers:
        text += "?" + "&".join(f"{k}={quote(v, safe=_SAFE)}" for k, v in sorted(qualifiers.items()))
    return text


def component(kind: str, name: str, raw_version: object, *, scope: str = "unknown",
              locked: bool = True, qualifiers: dict[str, str] | None = None) -> Component:
    """A component whose version and purl both follow the D25 rule."""
    version = clean_version(raw_version)
    return Component(kind, name, version, purl(kind, name, version, qualifiers), scope, locked)


def as_dict(value: object) -> Mapping[str, Any]:
    """`value` when it is a mapping, else an empty one (parsed documents are untrusted)."""
    return value if isinstance(value, Mapping) else {}


def tables(value: object) -> Iterator[Mapping[str, Any]]:
    """The mapping entries of `value` when it is a list (a TOML array of tables, a JSON list)."""
    return (entry for entry in (value if isinstance(value, list) else ()) if isinstance(entry, Mapping))


def refusal(path: Path, cap: int) -> ManifestRefused:
    """Why a scanner read of `path` gave nothing: over `cap`, else unreadable."""
    try:
        too_large = path.stat().st_size > cap
    except OSError:
        too_large = False
    return ManifestRefused("too_large" if too_large else "unreadable")


def read_manifest(path: Path, cap: int = MAX_MANIFEST_SIZE) -> str:
    """The file's text, read once through the scanner (size cap before reading, read
    recorder, UTF-8 with replacement); refuses a file over `cap` or one it cannot read."""
    text = read_file_uncached(path, cap)
    if text is None:
        raise refusal(path, cap)
    return text
