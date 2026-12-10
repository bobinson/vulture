"""Vendored copies of crypto libraries (design §5.4, D33 b).

A directory below the scanned root whose own manifest names a crypto-catalog library (exact or
prefix entry, same ecosystem; not one whose entry sets `vendors: false`) is a copy of that library: `composer.json` and `package.json`
`name`, `pyproject.toml` `[project].name` or `[tool.poetry].name`, `Cargo.toml`
`[package].name`, `go.mod` `module`. Nothing inside it is library *use*, so `analyze` reads no
file inside it; the library is listed once (purl from the manifest's name and version,
`Library.vendored` = the directory), and the app's calls whose row names that library link to
it. The outermost such directory wins. The scanned root's own manifest never makes the
repository vendored, and a manifest that only depends on a catalog library is the app's own
code. Without a manifest a copy cannot be told apart (documented limit).

The manifests are found in the selection list (one name check per file) and read once each.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from cbom_agent.core.catalog import load_catalog
from cbom_agent.core.model import Library
from shared.sbom.component import as_dict, component, pypi_name, read_manifest

_MODULE = re.compile(r"^[ \t]{0,8}module[ \t]{1,8}\"?(?P<name>[^\s\"]{1,300})", re.MULTILINE)
Identity = tuple[object, object]  # (name, version) as the manifest spells them


def _json(text: str) -> Identity:
    doc = as_dict(json.loads(text))
    return doc.get("name"), doc.get("version")


def _pyproject(text: str) -> Identity:
    doc = as_dict(tomllib.loads(text))
    project = as_dict(doc.get("project"))
    table = project if project.get("name") else as_dict(as_dict(doc.get("tool")).get("poetry"))
    return table.get("name"), table.get("version")


def _cargo(text: str) -> Identity:
    package = as_dict(as_dict(tomllib.loads(text)).get("package"))
    return package.get("name"), package.get("version")


def _go_mod(text: str) -> Identity:
    found = _MODULE.search(text)
    return (found.group("name") if found else None), None


# Manifest file name -> (ecosystem, reader of its own name and version).
MANIFESTS: Mapping[str, tuple[str, Callable[[str], Identity]]] = {
    "composer.json": ("composer", _json),
    "package.json": ("npm", _json),
    "pyproject.toml": ("pypi", _pyproject),
    "Cargo.toml": ("cargo", _cargo),
    "go.mod": ("golang", _go_mod),
}


def ancestors(rel: str) -> Iterator[str]:
    """Every directory above a root-relative path, outermost first (`a`, `a/b` for `a/b/c`)."""
    at = rel.find("/")
    while at > 0:
        yield rel[:at]
        at = rel.find("/", at + 1)


@dataclass(frozen=True, slots=True)
class Vendored:
    """The outermost vendored directories and the library each one holds."""

    libraries: Mapping[str, Library]

    def covers(self, rel: str) -> bool:
        """`rel` lies inside a vendored directory."""
        return bool(self.libraries) and any(d in self.libraries for d in ancestors(rel))


NONE = Vendored({})


def _name(ecosystem: str, raw: object) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    return pypi_name(raw) if ecosystem == "pypi" else raw.strip()


def _identity(path: Path, reader: Callable[[str], Identity]) -> Identity:
    """The manifest's own (name, version); (None, None) when it cannot be read or parsed
    (refused, not JSON or TOML, nested too deep): one bad manifest never ends the run (F6)."""
    try:
        return reader(read_manifest(path))
    except Exception:  # any failure means "not a vendored copy"
        return None, None


def _library(path: Path, rel: str) -> Library | None:
    """The catalog library a manifest below the root names, as a vendored library; the scan
    root's own manifest (no `/` in `rel`) never names one."""
    if "/" not in rel:
        return None
    ecosystem, reader = MANIFESTS[path.name]
    raw_name, raw_version = _identity(path, reader)
    name = _name(ecosystem, raw_name)
    if name is None or not _vendors(ecosystem, name):
        return None
    comp = component(ecosystem, name, raw_version, scope="direct")
    return Library(ecosystem, comp.name, comp.version, comp.purl, rel, comp.scope, True,
                   posixpath.dirname(rel))


def _vendors(ecosystem: str, name: str) -> bool:
    """A catalog library whose own folder is a vendored copy (`vendors`, default true)."""
    entry = load_catalog().entry(ecosystem, name)
    return entry is not None and entry.vendors


def _outermost(found: Mapping[str, Library]) -> dict[str, Library]:
    """A vendored directory inside another one is part of that copy."""
    return {d: lib for d, lib in found.items() if not any(a in found for a in ancestors(d))}


def find(manifests: Iterable[tuple[Path, str]]) -> Vendored:
    """The vendored directories among `(path, root-relative path)` manifests; in one
    directory the first manifest by name decides."""
    found: dict[str, Library] = {}
    for path, rel in sorted(manifests, key=_by_rel):
        library = _library(path, rel)
        if library is not None:
            found.setdefault(posixpath.dirname(rel), library)
    return Vendored(_outermost(found))


def _by_rel(entry: tuple[Path, str]) -> str:
    return entry[1]


def is_manifest(path: Path) -> bool:
    """A manifest that can name a vendored library, by file name."""
    return path.name in MANIFESTS
