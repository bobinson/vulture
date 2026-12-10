"""The bundled crypto-library catalog (design §5.4): which libraries implement which families.

Exact names are one dict access; prefix entries (`@noble/*`) are a short per-ecosystem list.
Maven names are compared as `group:artifact` whichever separator the caller used.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from cbom_agent.core.model import Library

CATALOG = Path(__file__).resolve().parent.parent / "data" / "crypto_libraries.json"
# The language of a source file -> the ecosystem whose libraries can provide its code.
ECOSYSTEM_OF_LANGUAGE = {
    "python": "pypi", "javascript": "npm", "typescript": "npm", "go": "golang", "java": "maven",
    "kotlin": "maven", "scala": "maven", "rust": "cargo", "php": "composer", "csharp": "nuget",
    "ruby": "gem",
}


@dataclass(frozen=True, slots=True)
class Entry:
    ecosystem: str
    name: str
    provides: frozenset[str]
    vendors: bool = True


def _key(ecosystem: str, name: str) -> str:
    name = name.lower()
    return name.replace("/", ":", 1) if ecosystem == "maven" else name


def entry_key(ecosystem: str, name: str) -> str:
    """A catalog name as entries are keyed: lower-case, Maven `group:artifact`, a prefix
    entry without its `*`."""
    return _key(ecosystem, name).rstrip("*")


@dataclass(frozen=True, slots=True)
class Catalog:
    exact: dict[tuple[str, str], Entry]
    prefixes: dict[str, tuple[tuple[str, Entry], ...]]

    def entry(self, ecosystem: str, name: str) -> Entry | None:
        """The catalog entry of a library, exact name first, then the longest prefix."""
        key = _key(ecosystem, name)
        found = self.exact.get((ecosystem, key))
        if found is not None:
            return found
        stems = self.prefixes.get(ecosystem, ())
        return next((entry for stem, entry in stems if key.startswith(stem)), None)

    def named(self, ecosystem: str, name: str) -> Entry | None:
        """The entry a catalog name (as the catalog file spells it) names, exact or prefix."""
        key = entry_key(ecosystem, name)
        found = self.exact.get((ecosystem, key))
        stems = self.prefixes.get(ecosystem, ())
        return found or next((entry for stem, entry in stems if stem == key), None)

    def library_purls(self, libraries: Iterable[Library]) -> dict[tuple[str, str], str]:
        """`(ecosystem, entry name)` -> the lowest purl among the libraries of that entry."""
        found: dict[tuple[str, str], str] = {}
        for lib in sorted(libraries, key=lambda lib: lib.purl):
            entry = self.entry(lib.ecosystem, lib.name)
            if entry is not None:
                found.setdefault((entry.ecosystem, entry.name), lib.purl)
        return found

    def first_providers(self, libraries: Iterable[Library]) -> dict[tuple[str, str], str]:
        """`(ecosystem, family)` -> the lowest purl among the libraries whose entry provides
        `family`: one pass over the libraries, then one dict access per item."""
        found: dict[tuple[str, str], str] = {}
        for lib in sorted(libraries, key=lambda lib: lib.purl):
            for family in self._provides(lib):
                found.setdefault((lib.ecosystem, family), lib.purl)
        return found

    def _provides(self, lib: Library) -> frozenset[str]:
        entry = self.entry(lib.ecosystem, lib.name)
        return entry.provides if entry else frozenset()


def _entry(raw: dict) -> Entry:
    return Entry(raw["ecosystem"], entry_key(raw["ecosystem"], raw["name"]),
                 frozenset(raw["provides"]), raw.get("vendors", True))


@functools.cache
def load_catalog(path: Path = CATALOG) -> Catalog:
    """The catalog, loaded once per process."""
    raws = json.loads(path.read_text(encoding="utf-8"))["libraries"]
    exact: dict[tuple[str, str], Entry] = {}
    prefixes: dict[str, list[tuple[str, Entry]]] = {}
    for raw in raws:
        entry = _entry(raw)
        if raw.get("prefix"):
            prefixes.setdefault(entry.ecosystem, []).append((entry.name, entry))
        else:
            exact[(entry.ecosystem, entry.name)] = entry
    ordered = {eco: tuple(sorted(items, key=lambda s: -len(s[0]))) for eco, items in prefixes.items()}
    return Catalog(exact, ordered)
