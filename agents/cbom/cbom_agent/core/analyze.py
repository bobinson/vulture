"""CBOM inventory entry point (design §5.2-§5.8): `analyze(files, root, config) -> Inventory`.

Pure: it reads only the files it is given (plus CODEOWNERS at the root, through `present`) and
never walks. One read per file feeds the library parsers, or the key reader, or the line pass
(algorithms and TLS) plus the PEM search. Every file is handled alone: an error becomes a
`NotScanned` entry naming the file and the exception class, never a crash. Paths are
classified root-relative (F25). Past `stop_at` (`time.monotonic()`), or once the ambient
cancel token fires, no new file is read and the inventory is incomplete.

Before any file is read, the manifests below the root are checked for vendored copies of
crypto libraries (`vendored.find`, D33 b): its library is listed (`vulture:vendored_path`), and
its files are still read like any other (owner, 2026-12-11: no folder is skipped). The key files that string literals in source files name are linked at the end
(`Inventory.key_refs`, D34).

`CbomConfig` is final: the agent config of §5.15 as the core reads it.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from cbom_agent.core import detect, keys, vendored
from cbom_agent.core.algorithms import algorithm_item
from cbom_agent.core.assets import FIRST_PARTY_ONLY
from cbom_agent.core.catalog import ECOSYSTEM_OF_LANGUAGE, Catalog, entry_key, load_catalog
from cbom_agent.core.detect import Hit
from cbom_agent.core.model import CryptoItem, Inventory, Library, NotScanned
from cbom_agent.core.tls import sites
from shared.cancellation import is_cancelled
from shared.crypto.pem import BEGIN as PEM_MARKER
from shared.sbom import registry
from shared.sbom.component import Component, ManifestRefused
from shared.tools import codeowners
from shared.tools.file_scanner import (
    MAX_FILE_SIZE,
    is_generated_file,
    is_test_file,
    read_file_safe,
    scan_set_exclusion,
    unreadable_dirs,
)

DETECTORS = frozenset({"libraries", "algorithms", "keys", "tls", "owners"})
FINDING_FUNCTIONS = ("key_establishment", "signature", "certificate", "protocol")


@dataclass(frozen=True, slots=True)
class CbomConfig:
    """§5.15 config. Every field has the documented default, so `CbomConfig()` is a full run.

    - `detectors`: which detectors run (`libraries`, `algorithms`, `keys`, `tls`, `owners`).
    - `ecosystems`: lock-file parsers to run; `None` = all.
    - `finding_functions`: functions that raise findings (D10); `cnsa2_restricted` items are
      reported whatever this says.
    - `severity_overrides`: `{"<class>.<function>": severity}` (`"none"` = no finding).
    """

    detectors: frozenset[str] = DETECTORS
    ecosystems: frozenset[str] | None = None
    finding_functions: tuple[str, ...] = FINDING_FUNCTIONS
    severity_overrides: Mapping[str, str] = field(default_factory=dict)


_ALGORITHM = "algorithm"


def _stopped(stop_at: float | None) -> bool:
    return is_cancelled() or (stop_at is not None and time.monotonic() > stop_at)


def _rel(root: Path, path: Path) -> str | None:
    """Root-relative POSIX path of a regular file under `root` (a resolved path), else None.
    String work on the resolved path, as `Path.resolve().relative_to()` gives, without
    building Path objects for each file."""
    real, prefix = os.path.realpath(path), os.path.join(root, "")
    inside = real.startswith(prefix) and os.path.isfile(path)
    return real[len(prefix):].replace(os.sep, "/") if inside else None


@dataclass(slots=True)
class _Run:
    """The state of one `analyze` call (no module state)."""

    root: Path
    config: CbomConfig
    items: list[CryptoItem] = field(default_factory=list)
    providers: dict[CryptoItem, str | None] = field(default_factory=dict)
    libraries: dict[str, Library] = field(default_factory=dict)
    notes: list[NotScanned] = field(default_factory=list)
    long_lines: int = 0
    complete: bool = True
    literals: list[tuple[str, str, int]] = field(default_factory=list)
    key_files: set[str] = field(default_factory=set)

    def wants(self, detector: str) -> bool:
        return detector in self.config.detectors

    def vendor(self, copies: vendored.Vendored) -> None:
        """List the library of every vendored copy (`libraries` detector)."""
        for lib in copies.libraries.values() if self.wants("libraries") else ():
            self.libraries.setdefault(lib.purl, lib)

    def visit(self, path: Path) -> None:
        """One selected file, unless it is outside the root."""
        rel = _rel(self.root, path)
        if rel is not None:
            self.file(path, rel)

    # ------------------------------------------------------------ one file

    def file(self, path: Path, rel: str) -> None:
        """One file through the first handler that claims it; any error becomes a note."""
        try:
            any(handler(path, rel) for handler in (self._manifest, self._key_file, self._text))
        except ManifestRefused as exc:
            self.notes.append(NotScanned(rel, exc.reason, None))
        except Exception as exc:  # one bad file never ends the run (F6)
            self.notes.append(NotScanned(rel, "parse_error", type(exc).__name__))

    def _manifest(self, path: Path, rel: str) -> bool:
        entry = registry.lookup(path.name)
        if entry is None:
            return False
        if self._reads_manifest(entry) and not registry.superseded(path, entry):
            self._add_components(entry.parse(path), rel, entry.first_party)
        return True

    def _reads_manifest(self, entry: registry.Manifest) -> bool:
        ecosystems = self.config.ecosystems
        return self.wants("libraries") and (ecosystems is None or entry.ecosystem in ecosystems)

    def _key_file(self, path: Path, rel: str) -> bool:
        if not keys.is_key_file(path):
            return False
        if self.wants("keys") and not _skipped_source(rel):
            self.key_files.add(rel)
            self._add_found(keys.scan_key_file(path, rel))
        return True

    def _text(self, path: Path, rel: str) -> bool:
        if not _source_file(path, rel):
            return True
        text = read_file_safe(path)
        if text is None:
            self.notes.append(NotScanned(rel, _unread_reason(path), None))
            return True
        self._lines(text, rel)
        self._pem(text, rel)
        return True

    def _lines(self, text: str, rel: str) -> None:
        language = detect.language_of(rel)
        scan = detect.scan_text(text, language)
        kind = "config" if language == detect.CONFIG else "code"
        algorithms, settings = _split(scan.hits)
        if self.wants("algorithms"):
            self._add_algorithms(algorithms, rel, kind)
        if self.wants("tls"):
            self._add_sites(settings, rel, kind)
        self.literals.extend((literal, rel, line) for literal, line in scan.paths)
        self._note_long_lines(rel, scan.long_lines)

    def _add_algorithms(self, hits: list[Hit], rel: str, kind: str) -> None:
        """Algorithm items, each remembering the provider its row declares (§5.11)."""
        for hit in hits:
            item = algorithm_item(hit, rel, kind)
            self.items.append(item)
            self.providers[item] = hit.row.provider

    def _add_sites(self, hits: list[Hit], rel: str, kind: str) -> None:
        """TLS sites; the setting rows of one language share one provider (§5.11)."""
        provider = next((hit.row.provider for hit in hits), None)
        for item in sites(hits, rel, kind):
            self.items.append(item)
            self.providers[item] = provider

    def _pem(self, text: str, rel: str) -> None:
        if self.wants("keys") and PEM_MARKER in text:
            self._add_found(keys.scan_pem_text(text, rel))

    def _note_long_lines(self, rel: str, count: int) -> None:
        if count:
            self.long_lines += count
            self.notes.append(NotScanned(rel, "long_lines_skipped", str(count)))

    # ------------------------------------------------------------ collecting

    def _add_found(self, found: keys.Found) -> None:
        self.items.extend(found.items)
        self.notes.extend(found.notes)

    def _add_components(self, components: list[Component], rel: str, first_party: bool) -> None:
        for comp in components:
            self._add_library(comp, rel)
        if first_party and not all(comp.locked for comp in components):
            self.notes.append(NotScanned(rel, FIRST_PARTY_ONLY, None))

    def _add_library(self, comp: Component, rel: str) -> None:
        """One component per purl (§5.3); `direct` wins over another scope."""
        known = self.libraries.get(comp.purl)
        if known is None:
            self.libraries[comp.purl] = Library(comp.ecosystem, comp.name, comp.version, comp.purl,
                                                rel, comp.scope)
        elif comp.scope == "direct":
            self.libraries[comp.purl] = replace(known, scope="direct")

    # ------------------------------------------------------------ result

    def inventory(self) -> Inventory:
        libraries = _catalogued(sorted(self.libraries.values(), key=_purl))
        links = _Links.of(load_catalog(), libraries)
        items = sorted((links.linked(item, self.providers.get(item)) for item in self.items),
                       key=_item_order)
        owners, notes = self._owners(items, libraries)
        return Inventory(items, libraries, owners, self.notes + notes, self.complete,
                         self.long_lines, keys.named_keys(self.literals, self.key_files))

    def _owners(self, items: list[CryptoItem], libraries: list[Library],
                ) -> tuple[dict[str, tuple[str, ...]], list[NotScanned]]:
        if not self.wants("owners"):
            return {}, []
        rules = codeowners.load(self.root)
        return _owner_map(rules, _paths(items, libraries)), _bad_lines(rules)


def _split(hits: list[Hit]) -> tuple[list[Hit], list[Hit]]:
    """(algorithm hits, TLS setting hits)."""
    groups: dict[bool, list[Hit]] = {True: [], False: []}
    for hit in hits:
        groups[hit.row.kind == _ALGORITHM].append(hit)
    return groups[True], groups[False]


def _paths(items: list[CryptoItem], libraries: list[Library]) -> list[str]:
    return sorted({item.path for item in items}.union(lib.path for lib in libraries))


def _owner_map(rules: codeowners.CodeOwners, paths: list[str]) -> dict[str, tuple[str, ...]]:
    """Owners of every path that has any (a path without owners is absent)."""
    return {path: found for path in paths if (found := rules.owners_of(path))}


def _bad_lines(rules: codeowners.CodeOwners) -> list[NotScanned]:
    if not rules.bad_lines:
        return []
    return [NotScanned(rules.source or "CODEOWNERS", "codeowners_bad_lines", str(rules.bad_lines))]


def _unread_reason(path: Path) -> str:
    """Why `read_file_safe` gave nothing: over the size cap, else unreadable (§5.14)."""
    return keys.unread_reason(path, MAX_FILE_SIZE)


def _source_file(path: Path, rel: str) -> bool:
    """Neither a test nor a generated file (root-relative, F25), and in the walker's scan set.
    The name test comes first: the scan-set test may read the file (a minified bundle)."""
    return not (_skipped_source(rel) or scan_set_exclusion(path))


def _purl(lib: Library) -> str:
    return lib.purl


def _skipped_source(rel: str) -> bool:
    """Test and generated files are not inventoried; judged root-relative (F25)."""
    path = Path(rel)
    return is_test_file(path) or is_generated_file(path)


def _item_order(item: CryptoItem) -> tuple[str, int, str]:
    return item.path, item.line, item.family


def _catalogued(libraries: list[Library]) -> list[Library]:
    catalog = load_catalog()
    return [replace(lib, crypto=catalog.entry(lib.ecosystem, lib.name) is not None)
            for lib in libraries]


@dataclass(frozen=True, slots=True)
class _Links:
    """Which inventory library provides an item (§5.11), from the provider its row declares:
    a catalog library links to that library when it is in the inventory (lowest purl); `jca`
    links to the first catalog library (by purl) of the ecosystem whose entry provides the
    family; `stdlib` and no provider (keys, config files, JWT names) never link."""

    by_entry: dict[tuple[str, str], str]
    by_family: dict[tuple[str, str], str]

    @classmethod
    def of(cls, catalog: Catalog, libraries: list[Library]) -> _Links:
        return cls(catalog.library_purls(libraries), catalog.first_providers(libraries))

    def linked(self, item: CryptoItem, provider: str | None) -> CryptoItem:
        purl = self._purl(item, provider)
        return replace(item, library=purl) if purl else item

    def _purl(self, item: CryptoItem, provider: str | None) -> str | None:
        if provider is None or provider == detect.STDLIB:
            return None
        ecosystem = ECOSYSTEM_OF_LANGUAGE.get(detect.language_of(item.path), "")
        if provider == detect.JCA:
            return self.by_family.get((ecosystem, item.family))
        return self.by_entry.get((ecosystem, entry_key(ecosystem, provider)))


def _manifests(paths: list[Path], root: Path) -> Iterator[tuple[Path, str]]:
    """The selected manifests that can name a vendored library, root-relative (read wherever
    they are, as lock files are)."""
    for path in filter(vendored.is_manifest, paths):
        rel = _rel(root, path)
        if rel is not None:
            yield path, rel


def analyze(
    files: Iterable[Path],
    root: Path,
    config: CbomConfig,
    stop_at: float | None = None,
) -> Inventory:
    """Inventory the given files under `root` (plan "Interfaces")."""
    run = _Run(Path(root).resolve(), config)
    paths = [Path(path) for path in files]
    run.vendor(vendored.find(_manifests(paths, run.root)))
    for path in paths:
        if _stopped(stop_at):
            run.complete = False
            run.notes.append(NotScanned(".", "deadline", None))
            break
        run.visit(path)
    return run.inventory()


def with_unreadable_folders(inv: Inventory, root: Path) -> Inventory:
    """`inv` with each folder the walk of `root` could not list as an `unreadable` entry
    (feature 0110), as an unreadable file is listed: the folder may hold keys never seen."""
    return with_folders(inv, unreadable_dirs(str(root)))


def with_folders(inv: Inventory, rels: Iterable[str]) -> Inventory:
    """`inv` with each root-relative folder of `rels` as an `unreadable` entry."""
    folders = [NotScanned(rel, UNREADABLE, FOLDER) for rel in rels]
    return replace(inv, not_scanned=[*inv.not_scanned, *folders]) if folders else inv


UNREADABLE = "unreadable"
FOLDER = "folder"


def has_unreadable_folder(inv: Inventory) -> bool:
    """Whether a folder of the tree could not be listed (see `with_unreadable_folders`)."""
    return any(n.reason == UNREADABLE and n.detail == FOLDER for n in inv.not_scanned)
