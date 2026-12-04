"""The one table of manifest files (design §5.3): exact names and globs -> parser.

Lookup by exact name is one dict access; the glob list is short and fixed. Every file in the
table is read with the manifest cap (`file_scanner.MAX_MANIFEST_SIZE`).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from shared.sbom import golang, jar, npm, others, pypi
from shared.sbom.component import Component
from shared.tools.file_scanner import MAX_FILE_SIZE, MAX_MANIFEST_SIZE

Parser = Callable[[Path], list[Component]]


@dataclass(frozen=True, slots=True)
class Manifest:
    """One table row. `first_party` marks a manifest that lists only direct dependencies;
    `superseded_by` names lock files whose presence beside it makes it redundant."""

    ecosystem: str
    parse: Parser
    first_party: bool = False
    superseded_by: tuple[str, ...] = ()


BY_NAME: dict[str, Manifest] = {
    "package-lock.json": Manifest("npm", npm.parse_package_lock),
    "pnpm-lock.yaml": Manifest("npm", npm.parse_pnpm_lock),
    "yarn.lock": Manifest("npm", npm.parse_yarn_lock),
    "package.json": Manifest("npm", npm.parse_package_json, True, npm.LOCK_NAMES),
    "poetry.lock": Manifest("pypi", pypi.parse_poetry_lock),
    "uv.lock": Manifest("pypi", pypi.parse_uv_lock),
    "Pipfile.lock": Manifest("pypi", pypi.parse_pipfile_lock),
    "Cargo.lock": Manifest("cargo", others.parse_cargo_lock),
    "composer.lock": Manifest("composer", others.parse_composer_lock),
    "packages.lock.json": Manifest("nuget", others.parse_nuget_lock),
    "go.sum": Manifest("golang", golang.parse_go_sum),
    "go.mod": Manifest("golang", golang.parse_go_mod, True),
    "Gemfile.lock": Manifest("gem", others.parse_gemfile_lock),
    "gradle.lockfile": Manifest("maven", others.parse_gradle_lockfile),
}
BY_GLOB: tuple[tuple[str, Manifest], ...] = (
    ("requirements*.txt", Manifest("pypi", pypi.parse_requirements)),
    ("*.jar", Manifest("maven", jar.parse_jar)),
)
MANIFEST_NAMES: frozenset[str] = frozenset(BY_NAME)
MANIFEST_GLOBS: tuple[str, ...] = tuple(glob for glob, _ in BY_GLOB)


def lookup(name: str) -> Manifest | None:
    """The table row for a file name, or None when it is not a manifest."""
    entry = BY_NAME.get(name)
    if entry is not None:
        return entry
    return next((m for glob, m in BY_GLOB if fnmatchcase(name, glob)), None)


def manifest_read_cap(path: Path) -> int:
    """The manifest cap for every file in the table, else the ordinary source-file cap."""
    return MAX_MANIFEST_SIZE if lookup(path.name) else MAX_FILE_SIZE


def superseded(path: Path, entry: Manifest) -> bool:
    """True when a lock file named by `entry.superseded_by` sits beside `path`."""
    return any((path.parent / lock).is_file() for lock in entry.superseded_by)
