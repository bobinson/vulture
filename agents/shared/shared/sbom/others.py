"""Cargo.lock, composer.lock, NuGet packages.lock.json, Gemfile.lock and gradle.lockfile."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from shared.sbom.component import Component, as_dict, component, read_manifest, tables

# `    name (version)`: a spec line of a Gemfile.lock section (four spaces, not six).
_GEM_SPEC = re.compile(r" {4}([A-Za-z0-9][A-Za-z0-9._-]{0,127}) \(([^)\s]{1,128})\)")
# `group:artifact:version=configurations`
_GRADLE = re.compile(r"([A-Za-z0-9][\w.-]{0,127}):([A-Za-z0-9][\w.-]{0,127}):([^=\s]{1,128})=")


def parse_cargo_lock(path: Path) -> list[Component]:
    """Every package fetched from a source; the workspace's own crates (no source) are left out."""
    doc = tomllib.loads(read_manifest(path))
    return [component("cargo", entry["name"], entry.get("version"))
            for entry in tables(doc.get("package"))
            if isinstance(entry.get("name"), str) and entry.get("source")]


def parse_composer_lock(path: Path) -> list[Component]:
    doc = as_dict(json.loads(read_manifest(path)))
    return [component("composer", entry["name"], entry.get("version"))
            for section in ("packages", "packages-dev")
            for entry in tables(doc.get(section))
            if isinstance(entry.get("name"), str)]


def _nuget_scope(entry: Mapping[str, Any]) -> str:
    return {"Direct": "direct", "Transitive": "transitive"}.get(str(entry.get("type")), "unknown")


def parse_nuget_lock(path: Path) -> list[Component]:
    doc = as_dict(json.loads(read_manifest(path)))
    return [component("nuget", name, as_dict(entry).get("resolved"), scope=_nuget_scope(as_dict(entry)))
            for framework in as_dict(doc.get("dependencies")).values()
            for name, entry in as_dict(framework).items()]


def _gem_specs(text: str) -> Iterator[re.Match[str]]:
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
        elif not line.startswith("    "):
            in_specs = False
        elif in_specs:
            yield _GEM_SPEC.fullmatch(line)


def parse_gemfile_lock(path: Path) -> list[Component]:
    """Spec lines of the GEM/GIT/PATH sections; six-space dependency lines are constraints."""
    return [component("gem", match.group(1), match.group(2))
            for match in _gem_specs(read_manifest(path)) if match]


def parse_gradle_lockfile(path: Path) -> list[Component]:
    matches = (_GRADLE.match(line) for line in read_manifest(path).splitlines())
    return [component("maven", f"{m.group(1)}/{m.group(2)}", m.group(3)) for m in matches if m]
