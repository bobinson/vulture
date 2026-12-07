"""PyPI: poetry.lock, uv.lock, Pipfile.lock, requirements*.txt."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from shared.sbom.component import (
    Component,
    as_dict,
    clean_url,
    component,
    pypi_name,
    read_manifest,
    tables,
)

KIND = "pypi"
_DEFAULT_INDEX_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
# `name[extras] <spec>`: name, then the rest of the requirement (bounded, no nesting).
_REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,127})\s{0,8}(?:\[[^\]\n]{0,256}\])?\s{0,8}([^;#\n]{0,512})")


def _qualifiers(source: Mapping[str, Any]) -> dict[str, str] | None:
    """`repository_url` for a non-default index, stripped of credentials (D25)."""
    url = source.get("url") or source.get("registry")
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        return None
    cleaned = clean_url(url)
    host = cleaned.split("/")[2]
    return None if host in _DEFAULT_INDEX_HOSTS else {"repository_url": cleaned}


def _locked(entry: Mapping[str, Any]) -> Component | None:
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        return None
    return component(KIND, pypi_name(name), entry.get("version"),
                     qualifiers=_qualifiers(as_dict(entry.get("source"))))


def parse_toml_lock(path: Path) -> list[Component]:
    """poetry.lock and uv.lock: both list `[[package]]` tables of name, version, source."""
    doc = tomllib.loads(read_manifest(path))
    found = (_locked(entry) for entry in tables(doc.get("package")))
    return [item for item in found if item is not None]


parse_poetry_lock = parse_toml_lock
parse_uv_lock = parse_toml_lock


def _pipfile_version(entry: object) -> object:
    raw = as_dict(entry).get("version")
    return raw[2:] if isinstance(raw, str) and raw.startswith("==") else None


def parse_pipfile_lock(path: Path) -> list[Component]:
    doc = as_dict(json.loads(read_manifest(path)))
    return [component(KIND, pypi_name(name), _pipfile_version(entry))
            for section in ("default", "develop")
            for name, entry in as_dict(doc.get(section)).items()]


def _pin(spec: str) -> str | None:
    """The version of an exact `==` pin, else None."""
    spec = spec.strip()
    if not spec.startswith("==") or spec.startswith("===") or "," in spec:
        return None
    return spec[2:].strip()


def _requirement(line: str) -> Component | None:
    line = line.strip()
    match = _REQUIREMENT.match(line) if line[:1].isalnum() else None
    if match is None:
        return None
    name, spec = match.groups()
    version = None if spec.lstrip().startswith("@") else _pin(spec)
    return component(KIND, pypi_name(name), version, locked=version is not None)


def parse_requirements(path: Path) -> list[Component]:
    """Only an exact `==` pin keeps its version; options (`-r`, `--index-url`) are skipped."""
    found = (_requirement(line) for line in read_manifest(path).splitlines())
    return [item for item in found if item is not None]
