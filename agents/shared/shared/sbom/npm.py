"""npm: package-lock.json (v1-v3), pnpm-lock.yaml, yarn.lock (v1 and berry), package.json."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from shared.sbom import yamlsafe
from shared.sbom.component import Component, as_dict, component, read_manifest

KIND = "npm"
LOCK_NAMES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
_NODE_MODULES = "node_modules/"
_YARN_VERSION = "  version "
_DEP_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _split_at_version(spec: str) -> tuple[str, str]:
    """`@scope/name@1.2.3` -> (`@scope/name`, `1.2.3`); the leading `@` is part of a name."""
    at = spec.rfind("@")
    if at <= 0:
        return spec, ""
    return spec[:at], spec[at + 1:]


# ---------------------------------------------------------------- package-lock.json


def _v1_entries(deps: Mapping[str, Any]) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    stack = [deps]
    while stack:
        for name, entry in stack.pop().items():
            entry = as_dict(entry)
            yield name, name, entry
            stack.append(as_dict(entry.get("dependencies")))


def _direct_keys(packages: Mapping[str, Any]) -> frozenset[str] | None:
    """v2/v3: the `packages` keys of the top-level packages the root entry names.
    None for v1, which records no root entry."""
    if not packages:
        return None
    root = as_dict(packages.get(""))
    return frozenset(_NODE_MODULES + name for key in _DEP_KEYS for name in as_dict(root.get(key)))


def _scope(key: str, direct: frozenset[str] | None) -> str:
    """`direct` / `transitive` from the root entry; `unknown` without one (v1)."""
    if direct is None:
        return "unknown"
    return "direct" if key in direct else "transitive"


def _v2_entries(packages: Mapping[str, Any]) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    for key, entry in packages.items():
        if _NODE_MODULES in key:
            yield key, key.rpartition(_NODE_MODULES)[2], as_dict(entry)


def parse_package_lock(path: Path) -> list[Component]:
    doc = as_dict(json.loads(read_manifest(path)))
    packages = as_dict(doc.get("packages"))
    entries = _v2_entries(packages) if packages else _v1_entries(as_dict(doc.get("dependencies")))
    direct = _direct_keys(packages)
    return [component(KIND, name, entry.get("version"), scope=_scope(key, direct))
            for key, name, entry in entries]


# ---------------------------------------------------------------- package.json


def parse_package_json(path: Path) -> list[Component]:
    """Direct dependencies of a manifest with no lock file beside it (registry decides)."""
    doc = as_dict(json.loads(read_manifest(path)))
    return [component(KIND, name, spec, scope="direct", locked=False)
            for key in _DEP_KEYS for name, spec in as_dict(doc.get(key)).items()]


# ---------------------------------------------------------------- pnpm-lock.yaml


def _pnpm_key(key: str) -> tuple[str, str]:
    """`/name@1.0.0(peer@2)`, `name@1.0.0`, `/@scope/name@1.0.0` or v5 `/name/1.0.0`."""
    bare = key.lstrip("/").partition("(")[0]
    name, version = _split_at_version(bare)
    if version:
        return name, version
    head, _, tail = bare.rpartition("/")
    return head, tail


def parse_pnpm_lock(path: Path) -> list[Component]:
    doc = as_dict(yamlsafe.load(read_manifest(path)))
    pairs = (_pnpm_key(str(key)) for key in as_dict(doc.get("packages")))
    return [component(KIND, name, version) for name, version in pairs if name]


# ---------------------------------------------------------------- yarn.lock


def _yarn_header_name(line: str) -> str:
    first = line.rstrip(":").split(",", 1)[0].strip().strip('"')
    return _split_at_version(first)[0]


def _is_yarn_header(line: str) -> bool:
    return line.endswith(":") and line[:1] not in ("", " ", "\t", "#")


def _yarn_v1(text: str) -> list[Component]:
    found: list[Component] = []
    name = ""
    for line in text.splitlines():
        if _is_yarn_header(line):
            name = _yarn_header_name(line)
        elif name and line.startswith(_YARN_VERSION):
            found.append(component(KIND, name, line[len(_YARN_VERSION):].strip().strip('"')))
            name = ""
    return found


def _berry_name(key: str, entry: Mapping[str, Any]) -> str:
    resolution = str(entry.get("resolution") or key.split(",", 1)[0])
    return resolution.partition("@npm:")[0] if "@npm:" in resolution else ""


def _yarn_berry(text: str) -> list[Component]:
    doc = as_dict(yamlsafe.load(text))
    found = []
    for key, entry in doc.items():
        entry = as_dict(entry)
        name = _berry_name(str(key), entry)
        if name:
            found.append(component(KIND, name, str(entry.get("version", ""))))
    return found


def parse_yarn_lock(path: Path) -> list[Component]:
    text = read_manifest(path)
    return _yarn_berry(text) if "__metadata:" in text else _yarn_v1(text)
