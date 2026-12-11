"""0111 T2 (RED): blockchain / custody crypto libraries in the catalog, and the
`vulture:crypto_library` mark on catalogued libraries in the CycloneDX document.

§3.3: eight npm entries (`ethers`, `viem`, `@polkadot/keyring`, `@polkadot/util-crypto`,
`@sepior/tsmsdkv2`, `elliptic`, `secp256k1`, `siwe`), each an exact entry providing `ecdsa`
(`elliptic` and `secp256k1` also `ecdh`; the polkadot and TSM entries also `eddsa`) with a
`source`. A subfolder whose own manifest names a catalogued library is read as app code and
the library is listed once with `vulture:vendored_path` (owner, 2026-12-11: no folder is skipped).

§3.5: `cyclonedx._library` writes `vulture:crypto_library` = `"true"` on a library whose
`crypto` is set (beside `vulture:vendored_path` when both apply) and nothing on any other
library. Every document is validated against the vendored CycloneDX 1.6 schema.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from _0111 import manifest
from _agent_events import libraries, props, validate_bom
from _round3b import scan

from cbom_agent.core import cyclonedx
from cbom_agent.core.catalog import CATALOG, load_catalog
from cbom_agent.core.model import Library

CRYPTO_LIBRARY = "vulture:crypto_library"
VENDORED_PATH = "vulture:vendored_path"

# name -> the exact `provides` set (§3.3)
NEW_ENTRIES = {
    "ethers": {"ecdsa"},
    "viem": {"ecdsa"},
    "@polkadot/keyring": {"ecdsa", "eddsa"},
    "@polkadot/util-crypto": {"ecdsa", "eddsa"},
    "@sepior/tsmsdkv2": {"ecdsa", "eddsa"},
    "elliptic": {"ecdsa", "ecdh"},
    "secp256k1": {"ecdsa", "ecdh"},
    "siwe": {"ecdsa"},
}

APP = "src/app.js"
APP_CODE = "const h = crypto.createHash('md5');\n"
COPY = "web/lib/elliptic"
COPY_FILE = f"{COPY}/lib/curve.js"
COPY_CODE = "const h = crypto.createHash('sha1');\n"
ELLIPTIC_PURL = "pkg:npm/elliptic@6.5.7"


def _props(component: dict[str, Any]) -> dict[str, Any]:
    found = props(component)
    assert len(found) == len(component.get("properties", [])), component  # each property once
    return found


def _by_name(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in libraries(doc)}


def _scan(neutral_dir: Path, files: dict[str, str], name: str = "repo") -> tuple[Any, Any]:
    inv, out = scan(neutral_dir, files, name)
    assert out.document is not None
    validate_bom(out.document)
    return inv, out


# --------------------------------------------------------------------------- §3.3 entries


@pytest.mark.parametrize("name", sorted(NEW_ENTRIES))
def test_new_entry_is_named_in_npm_with_its_families(name: str) -> None:
    entry = load_catalog().named("npm", name)
    assert entry is not None, name
    assert (entry.ecosystem, entry.name, set(entry.provides)) == ("npm", name, NEW_ENTRIES[name])


@pytest.mark.parametrize("name", sorted(NEW_ENTRIES))
def test_new_entry_is_one_exact_entry_with_a_source(name: str) -> None:
    raws = json.loads(CATALOG.read_text(encoding="utf-8"))["libraries"]
    found = [r for r in raws if r["ecosystem"] == "npm" and r["name"] == name]
    assert len(found) == 1, found
    assert not found[0].get("prefix"), found[0]
    source = found[0].get("source")
    assert isinstance(source, str) and source.strip(), found[0]


# --------------------------------------------------------------------------- D33 b vendored copy


def _copy_tree(*, manifest: bool) -> dict[str, str]:
    files = {APP: APP_CODE, COPY_FILE: COPY_CODE}
    if manifest:
        files[f"{COPY}/package.json"] = json.dumps({"name": "elliptic", "version": "6.5.7"})
    return files


def test_guard_a_copy_without_its_manifest_is_read(neutral_dir: Path) -> None:
    """Guard (passes today): the copy's own code is found when nothing says it is vendored."""
    inv, out = _scan(neutral_dir, _copy_tree(manifest=False))
    assert {(i.path, i.line, i.family) for i in inv.items} == {
        (APP, 1, "md5"), (COPY_FILE, 1, "sha-1")}
    assert "elliptic" not in _by_name(out.document)


def test_elliptic_subfolder_is_read_and_listed(neutral_dir: Path) -> None:
    """Owner, 2026-12-11: a subfolder whose manifest names `elliptic` is read as app code,
    and `elliptic` is listed once with the folder as its `vulture:vendored_path`."""
    inv, out = _scan(neutral_dir, _copy_tree(manifest=True))
    assert {(i.path, i.line, i.family) for i in inv.items} == {
        (APP, 1, "md5"), (COPY_FILE, 1, "sha-1")}
    assert [lib.purl for lib in inv.libraries].count(ELLIPTIC_PURL) == 1, inv.libraries
    assert _props(_by_name(out.document)["elliptic"]) == {
        VENDORED_PATH: COPY, CRYPTO_LIBRARY: "true"}


def test_an_0110_library_subfolder_is_read_and_listed(neutral_dir: Path) -> None:
    """The same for an 0110 entry (`node-forge`): its folder is read and the library listed."""
    inv, out = _scan(neutral_dir, {
        APP: APP_CODE, "web/lib/forge/package.json": json.dumps(
            {"name": "node-forge", "version": "1.3.1"}),
        "web/lib/forge/lib/md.js": COPY_CODE})
    assert {(i.path, i.line, i.family) for i in inv.items} == {
        (APP, 1, "md5"), ("web/lib/forge/lib/md.js", 1, "sha-1")}
    assert _props(_by_name(out.document)["node-forge"]) == {
        VENDORED_PATH: "web/lib/forge", CRYPTO_LIBRARY: "true"}


# --------------------------------------------------------------------------- §3.5 the mark


def test_catalogued_library_is_marked_and_another_is_not(neutral_dir: Path) -> None:
    _, out = _scan(neutral_dir, {
        "package.json": manifest({"jsonwebtoken": "9.0.2", "left-pad": "1.3.0"}),
        APP: APP_CODE,
    })
    found = _by_name(out.document)
    assert _props(found["jsonwebtoken"]) == {CRYPTO_LIBRARY: "true"}
    assert "properties" not in found["left-pad"], found["left-pad"]


def test_transitive_catalogued_library_is_marked(neutral_dir: Path) -> None:
    """A lock file's transitive copy of a new entry is crypto, so it carries the mark; a
    transitive library outside the catalog carries nothing."""
    packages = {"": {"name": "app", "dependencies": {"jsonwebtoken": "9.0.2"}},
                "node_modules/jsonwebtoken": {"version": "9.0.2"},
                "node_modules/elliptic": {"version": "6.5.7"},
                "node_modules/ms": {"version": "2.1.3"}}
    inv, out = _scan(neutral_dir, {
        "package.json": manifest({"jsonwebtoken": "9.0.2"}),
        "package-lock.json": json.dumps({"name": "app", "lockfileVersion": 3,
                                         "packages": packages}),
        APP: APP_CODE,
    })
    assert {(lib.name, lib.scope, lib.crypto) for lib in inv.libraries} == {
        ("jsonwebtoken", "direct", True), ("elliptic", "transitive", True),
        ("ms", "transitive", False)}
    found = _by_name(out.document)
    assert _props(found["elliptic"]) == {CRYPTO_LIBRARY: "true"}
    assert _props(found["jsonwebtoken"]) == {CRYPTO_LIBRARY: "true"}
    assert "properties" not in found["ms"], found["ms"]


# (crypto, vendored, expected properties; None: no `properties` key)
LIBRARY_CASES = [
    pytest.param(False, None, None, id="plain"),
    pytest.param(True, None, {CRYPTO_LIBRARY: "true"}, id="crypto"),
    pytest.param(False, "vendor/x", {VENDORED_PATH: "vendor/x"}, id="vendored"),
    pytest.param(True, "vendor/x", {VENDORED_PATH: "vendor/x", CRYPTO_LIBRARY: "true"},
                 id="crypto-vendored"),
]


@pytest.mark.parametrize(("crypto", "vendored", "expected"), LIBRARY_CASES)
def test_library_component_properties(
    crypto: bool, vendored: str | None, expected: dict[str, str] | None,
) -> None:
    lib = Library("npm", "x", "1.0.0", "pkg:npm/x@1.0.0", "package.json",
                  crypto=crypto, vendored=vendored)
    comp = cyclonedx._library(lib)
    assert (_props(comp) if "properties" in comp else None) == expected, comp
