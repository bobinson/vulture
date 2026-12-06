"""0110 D-B (RED): `dependencies[].provides` names the library that really provides a use (§5.11).

Found by running `vulture check --types cbom` on this repository: an item was linked to the
lowest-purl catalog library of its (ecosystem, family) whenever one was in the inventory, so
Python's `hashlib.sha256` / `hashlib.md5` were attributed to `pkg:pypi/cryptography`.

The fix this file pins: a pattern row declares who provides what it matches, in an optional
row field `provider`:
- a catalog library name (`cryptography`, `pycryptodome`, `node-forge`, ...): the item is
  linked only when that library is in the inventory;
- `stdlib`: a language built-in (Python `hashlib` / `hmac` / `ssl`, Go `crypto/*`, Node
  `crypto`): never linked;
- `jca`: a Java JCA call (`Cipher.getInstance`, `KeyPairGenerator`, `Signature.getInstance`,
  `MessageDigest.getInstance`): linked to a catalog JCA provider in the inventory (bcprov), as
  the frozen E2E #3 expects.
The loader refuses any other value.
"""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core import detect
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.catalog import load_catalog
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

DATA = Path(__file__).resolve().parents[2] / "cbom_agent" / "data"
PROVIDER_WORDS = frozenset({"stdlib", "jca"})

# --------------------------------------------------------------------------- inventories

POETRY_CRYPTOGRAPHY = (
    '[[package]]\nname = "cryptography"\nversion = "42.0.5"\noptional = false\n'
    'python-versions = ">=3.7"\nfiles = []\n\n'
    '[metadata]\nlock-version = "2.0"\npython-versions = "^3.12"\ncontent-hash = "0"\n'
)
POETRY_PYCRYPTODOME = (
    '[[package]]\nname = "pycryptodome"\nversion = "3.20.0"\noptional = false\n'
    'python-versions = ">=2.7"\nfiles = []\n\n'
    '[metadata]\nlock-version = "2.0"\npython-versions = "^3.12"\ncontent-hash = "0"\n'
)
POETRY_BOTH = (
    '[[package]]\nname = "cryptography"\nversion = "42.0.5"\noptional = false\n'
    'python-versions = ">=3.7"\nfiles = []\n\n'
    '[[package]]\nname = "pycryptodome"\nversion = "3.20.0"\noptional = false\n'
    'python-versions = ">=2.7"\nfiles = []\n\n'
    '[metadata]\nlock-version = "2.0"\npython-versions = "^3.12"\ncontent-hash = "0"\n'
)
NPM_FORGE = json.dumps({
    "name": "app", "lockfileVersion": 3,
    "packages": {"": {"name": "app"}, "node_modules/node-forge": {"version": "1.3.1"}},
})
GO_MOD_XCRYPTO = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.21.0\n"

CRYPTOGRAPHY = "pkg:pypi/cryptography@42.0.5"
PYCRYPTODOME = "pkg:pypi/pycryptodome@3.20.0"
FORGE = "pkg:npm/node-forge@1.3.1"
XCRYPTO = "pkg:golang/golang.org/x/crypto@v0.21.0"
BCPROV = "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"

# --------------------------------------------------------------------------- helpers


def _write(root: Path, files: Mapping[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _write_bcprov_jar(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        jar.writestr(
            "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties",
            "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78\n",
        )
        jar.writestr("org/bouncycastle/Placeholder.class", b"\xca\xfe\xba\xbe")


def _repo(neutral_dir: Path, files: Mapping[str, str]) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return _write(root, files)


def _document(root: Path) -> dict:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    doc = assemble(inv, load_policy(), scope="full", status="complete").document
    assert doc is not None
    return doc


def _assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def _asset_in(doc: dict, rel: str, family: str) -> dict:
    """The one asset of `family` (bom-ref `crypto/<family>/...`) with an occurrence in `rel`."""
    found = [a for a in _assets(doc)
             if a["bom-ref"].lower().startswith(f"crypto/{family}/")
             and any(o["location"] == rel for o in (a.get("evidence") or {}).get("occurrences", []))]
    assert len(found) == 1, [a["bom-ref"] for a in _assets(doc)]
    return found[0]


def _library_ref(doc: dict, purl_prefix: str) -> str:
    refs = [c["bom-ref"] for c in doc.get("components", [])
            if c.get("type") == "library" and str(c.get("purl", "")).startswith(purl_prefix)]
    assert len(refs) == 1, [c.get("purl") for c in doc.get("components", [])]
    return refs[0]


def _provides(doc: dict, ref: str) -> set[str]:
    return {p for d in doc.get("dependencies", []) if d.get("ref") == ref
            for p in d.get("provides", [])}


def _provided_anywhere(doc: dict) -> set[str]:
    return {p for d in doc.get("dependencies", []) for p in d.get("provides", [])}


def _props(component: dict) -> dict[str, Any]:
    return {p.get("name"): p.get("value") for p in component.get("properties", [])}


def _assert_unlinked(doc: dict, asset: dict) -> None:
    assert asset["bom-ref"] not in _provided_anywhere(doc), doc.get("dependencies")
    assert _props(asset).get("vulture:provided_by") != "heuristic"


# --------------------------------------------------------------------------- Python


def test_python_stdlib_hashes_are_not_attributed_to_cryptography(neutral_dir: Path) -> None:
    root = _repo(neutral_dir, {
        "poetry.lock": POETRY_CRYPTOGRAPHY,
        "app/digest.py": "import hashlib\n"
                         "a = hashlib.sha256(data).hexdigest()\n"
                         "b = hashlib.md5(data).hexdigest()\n",
        "app/keys.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                       "key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n",
    })
    doc = _document(root)
    _assert_unlinked(doc, _asset_in(doc, "app/digest.py", "sha-256"))
    _assert_unlinked(doc, _asset_in(doc, "app/digest.py", "md5"))
    # Control: the cryptography API in the same repo is still linked.
    rsa_ref = _asset_in(doc, "app/keys.py", "rsa")["bom-ref"]
    assert _provides(doc, _library_ref(doc, CRYPTOGRAPHY)) == {rsa_ref}


def test_cryptography_api_is_linked_to_cryptography(neutral_dir: Path) -> None:
    """Guard (passes today): `rsa.generate_private_key` declares provider `cryptography`."""
    root = _repo(neutral_dir, {
        "poetry.lock": POETRY_CRYPTOGRAPHY,
        "app/keys.py": "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    })
    doc = _document(root)
    rsa_ref = _asset_in(doc, "app/keys.py", "rsa")["bom-ref"]
    assert rsa_ref in _provides(doc, _library_ref(doc, CRYPTOGRAPHY))


def test_pycryptodome_api_is_linked_to_pycryptodome_not_cryptography(neutral_dir: Path) -> None:
    # [V] `RSA.generate(` is the PyCryptodome API: its row's provider is `pycryptodome`.
    root = _repo(neutral_dir, {
        "poetry.lock": POETRY_BOTH,
        "app/legacy.py": "key = RSA.generate(3072)\n",
    })
    doc = _document(root)
    rsa_ref = _asset_in(doc, "app/legacy.py", "rsa")["bom-ref"]
    assert rsa_ref in _provides(doc, _library_ref(doc, PYCRYPTODOME))
    assert rsa_ref not in _provides(doc, _library_ref(doc, CRYPTOGRAPHY))


def test_cryptography_api_is_not_linked_to_another_library(neutral_dir: Path) -> None:
    """Only pycryptodome is installed: the pyca call is not attributed to it."""
    root = _repo(neutral_dir, {
        "poetry.lock": POETRY_PYCRYPTODOME,
        "app/keys.py": "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    })
    doc = _document(root)
    _assert_unlinked(doc, _asset_in(doc, "app/keys.py", "rsa"))


# --------------------------------------------------------------------------- Go


def test_go_stdlib_crypto_is_not_attributed_to_x_crypto(neutral_dir: Path) -> None:
    root = _repo(neutral_dir, {
        "go.mod": GO_MOD_XCRYPTO,
        "cmd/keys.go": (
            "package cmd\n\n"
            'import (\n\t"crypto/ecdsa"\n\t"crypto/ed25519"\n\t"crypto/elliptic"\n'
            '\t"crypto/rand"\n\t"crypto/sha256"\n)\n\n'
            "func K() {\n"
            "\tpriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"
            "\tpub, edpriv, _ := ed25519.GenerateKey(rand.Reader)\n"
            "\tsum := sha256.Sum256(msg)\n"
            "}\n"
        ),
    })
    doc = _document(root)
    _library_ref(doc, XCRYPTO)
    for family in ("ecdsa", "eddsa", "sha-256"):
        _assert_unlinked(doc, _asset_in(doc, "cmd/keys.go", family))


# --------------------------------------------------------------------------- Node


def test_node_builtin_crypto_is_not_attributed_to_node_forge(neutral_dir: Path) -> None:
    root = _repo(neutral_dir, {
        "package-lock.json": NPM_FORGE,
        "src/hash.js": "const crypto = require('crypto');\n"
                       "const h = crypto.createHash('md5');\n",
    })
    doc = _document(root)
    _library_ref(doc, FORGE)
    _assert_unlinked(doc, _asset_in(doc, "src/hash.js", "md5"))


@pytest.mark.parametrize(("code", "family"), [
    ("const md = forge.md.md5.create();", "md5"),
    ("const md = forge.md.sha256.create();", "sha-256"),
], ids=["md5", "sha256"])
def test_node_forge_api_is_linked_to_node_forge(neutral_dir: Path, code: str, family: str) -> None:
    root = _repo(neutral_dir, {
        "package-lock.json": NPM_FORGE,
        "src/hash.js": "const forge = require('node-forge');\n" + code + "\n",
    })
    doc = _document(root)
    ref = _asset_in(doc, "src/hash.js", family)["bom-ref"]
    assert ref in _provides(doc, _library_ref(doc, FORGE))


# --------------------------------------------------------------------------- Java (jca)


@pytest.mark.parametrize(("code", "family"), [
    ('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "aes"),
    ('MessageDigest d = MessageDigest.getInstance("SHA-256");', "sha-256"),
], ids=["cipher", "digest"])
def test_java_jca_call_is_linked_to_the_jca_provider(
    neutral_dir: Path, code: str, family: str,
) -> None:
    """Guard (passes today; frozen E2E #3): a JCA call links to bcprov when it is present."""
    root = _repo(neutral_dir, {
        "src/main/java/app/Crypt.java": "package app;\n\nclass Crypt {\n  void f() {\n    "
                                        + code + "\n  }\n}\n",
    })
    _write_bcprov_jar(root / "lib" / "bcprov.jar")
    doc = _document(root)
    ref = _asset_in(doc, "src/main/java/app/Crypt.java", family)["bom-ref"]
    assert ref in _provides(doc, _library_ref(doc, BCPROV))


# --------------------------------------------------------------------------- the loader


def _raw(**changes: Any) -> dict[str, Any]:
    raw = {"id": "t", "kind": "algorithm", "family": "rsa", "languages": ["python"],
           "anchors": ["x"], "regex": r"x(?P<bits>\d{1,5})", "ignore_case": False,
           "captures": {"key_size": "bits"}}
    return {**raw, **changes}


@pytest.mark.parametrize("provider", ["nope", "openssl-ish", ""])
def test_loader_refuses_an_unknown_provider(provider: str) -> None:
    with pytest.raises(detect.PatternError):
        detect._row(_raw(provider=provider))


@pytest.mark.parametrize(("provider", "language"), [
    ("stdlib", "python"), ("jca", "java"), ("cryptography", "python"),
    ("node-forge", "javascript"), ("golang.org/x/crypto", "go"),
])
def test_loader_accepts_a_known_provider(provider: str, language: str) -> None:
    # Each provider on a row of its own ecosystem, so a loader that also checks the
    # provider against the row's languages is not refused by this guard.
    detect._row(_raw(provider=provider, languages=[language]))


def _catalog_names() -> set[str]:
    """Catalog names as the catalog file spells them, and as the loaded catalog keys them."""
    catalog = load_catalog()
    exact = {name for _, name in catalog.exact}
    stems = {stem for stems in catalog.prefixes.values() for stem, _ in stems}
    raw = json.loads((DATA / "crypto_libraries.json").read_text(encoding="utf-8"))
    return exact | stems | {lib["name"] for lib in raw["libraries"]}


def test_every_declared_provider_in_the_shipped_tables_is_known() -> None:
    names = _catalog_names() | PROVIDER_WORDS
    rows = [row for table in ("algorithm_patterns.json", "tls_patterns.json")
            for row in json.loads((DATA / table).read_text(encoding="utf-8"))["rows"]]
    declared = {row["id"]: row["provider"] for row in rows if "provider" in row}
    assert declared, "no pattern row declares a provider"
    assert {rid: p for rid, p in declared.items() if p not in names} == {}
