"""0110 S2 (RED): the bundled crypto-library catalog (design §5.4) and how it is used.

- The data file `cbom_agent/data/crypto_libraries.json`: each entry has `ecosystem`,
  `name` (exact or prefix), `provides` (algorithm families) and, optionally,
  `pqc_capable_since`. The top-level layout and the prefix notation are the builder's,
  so entries are found by walking the JSON for objects carrying those three keys, and a
  prefix entry is any whose name ends in `*` or that marks itself as a prefix.
- "A library alone never produces a finding (presence is not use)."
- §5.11: the library's dependency entry lists, in `provides`, the asset bom-refs it most
  likely provides (same ecosystem + catalog `provides`), and such an asset carries
  `vulture:provided_by=heuristic` when the link was guessed.
"""

import json
from pathlib import Path

import pytest

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.model import Inventory
from shared.tools.file_scanner import tree_files

CATALOG = Path(__file__).resolve().parents[2] / "cbom_agent" / "data" / "crypto_libraries.json"

# Ecosystem spellings are the builder's; each purl type accepts its usual names.
ECOSYSTEM_NAMES = {
    "pypi": {"pypi", "python", "pip"},
    "npm": {"npm", "node", "nodejs", "javascript"},
    "maven": {"maven", "java", "gradle"},
    "golang": {"go", "golang"},
    "cargo": {"cargo", "crates", "crates.io", "rust"},
    "composer": {"composer", "packagist", "php"},
    "nuget": {"nuget", "dotnet", ".net"},
    "gem": {"gem", "gems", "rubygems", "ruby"},
}

# The §5.4 starter set, as concrete package names a lock file would carry.
STARTER_SET = [
    ("pypi", "cryptography"), ("pypi", "pycryptodome"), ("pypi", "pycryptodomex"),
    ("pypi", "pyopenssl"), ("pypi", "pynacl"), ("pypi", "liboqs-python"),
    ("npm", "node-forge"), ("npm", "jose"), ("npm", "jsonwebtoken"), ("npm", "crypto-js"),
    ("npm", "tweetnacl"), ("npm", "@noble/curves"), ("npm", "@noble/hashes"),
    ("maven", "org.bouncycastle:bcprov-jdk18on"), ("maven", "org.bouncycastle:bcpkix-jdk18on"),
    ("maven", "com.nimbusds:nimbus-jose-jwt"), ("maven", "io.jsonwebtoken:jjwt-api"),
    ("golang", "golang.org/x/crypto"), ("golang", "github.com/cloudflare/circl"),
    ("cargo", "ring"), ("cargo", "rustls"), ("cargo", "openssl"), ("cargo", "aws-lc-rs"),
    ("cargo", "pqcrypto-kyber"),
    ("composer", "phpseclib/phpseclib"), ("composer", "paragonie/halite"),
    ("nuget", "BouncyCastle.Cryptography"), ("nuget", "System.Security.Cryptography.Pkcs"),
    ("gem", "openssl"), ("gem", "rbnacl"),
]

# Names a prefix entry must cover (`@noble/*`, `org.bouncycastle:*`, `pqcrypto*`, ...).
PREFIX_COVERED = [
    ("npm", "@noble/ciphers"), ("maven", "org.bouncycastle:bcutil-jdk18on"),
    ("maven", "io.jsonwebtoken:jjwt-impl"), ("cargo", "pqcrypto-dilithium"),
    ("composer", "paragonie/sodium_compat"),
    ("nuget", "System.Security.Cryptography.Algorithms"),
]


# ---------------------------------------------------------------- helpers


def _entries() -> list[dict]:
    found: list[dict] = []
    stack: list[object] = [json.loads(CATALOG.read_text(encoding="utf-8"))]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if {"ecosystem", "name", "provides"} <= node.keys():
                found.append(node)
                continue
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _is_prefix(entry: dict) -> bool:
    marks = {str(v).lower() for k, v in entry.items() if k not in ("name", "provides")}
    return str(entry["name"]).endswith("*") or "prefix" in marks or entry.get("prefix") is True


def _covers(entry: dict, kind: str, name: str) -> bool:
    if str(entry["ecosystem"]).lower() not in ECOSYSTEM_NAMES[kind]:
        return False
    listed = str(entry["name"]).lower()
    if listed == name.lower():
        return True
    stem = listed.rstrip("*")
    return _is_prefix(entry) and len(stem) >= 3 and name.lower().startswith(stem)


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, body in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body, encoding="utf-8")


def _scan(neutral_dir: Path, files: dict[str, str]) -> Inventory:
    root = neutral_dir / "repo"
    root.mkdir()
    _write(root, files)
    return analyze(list(tree_files(root)), root, CbomConfig())


def _assemble(inv: Inventory):
    """S3's `assemble`, imported here so the §5.4 data-file tests collect without it."""
    from cbom_agent.core.assemble import assemble
    from cbom_agent.core.policy import load_policy

    return assemble(inv, load_policy(), scope="full", status="complete")


def _props(component: dict) -> dict[str, str]:
    return {p.get("name"): p.get("value") for p in component.get("properties", [])}


def _library_ref(doc: dict, purl_prefix: str) -> str:
    refs = [c["bom-ref"] for c in doc["components"]
            if c.get("type") == "library" and str(c.get("purl", "")).startswith(purl_prefix)]
    assert len(refs) == 1, [c.get("purl") for c in doc["components"]]
    return refs[0]


def _provides(doc: dict, ref: str) -> set[str]:
    return {p for d in doc.get("dependencies", []) if d.get("ref") == ref
            for p in d.get("provides", [])}


def _rsa_assets(doc: dict) -> list[dict]:
    return [c for c in doc["components"]
            if c.get("type") == "cryptographic-asset" and "rsa" in c["bom-ref"].lower()]


# ---------------------------------------------------------------- the data file


def test_catalog_entries_have_the_design_fields():
    entries = _entries()
    assert len(entries) >= 25
    for entry in entries:
        assert isinstance(entry["ecosystem"], str) and entry["ecosystem"], entry
        assert isinstance(entry["name"], str) and entry["name"], entry
        provides = entry["provides"]
        assert isinstance(provides, list) and provides, entry
        assert all(isinstance(p, str) and p for p in provides), entry


_NOT_A_RELEASE = {"no", "none", "false", "n/a", "unknown", "null", ""}


def test_pqc_capable_since_is_absent_or_a_cited_release():
    """§5.4: only from a cited release note, else left out (unknown, not "no").

    The value's shape (a version string, or a version plus its citation) is the
    builder's; a negative or empty placeholder is what the design forbids.
    """
    for entry in _entries():
        if "pqc_capable_since" in entry:
            value = entry["pqc_capable_since"]
            assert value, entry
            leaves = value.values() if isinstance(value, dict) else [value]
            assert all(str(v).strip().lower() not in _NOT_A_RELEASE for v in leaves), entry


def test_catalog_keys_are_unique():
    """One entry per (ecosystem, name): a lookup cannot depend on file order (D28)."""
    keys = [(str(e["ecosystem"]).lower(), str(e["name"]).lower()) for e in _entries()]
    assert len(keys) == len(set(keys))


def test_every_ecosystem_of_section_5_3_has_catalog_entries():
    entries = _entries()
    for kind, names in ECOSYSTEM_NAMES.items():
        assert any(str(e["ecosystem"]).lower() in names for e in entries), kind


@pytest.mark.parametrize(("kind", "name"), STARTER_SET, ids=[f"{k}:{n}" for k, n in STARTER_SET])
def test_starter_set_is_in_the_catalog(kind, name):
    assert any(_covers(e, kind, name) for e in _entries()), (kind, name)


@pytest.mark.parametrize(("kind", "name"), PREFIX_COVERED, ids=[f"{k}:{n}" for k, n in PREFIX_COVERED])
def test_prefix_entries_cover_their_family(kind, name):
    assert any(_covers(e, kind, name) for e in _entries()), (kind, name)


def test_same_name_in_two_ecosystems_stays_apart():
    """`openssl` is both a crate and a gem: two entries, neither standing in for the other."""
    entries = _entries()
    crate = [e for e in entries if _covers(e, "cargo", "openssl")]
    gem = [e for e in entries if _covers(e, "gem", "openssl")]
    assert crate and gem
    assert not any(e is g for e in crate for g in gem)


def test_exact_entry_does_not_match_a_longer_name():
    """`jose` (exact) is not `jose-extra`; only a prefix entry widens a match."""
    assert not any(_covers(e, "npm", "jose-extra-not-a-crypto-lib") for e in _entries())


# ---------------------------------------------------------------- presence is not use

LOCKS_ONLY = {
    "poetry.lock": (
        '[[package]]\nname = "cryptography"\nversion = "42.0.5"\noptional = false\n'
        'python-versions = ">=3.7"\nfiles = []\n\n'
        '[[package]]\nname = "liboqs-python"\nversion = "0.10.0"\noptional = false\n'
        'python-versions = ">=3.8"\nfiles = []\n'
    ),
    "package-lock.json": json.dumps({
        "name": "app", "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, "node_modules/node-forge": {"version": "1.3.1"},
                     "node_modules/jsonwebtoken": {"version": "9.0.2"}},
    }),
    "Cargo.lock": (
        'version = 3\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    ),
    "gradle.lockfile": "org.bouncycastle:bcprov-jdk18on:1.77=runtimeClasspath\n",
    "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rbnacl (7.1.1)\n\n",
    "go.sum": "golang.org/x/crypto v0.21.0 h1:abc=\n",
}


def test_libraries_alone_raise_no_finding(neutral_dir):
    inv = _scan(neutral_dir, LOCKS_ONLY)
    assert len(inv.libraries) >= 7, [lib.purl for lib in inv.libraries]
    assert not inv.items
    out = _assemble(inv)
    assert out.findings == []
    assert out.pqc_readiness["in_scope_total"] == 0
    assert out.pqc_readiness["libraries"] >= 7
    assert out.score == 100


def test_libraries_are_document_components_with_their_purl(neutral_dir):
    out = _assemble(_scan(neutral_dir, LOCKS_ONLY))
    assert out.document is not None
    _library_ref(out.document, "pkg:pypi/cryptography@42.0.5")
    _library_ref(out.document, "pkg:cargo/ring@0.17.8")
    _library_ref(out.document, "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77")


# ---------------------------------------------------------------- provides links (§5.11)

RSA_PY = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


def test_catalog_library_provides_the_asset_of_its_own_ecosystem(neutral_dir):
    inv = _scan(neutral_dir, {
        "poetry.lock": LOCKS_ONLY["poetry.lock"],
        "package-lock.json": LOCKS_ONLY["package-lock.json"],
        "app/keys.py": RSA_PY,
    })
    doc = _assemble(inv).document
    assert doc is not None
    assets = _rsa_assets(doc)
    assert len(assets) == 1, [c["bom-ref"] for c in doc["components"]]
    rsa_ref = assets[0]["bom-ref"]
    assert rsa_ref in _provides(doc, _library_ref(doc, "pkg:pypi/cryptography@"))
    # §5.11: `heuristic` marks a guessed link. Whether a link backed by the file's own
    # import counts as guessed is the builder's call, so only a wrong value is refused.
    assert _props(assets[0]).get("vulture:provided_by") in (None, "heuristic")
    # node-forge provides RSA too, but it is npm and the code is Python.
    assert rsa_ref not in _provides(doc, _library_ref(doc, "pkg:npm/node-forge@"))


def test_library_not_providing_the_family_gets_no_link(neutral_dir):
    """pynacl (NaCl: X25519, Ed25519) does not provide an RSA asset found in Python code."""
    inv = _scan(neutral_dir, {
        "poetry.lock": (
            '[[package]]\nname = "pynacl"\nversion = "1.5.0"\noptional = false\n'
            'python-versions = ">=3.6"\nfiles = []\n'
        ),
        "app/keys.py": RSA_PY,
    })
    doc = _assemble(inv).document
    assert doc is not None
    assets = _rsa_assets(doc)
    assert len(assets) == 1, [c["bom-ref"] for c in doc["components"]]
    assert assets[0]["bom-ref"] not in _provides(doc, _library_ref(doc, "pkg:pypi/pynacl@"))
    assert _props(assets[0]).get("vulture:provided_by") != "heuristic"
