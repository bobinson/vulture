"""0110 CycloneDX 1.6 document built by assemble() (design §5.11, F13, D8, D29).

Covers: top-level fields and metadata properties (`vulture:scope` full /
changed-files, `vulture:status`, `vulture:policy`, `vulture:incomplete_source`),
content-derived bom-refs, sorting and determinism, crypto asset properties,
`cryptoProperties` (algorithm / certificate / protocol), occurrences and owners,
`dependencies[].provides`, `compositions`, and the 8 MiB size budget with its three
drop steps in order. Every document is validated against the vendored schema with a
`referencing.Registry` that has no retrieve function.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import (
    clear_caches,
    is_generated_file,
    is_test_file,
    tree_files,
    walk_reaches,
)
from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

SCHEMAS = Path(__file__).resolve().parents[2] / "cbom_agent" / "data" / "schemas"
BOM_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CLASSES = {"cnsa2", "cnsa2_restricted", "hybrid_approved", "cnsa1_interim", "not_approved",
           "broken", "unknown", "not_covered"}
QUANTUM = {"shor_vulnerable", "pq", "symmetric"}
RSA_LINE = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"
RSA_HEAD = "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
MANIFEST_NAMES = {"package.json", "package-lock.json", "poetry.lock"}


# --------------------------------------------------------------------------- helpers


def _registry() -> Registry:
    pairs = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        pairs.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)))
    return Registry().with_resources(pairs)


REGISTRY = _registry()


def validate(doc: dict) -> None:
    validator = Draft7Validator(REGISTRY.contents(BOM_ID), registry=REGISTRY)
    errors = sorted(validator.iter_errors(doc), key=str)
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]


def write(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return root


def assert_neutral(root: Path, files: list[Path]) -> None:
    """D4 / §10: the walk reaches every written file; none but a manifest is classed
    as a test or generated file (root-relative)."""
    assert "tests" not in root.parts
    assert files
    listed = {Path(p).resolve() for p in files}
    for path in (p for p in root.rglob("*") if p.is_file()):
        rel_path = path.relative_to(root)
        assert walk_reaches(root, path), rel_path
        assert path.resolve() in listed, rel_path
        if rel_path.name not in MANIFEST_NAMES:
            assert not is_test_file(rel_path), rel_path
            assert not is_generated_file(rel_path), rel_path


def scan(root: Path, *, scope: str = "full", status: str = "complete"):
    clear_caches()
    files = sorted(tree_files(str(root)))
    assert_neutral(root, files)
    out = assemble(analyze(files, root, CbomConfig()), load_policy(), scope=scope, status=status)
    if out.document is not None:
        validate(out.document)
    return out


def meta_props(doc: dict) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for prop in doc["metadata"].get("properties", []):
        found.setdefault(prop["name"], []).append(prop.get("value"))
    return found


def props(component: dict) -> dict[str, str]:
    return {p["name"]: p.get("value") for p in component.get("properties", [])}


def assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def libraries(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "library"]


def occurrences(component: dict) -> list[dict]:
    return (component.get("evidence") or {}).get("occurrences") or []


def aggregates(doc: dict) -> set[str]:
    return {str(c.get("aggregate")) for c in doc.get("compositions", [])}


def incomplete(doc: dict) -> bool:
    return any(a.startswith("incomplete") for a in aggregates(doc))


def strip_volatile(doc: dict) -> str:
    clone = json.loads(json.dumps(doc))
    clone.pop("serialNumber", None)
    clone["metadata"].pop("timestamp", None)
    return json.dumps(clone)


def blob(out) -> str:
    return json.dumps({"findings": out.findings, "pqc_readiness": out.pqc_readiness,
                       "cbom_document": out.document})


def make_cert(key, *, ca: bool) -> bytes:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svc.example.invalid")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(9)
        .not_valid_before(start).not_valid_after(start + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def mixed_files(cert_pem: bytes) -> dict[str, str | bytes]:
    """A small repository with an algorithm, a certificate, a protocol and a library."""
    return {
        "poetry.lock": '[[package]]\nname = "cryptography"\nversion = "42.0.5"\n'
                       'optional = false\npython-versions = ">=3.7"\nfiles = []\n\n'
                       '[metadata]\nlock-version = "2.0"\npython-versions = "^3.12"\n'
                       'content-hash = "0"\n',
        "app/keys.py": RSA_HEAD + f"A = {RSA_LINE}\nB = {RSA_LINE}\n",
        "app/more.py": RSA_HEAD + f"C = {RSA_LINE}\n",
        "app/kem.go": 'package app\n\nimport "crypto/mlkem"\n\nfunc K() {\n\t_, _ = mlkem.GenerateKey1024()\n}\n',
        "pki/root.pem": cert_pem,
        "deploy/nginx.conf": "server {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve SecP384r1MLKEM1024;\n"
                             "    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n}\n",
        "CODEOWNERS": "/app/ @crypto-team @platform\n",
    }


@pytest.fixture
def mixed(neutral_dir, rsa_key) -> Path:
    return write(neutral_dir / "repo", mixed_files(make_cert(rsa_key, ca=True)))


# --------------------------------------------------------------------------- top level


def test_top_level_and_metadata(mixed):
    doc = scan(mixed).document
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        doc["serialNumber"])
    meta = doc["metadata"]
    assert "timestamp" in meta
    assert "component" in meta
    tools = json.dumps(meta["tools"]).lower()
    assert "vulture" in tools and "cbom" in tools
    mp = meta_props(doc)
    assert mp["vulture:scope"] == ["full"]
    assert mp["vulture:status"] == ["complete"]
    assert len(mp["vulture:policy"]) == 1 and "nsa-pp-26-4956-v1" in mp["vulture:policy"][0]
    assert "vulture:incomplete_source" not in mp


@pytest.mark.parametrize(("scope", "status"), [
    ("full", "complete"), ("changed-files", "complete"), ("full", "partial"), ("full", "failed"),
    ("changed-files", "failed"),
])
def test_scope_and_status_properties_and_compositions(mixed, scope, status):
    out = scan(mixed, scope=scope, status=status)
    mp = meta_props(out.document)
    assert mp["vulture:scope"] == [scope]
    assert mp["vulture:status"] == [status]
    expect_complete = scope == "full" and status == "complete"
    assert incomplete(out.document) is not expect_complete
    if expect_complete:
        assert aggregates(out.document) == {"complete"}


def test_serial_differs_and_everything_else_is_deterministic(mixed):
    first = scan(mixed).document
    second = scan(mixed).document
    assert first["serialNumber"] != second["serialNumber"]
    assert strip_volatile(first) == strip_volatile(second)


def test_bom_refs_are_content_derived_not_path_derived(neutral_dir, rsa_key):
    files = mixed_files(make_cert(rsa_key, ca=True))
    one = scan(write(neutral_dir / "one", files)).document
    two = scan(write(neutral_dir / "other" / "two", files)).document
    assert [c["bom-ref"] for c in one["components"]] == [c["bom-ref"] for c in two["components"]]


# --------------------------------------------------------------------------- components


def test_components_sorted_unique_and_refs_resolve(mixed):
    doc = scan(mixed).document
    comps = doc["components"]
    keys = [(c["type"], c["bom-ref"]) for c in comps]
    assert keys == sorted(keys)
    refs = [c["bom-ref"] for c in comps]
    assert len(refs) == len(set(refs))
    for dep in doc.get("dependencies", []):
        assert dep["ref"] in refs
        assert set(dep.get("provides") or []) <= set(refs)
        assert set(dep.get("dependsOn") or []) <= set(refs)


def test_library_is_purl_keyed_and_provides_the_rsa_asset(mixed):
    doc = scan(mixed).document
    libs = [c for c in libraries(doc) if c.get("purl", "").startswith("pkg:pypi/cryptography@42.0.5")]
    assert len(libs) == 1
    assert libs[0]["bom-ref"] == libs[0]["purl"]
    rsa_assets = [a for a in assets(doc) if any(o["location"] == "app/keys.py" for o in occurrences(a))]
    assert len(rsa_assets) == 1
    provided = [d for d in doc.get("dependencies", []) if d["ref"] == libs[0]["bom-ref"]]
    assert rsa_assets[0]["bom-ref"] in provided[0]["provides"]


def test_crypto_asset_bom_ref_shape_and_properties(mixed):
    doc = scan(mixed).document
    found = assets(doc)
    assert found
    for asset in found:
        assert asset["bom-ref"].startswith("crypto/")
        p = props(asset)
        assert p["vulture:pqc_class"] in CLASSES
        assert p["vulture:quantum"] in QUANTUM
        assert p.get("vulture:policy_row")
    rsa_asset = next(a for a in found if any(o["location"] == "app/keys.py" for o in occurrences(a)))
    assert rsa_asset["bom-ref"].endswith("/key_establishment")


def test_occurrences_repo_relative_sorted_one_asset_across_files(mixed):
    doc = scan(mixed).document
    rsa_asset = next(a for a in assets(doc) if any(o["location"] == "app/keys.py" for o in occurrences(a)))
    occ = occurrences(rsa_asset)
    assert [(o["location"], o["line"]) for o in occ] == [("app/keys.py", 3), ("app/keys.py", 4), ("app/more.py", 3)]
    for asset in assets(doc):
        pairs = [(o["location"], o.get("line", 0)) for o in occurrences(asset)]
        assert pairs == sorted(pairs)
        for loc, _ in pairs:
            assert not loc.startswith("/")
            assert str(mixed) not in loc


def test_owners_go_to_occurrence_additional_context(mixed):
    doc = scan(mixed).document
    rsa_asset = next(a for a in assets(doc) if any(o["location"] == "app/keys.py" for o in occurrences(a)))
    for occ in occurrences(rsa_asset):
        assert occ["additionalContext"].startswith("owners=")
        assert "@crypto-team" in occ["additionalContext"]
        assert "@platform" in occ["additionalContext"]
        assert "properties" not in occ  # a 1.6 occurrence has none


def test_every_owner_is_a_finding_reference(mixed):
    out = scan(mixed)
    rows = [f for f in out.findings if f["file_path"].endswith("app/keys.py")]
    assert rows
    for finding in rows:
        owners = sorted(r for r in finding["references"] if r.startswith("owner:"))
        assert owners == ["owner:@crypto-team", "owner:@platform"]


def test_algorithm_certificate_protocol_crypto_properties(mixed):
    doc = scan(mixed).document
    by_type: dict[str, list[dict]] = {}
    for asset in assets(doc):
        by_type.setdefault(asset["cryptoProperties"]["assetType"], []).append(asset)

    rsa_asset = next(a for a in by_type["algorithm"]
                     if any(o["location"] == "app/keys.py" for o in occurrences(a)))
    algo = rsa_asset["cryptoProperties"]["algorithmProperties"]
    assert "2048" in str(algo.get("parameterSetIdentifier"))
    assert algo["nistQuantumSecurityLevel"] == 0  # shor_vulnerable
    kem = next(a for a in by_type["algorithm"] if any(o["location"] == "app/kem.go" for o in occurrences(a)))
    assert kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] > 0

    cert = by_type["certificate"][0]
    cp = cert["cryptoProperties"]["certificateProperties"]
    assert cp["notValidBefore"].startswith("2026-01-01")
    assert cp["notValidAfter"].startswith("2026-01-31")

    proto = by_type["protocol"][0]
    pp = proto["cryptoProperties"]["protocolProperties"]
    assert pp["type"] == "tls"
    assert "1.3" in str(pp.get("version"))
    assert any(s.get("name") == "TLS_AES_256_GCM_SHA384" for s in pp.get("cipherSuites", []))


def test_cipher_mode_recorded_on_asset(neutral_dir):
    root = write(neutral_dir / "repo", {"src/C.java": (
        "class C {\n    Object m() throws Exception {\n"
        '        return javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");\n    }\n}\n')})
    out = scan(root)
    asset = next(a for a in assets(out.document) if any(o["location"] == "src/C.java" for o in occurrences(a)))
    assert asset["cryptoProperties"]["algorithmProperties"]["mode"] == "ecb"
    assert out.findings == []


def test_md5_primitive_is_hash(neutral_dir):
    root = write(neutral_dir / "repo", {"app/h.py": "import hashlib\n\nD = hashlib.md5(b'x')\n"})
    asset = assets(scan(root).document)[0]
    assert asset["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    assert props(asset)["vulture:pqc_class"] == "broken"


# --------------------------------------------------------------------------- incomplete sources


def test_one_incomplete_source_property_per_file(neutral_dir):
    root = write(neutral_dir / "repo", {
        "svc-a/package-lock.json": "{ broken",
        "svc-b/package-lock.json": "{ broken",
        "app/keys.py": RSA_HEAD + f"K = {RSA_LINE}\n",
    })
    out = scan(root)
    values = meta_props(out.document)["vulture:incomplete_source"]
    assert len(values) == 2
    assert any("svc-a/package-lock.json" in v for v in values)
    assert any("svc-b/package-lock.json" in v for v in values)
    assert incomplete(out.document)
    assert out.pqc_readiness["status"] == "complete"  # a bad lock file is not a failed run (F6)


# --------------------------------------------------------------------------- size budget (F13)


LIBS = 20000  # x ~690 bytes minimum per library component: > 1.5x the 8 MiB budget


def _long_name(n: int) -> str:
    return f"pkg-{n:05d}-" + "x" * 190


def _min_library_bytes(count: int) -> int:
    """A lower bound on the encoded library components: bom-ref == purl, name, purl."""
    total = 0
    for n in range(count):
        purl = f"pkg:npm/{_long_name(n)}@1.0.0"
        total += len(json.dumps({"type": "library", "bom-ref": purl, "name": _long_name(n),
                                 "purl": purl}, separators=(",", ":")))
    return total


def _rsa_lines(count: int) -> str:
    return RSA_HEAD + "".join(f"K{i} = {RSA_LINE}\n" for i in range(count))


def _assert_findings_intact(out, count: int) -> None:
    rsa_rows = [f for f in out.findings if f["check_id"] == "cbom.key_establishment.rsa"]
    assert sorted(f["line_start"] for f in rsa_rows) == list(range(3, 3 + count))


def test_budget_constant_is_half_the_frame_ceiling():
    assert MAX_RESULT_FRAME_BYTES == 8 * 1024 * 1024


def test_budget_step2_drops_non_crypto_transitive_libraries(neutral_dir):
    """Steps run in order: occurrences are trimmed first, then transitive non-crypto
    libraries go; direct and crypto libraries stay, and the document is kept."""
    count = LIBS
    assert _min_library_bytes(count) >= 1.5 * MAX_RESULT_FRAME_BYTES
    packages = {"": {"name": "big", "version": "1.0.0", "dependencies": {"node-forge": "1.3.1"}},
                "node_modules/node-forge": {"version": "1.3.1"},
                "node_modules/jsonwebtoken": {"version": "9.0.2"}}
    for n in range(count):
        packages[f"node_modules/{_long_name(n)}"] = {"version": "1.0.0"}
    root = write(neutral_dir / "repo", {
        "package.json": json.dumps({"name": "big", "dependencies": {"node-forge": "1.3.1"}}),
        "package-lock.json": json.dumps({"name": "big", "lockfileVersion": 3, "packages": packages}),
        "app/keys.py": _rsa_lines(30),
    })
    out = scan(root)
    assert len(blob(out)) <= MAX_RESULT_FRAME_BYTES
    _assert_findings_intact(out, 30)
    doc = out.document
    assert doc is not None
    assert out.pqc_readiness["document"] == "included"
    names = {c.get("name") for c in libraries(doc)}
    assert "node-forge" in names and "jsonwebtoken" in names
    assert not any(str(n).startswith("pkg-") for n in names)
    assert all(len(occurrences(a)) <= 20 for a in assets(doc))
    assert incomplete(doc)


def test_budget_step3_drops_the_document_keeps_findings(neutral_dir):
    count = LIBS
    assert _min_library_bytes(count) >= 1.5 * MAX_RESULT_FRAME_BYTES
    deps = {_long_name(n): "1.0.0" for n in range(count)}
    root = write(neutral_dir / "repo", {
        "package.json": json.dumps({"name": "big", "dependencies": deps}),
        "app/keys.py": _rsa_lines(30),
    })
    out = scan(root)
    assert len(blob(out)) <= MAX_RESULT_FRAME_BYTES
    _assert_findings_intact(out, 30)
    assert out.document is None
    assert out.pqc_readiness["document"] == "dropped_for_size"
    assert out.pqc_readiness["in_scope_total"] == 1
    assert out.score == 0


def test_under_budget_nothing_is_trimmed(neutral_dir):
    root = write(neutral_dir / "repo", {"app/keys.py": _rsa_lines(25)})
    out = scan(root)
    asset = next(a for a in assets(out.document) if any(o["location"] == "app/keys.py" for o in occurrences(a)))
    assert len(occurrences(asset)) == 25
    assert aggregates(out.document) == {"complete"}
