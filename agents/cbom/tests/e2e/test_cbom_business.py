"""0110 CBOM E2E business tests (design §10.1, cases 1-19 and 21-25; 20 is Go).

Each test copies a fixture repository into a neutral temp dir (D4), lists it with
the walker exactly as a whole-repository `check` does (`tree_files`, D29), runs
`analyze()` then `assemble()` and checks the findings, `pqc_readiness`, the score
and the CycloneDX 1.6 document. Every document is validated against the vendored
schema through a `referencing.Registry` that never retrieves anything (§5.11).

Design: §5.9.8 (which items raise findings), §5.9.9 (finding shape), §5.10
(readiness), §5.11 (document), §10.1. Decisions: D4, D8, D10-D13, D16, D20, D25,
D29.
"""

from __future__ import annotations

import json
import re
import socket
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, rsa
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
MANIFEST_NAMES = {"package.json", "package-lock.json", "poetry.lock"}
NSA = "nsa:pp-26-4956:"
NOT_APPROVED_UNSCOPED = re.compile(r"not approved(?!\s+in\s+CNSA\s+2\.0\s+or\s+CNSA\s+1\.0)",
                                   re.IGNORECASE)
FOOTNOTE_3 = "2K may be required for legacy support in certain instances."
ACTION_3 = "base size for roots"  # "Verify the use of RSA 3K ... or P-384 as the base size for roots"


# --------------------------------------------------------------------------- helpers


def _registry() -> Registry:
    pairs = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        pairs.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)))
    return Registry().with_resources(pairs)


REGISTRY = _registry()
BOM_SCHEMA = REGISTRY.contents(BOM_ID)


def validate(doc: dict) -> None:
    """Validate against CycloneDX 1.6 offline; an unresolved $ref raises, never fetches."""
    errors = sorted(Draft7Validator(BOM_SCHEMA, registry=REGISTRY).iter_errors(doc), key=str)
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]


def assert_neutral(root: Path, files: list[Path], unreached: tuple[str, ...] = ()) -> None:
    """D4 / §10: a non-empty neutral copy; the walk reaches every copied file (except
    the root-relative prefixes a test excludes on purpose), and every file other than a
    manifest classifies as plain source (root-relative)."""
    assert "tests" not in root.parts
    assert files, "the walker listed nothing"
    listed = {Path(p).resolve() for p in files}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel.startswith(unreached):
            continue
        assert walk_reaches(root, path), rel
        assert path.resolve() in listed, rel
    for path in files:
        rel = Path(path).resolve().relative_to(root.resolve())
        if rel.name in MANIFEST_NAMES:
            continue
        assert not is_test_file(rel), rel
        assert not is_generated_file(rel), rel


def scan(root: Path, *, scope: str = "full", status: str = "complete",
         unreached: tuple[str, ...] = ()):
    """The whole-repository path: walker listing -> analyze -> assemble."""
    clear_caches()
    files = sorted(tree_files(str(root)))
    assert_neutral(root, files, unreached)
    inv = analyze(files, root, CbomConfig())
    out = assemble(inv, load_policy(), scope=scope, status=status)
    if out.document is not None:
        validate(out.document)
    for finding in out.findings:
        _assert_scoped_wording(finding)
    return out


def _assert_scoped_wording(finding: dict) -> None:
    """§5.9.1: never a bare 'not approved'."""
    for key in ("description", "recommendation"):
        text = finding.get(key) or ""
        assert not NOT_APPROVED_UNSCOPED.search(text), (key, text)


def rel(root: Path, file_path: str) -> str:
    path = Path(file_path)
    if path.is_absolute():
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def props(component: dict) -> dict[str, str]:
    return {p["name"]: p.get("value") for p in component.get("properties", [])}


def assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def libraries(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "library"]


def occurrences(component: dict) -> list[dict]:
    return (component.get("evidence") or {}).get("occurrences") or []


def asset_at(doc: dict, location: str, line: int | None = None) -> dict:
    found = [
        a for a in assets(doc)
        if any(o.get("location") == location and (line is None or o.get("line") == line)
               for o in occurrences(a))
    ]
    assert len(found) == 1, (location, line, [a.get("bom-ref") for a in assets(doc)])
    return found[0]


def asset_of_type(doc: dict, asset_type: str) -> list[dict]:
    return [a for a in assets(doc) if a["cryptoProperties"]["assetType"] == asset_type]


def provides(doc: dict, lib_ref: str) -> list[str]:
    for dep in doc.get("dependencies", []):
        if dep.get("ref") == lib_ref:
            return list(dep.get("provides") or [])
    return []


def incomplete(doc: dict) -> bool:
    return any(str(c.get("aggregate", "")).startswith("incomplete")
               for c in doc.get("compositions", []))


def cbom_ref(finding: dict) -> str:
    refs = [r for r in finding.get("references", []) if r.startswith("cbom:")]
    assert len(refs) == 1, finding.get("references")
    return refs[0][len("cbom:"):]


def owner_refs(finding: dict) -> list[str]:
    return [r for r in finding.get("references", []) if r.startswith("owner:")]


def text_of(finding: dict) -> str:
    """The finding's prose (description + recommendation), whitespace collapsed."""
    return " ".join(f"{finding.get('description') or ''} {finding.get('recommendation') or ''}".split())


def blob(out) -> str:
    return json.dumps({"findings": out.findings, "pqc_readiness": out.pqc_readiness,
                       "cbom_document": out.document})


def pem_body(pem: bytes) -> str:
    lines = pem.decode().splitlines()
    return "".join(line for line in lines if not line.startswith("-----"))


def assert_no_slice(body: str, text: str, width: int = 16) -> None:
    for start in range(0, len(body) - width + 1):
        assert body[start:start + width] not in text, f"key/cert bytes leaked at {start}"


# --------------------------------------------------------------------------- certs

NOT_BEFORE = datetime(2026, 1, 1, tzinfo=UTC)
NOT_AFTER = NOT_BEFORE + timedelta(days=365)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(key, *, ca: bool, cn: str, hash_alg=None) -> x509.Certificate:
    """A self-signed certificate (a root when ca=True, else a leaf)."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(4242)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(key, hash_alg)


@pytest.fixture(scope="module")
def rsa2048():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


# --------------------------------------------------------------------------- 1


def test_01_python_rsa_2048_keygen_high_cwe326_linked_to_library(neutral_copy):
    root = neutral_copy("asm_py_rsa")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding["check_id"] == "cbom.key_establishment.rsa"
    assert finding["severity"] == "high"
    assert finding["category"] == "CWE-326"
    assert rel(root, finding["file_path"]) == "app/keys.py"
    assert finding["line_start"] == 6
    assert NSA + "31" in finding["references"]

    doc = out.document
    asset = asset_at(doc, "app/keys.py", 6)
    assert cbom_ref(finding) == asset["bom-ref"]
    assert asset["cryptoProperties"]["assetType"] == "algorithm"
    assert "2048" in str(asset["cryptoProperties"]["algorithmProperties"].get("parameterSetIdentifier"))
    assert props(asset)["vulture:pqc_class"] == "not_approved"
    assert props(asset)["vulture:quantum"] == "shor_vulnerable"

    libs = [c for c in libraries(doc) if str(c.get("purl", "")).startswith("pkg:pypi/cryptography@42.0.5")]
    assert len(libs) == 1
    assert asset["bom-ref"] in provides(doc, libs[0]["bom-ref"])


# --------------------------------------------------------------------------- 2


def test_02_node_md5_is_inventory_only(neutral_copy):
    root = neutral_copy("asm_node_md5")
    out = scan(root)
    assert out.findings == []  # D10: hash items raise no finding
    asset = asset_at(out.document, "src/hash.js", 4)
    assert props(asset)["vulture:pqc_class"] == "broken"
    assert asset["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    ready = out.pqc_readiness
    assert ready["counts"]["broken"] == 1
    assert sum(ready["by_function"]["hash"].values()) == 1
    assert ready["by_function"]["hash"]["broken"] == 1
    assert ready["in_scope_total"] == 0
    assert out.score == 100  # unaffected: hash is outside the score (D12)
    assert ready["libraries"] == 1
    forge = [c for c in libraries(out.document) if str(c.get("purl", "")).startswith("pkg:npm/node-forge@1.3.1")]
    assert len(forge) == 1


# --------------------------------------------------------------------------- 3


def _write_bcprov_jar(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        jar.writestr(
            "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties",
            "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78\n",
        )
        jar.writestr("org/bouncycastle/Placeholder.class", b"\xca\xfe\xba\xbe")


def test_03_java_aes_ecb_linked_to_bcprov_no_finding(neutral_copy):
    root = neutral_copy("asm_java_aes")
    _write_bcprov_jar(root / "lib" / "bcprov.jar")
    out = scan(root)
    assert out.findings == []
    asset = asset_at(out.document, "src/main/java/app/Crypt.java", 7)
    algo = asset["cryptoProperties"]["algorithmProperties"]
    assert algo.get("mode") == "ecb"
    assert props(asset)["vulture:pqc_class"] == "unknown"  # key size not visible (V2)
    bc = [c for c in libraries(out.document)
          if str(c.get("purl", "")).startswith("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78")]
    assert len(bc) == 1
    assert asset["bom-ref"] in provides(out.document, bc[0]["bom-ref"])


# --------------------------------------------------------------------------- 4


def test_04_go_mlkem1024_is_cnsa2_ready_score_100(neutral_copy):
    root = neutral_copy("asm_go_mlkem")
    out = scan(root)
    assert out.findings == []
    asset = asset_at(out.document, "kem.go", 6)
    assert props(asset)["vulture:pqc_class"] == "cnsa2"
    assert props(asset)["vulture:quantum"] == "pq"
    assert out.score == 100
    assert out.pqc_readiness["in_scope_total"] == 1
    assert out.pqc_readiness["ready"] == 1
    assert out.pqc_readiness["not_ready"] == 0


# --------------------------------------------------------------------------- 5

GO_CURVES = [
    ("ecdsa_p256", '"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"',
     "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "cbom.signature.ecdsa", "medium", "25"),
    ("ecdsa_p384", '"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"',
     "ecdsa.GenerateKey(elliptic.P384(), rand.Reader)", "cbom.signature.ecdsa", "low", "21"),
    ("ed25519", '"crypto/ed25519"\n\t"crypto/rand"',
     "ed25519.GenerateKey(rand.Reader)", "cbom.signature.eddsa", "medium", "27"),
    ("ecdh_p256", '"crypto/ecdh"\n\t"crypto/rand"',
     "ecdh.P256().GenerateKey(rand.Reader)", "cbom.key_establishment.ecdh", "high", "24"),
]


@pytest.mark.parametrize(("name", "imports", "call", "check_id", "severity", "row"), GO_CURVES,
                         ids=[c[0] for c in GO_CURVES])
def test_05_go_curves_severity(neutral_dir, name, imports, call, check_id, severity, row):
    root = neutral_dir / "repo"
    root.mkdir()
    (root / "keys.go").write_text(
        f"package keys\n\nimport (\n\t{imports}\n)\n\nfunc Make() {{\n\t_, _ = {call}\n}}\n",
        encoding="utf-8",
    )
    line = (root / "keys.go").read_text().splitlines().index(f"\t_, _ = {call}") + 1
    out = scan(root)
    assert [f["check_id"] for f in out.findings] == [check_id]
    finding = out.findings[0]
    assert finding["severity"] == severity
    assert finding["line_start"] == line
    assert finding["category"] == "pqc." + check_id.split(".")[1]  # rows 21-27 carry no cwe
    assert NSA + row in finding["references"]


# --------------------------------------------------------------------------- 6


def test_06_sha256_and_aes128_not_approved_inventory_only(neutral_copy):
    root = neutral_copy("asm_py_sym")
    out = scan(root)
    assert out.findings == []
    sha = asset_at(out.document, "app/crypt.py", 7)
    aes = asset_at(out.document, "app/crypt.py", 11)
    assert props(sha)["vulture:pqc_class"] == "not_approved"
    assert props(aes)["vulture:pqc_class"] == "not_approved"
    assert props(sha)["vulture:quantum"] == "symmetric"
    assert out.pqc_readiness["in_scope_total"] == 0


# --------------------------------------------------------------------------- 7


def test_07_sha3_384_info_confirm_the_use_not_scored(neutral_copy):
    root = neutral_copy("asm_py_sha3")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding["severity"] == "info"
    assert finding["check_id"].startswith("cbom.hash.")
    assert "confirm the use" in finding["description"].lower()
    assert NSA + "7" in finding["references"]
    assert props(asset_at(out.document, "app/boot.py", 5))["vulture:pqc_class"] == "cnsa2_restricted"
    assert out.pqc_readiness["in_scope_total"] == 0
    assert out.score == 100


# --------------------------------------------------------------------------- 8


def test_08_self_signed_ca_rsa2048_one_certificate_finding_with_action3(neutral_dir, rsa2048):
    root = neutral_dir / "repo"
    (root / "pki").mkdir(parents=True)
    pem = _pem(make_cert(rsa2048, ca=True, cn="Example Root CA", hash_alg=hashes.SHA256()))
    (root / "pki" / "root-ca.pem").write_bytes(pem)
    out = scan(root)
    assert len(out.findings) == 1  # rule C2: never a second row
    finding = out.findings[0]
    assert finding["check_id"] == "cbom.certificate.rsa"
    assert finding["severity"] == "medium"
    assert finding["category"] == "pqc.certificate"
    assert NSA + "action-3" in finding["references"]
    text = text_of(finding)  # "whose text cites action 3 and footnote 3" (§10.1 #8, rule C2)
    assert ACTION_3 in text
    assert FOOTNOTE_3 in text
    cert = asset_at(out.document, "pki/root-ca.pem")
    assert cert["cryptoProperties"]["assetType"] == "certificate"
    assert cbom_ref(finding) == cert["bom-ref"]


# --------------------------------------------------------------------------- 9


def test_09_leaf_certificate_medium_no_bytes_anywhere(neutral_dir, rsa2048):
    root = neutral_dir / "repo"
    (root / "certs").mkdir(parents=True)
    cert_pem = _pem(make_cert(rsa2048, ca=False, cn="api.example.invalid", hash_alg=hashes.SHA256()))
    key_pem = rsa2048.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    (root / "certs" / "api.crt").write_bytes(cert_pem)
    (root / "certs" / "api.key").write_bytes(key_pem)
    out = scan(root)
    certs = [f for f in out.findings if f["check_id"].startswith("cbom.certificate.")]
    assert len(certs) == 1
    assert certs[0]["severity"] == "medium"
    assert NSA + "action-3" not in certs[0]["references"]  # C2: roots only
    assert ACTION_3 not in text_of(certs[0])
    assert asset_at(out.document, "certs/api.crt")["cryptoProperties"]["assetType"] == "certificate"
    # The private key is listed (type and size only, D20; §5.6): some asset cites it.
    assert any(o.get("location") == "certs/api.key" for a in assets(out.document) for o in occurrences(a))
    snippet = certs[0].get("code_snippet") or ""
    assert snippet == "" or "-----BEGIN CERTIFICATE-----" in snippet
    text = blob(out)
    assert_no_slice(pem_body(cert_pem), text)
    assert_no_slice(pem_body(key_pem), text)


# --------------------------------------------------------------------------- 10


def test_10_mldsa87_certificate_cnsa2_ready_no_finding(neutral_dir):
    root = neutral_dir / "repo"
    (root / "pki").mkdir(parents=True)
    key = mldsa.MLDSA87PrivateKey.generate()
    (root / "pki" / "pq-root.pem").write_bytes(_pem(make_cert(key, ca=True, cn="PQ Root")))
    out = scan(root)
    assert out.findings == []
    cert = asset_at(out.document, "pki/pq-root.pem")
    assert props(cert)["vulture:pqc_class"] == "cnsa2"
    assert out.pqc_readiness["ready"] == 1
    assert out.pqc_readiness["in_scope_total"] == 1
    assert out.score == 100


# --------------------------------------------------------------------------- 11


def test_11_manifest_without_lock_first_party_only(neutral_copy):
    root = neutral_copy("asm_manifest_only")
    out = scan(root)
    forge = [c for c in libraries(out.document) if c.get("name") == "node-forge"]
    assert len(forge) == 1
    aggregates = {c.get("aggregate") for c in out.document.get("compositions", [])}
    assert "incomplete_first_party_only" in aggregates
    assert out.findings == []


# --------------------------------------------------------------------------- 12


def test_12_unparseable_lock_is_incomplete_not_a_crash(neutral_copy):
    root = neutral_copy("asm_bad_lock")
    out = scan(root)
    ready = out.pqc_readiness
    assert ready["status"] == "complete"
    assert ready["incomplete_sources_total"] >= 1
    assert "package-lock.json" in json.dumps(ready["incomplete_sources"])
    assert incomplete(out.document)
    meta = [p for p in out.document["metadata"].get("properties", [])
            if p["name"] == "vulture:incomplete_source"]
    assert any("package-lock.json" in str(p.get("value")) for p in meta)
    # The rest of the repository is still inventoried.
    assert [f["check_id"] for f in out.findings] == ["cbom.key_establishment.rsa"]


# --------------------------------------------------------------------------- 13


def test_13_every_schema_ref_resolves_offline():
    """§5.11 meta-test: every $ref of the three vendored schemas resolves without retrieval."""
    refs: list[tuple[str, str]] = []

    def walk(node, base):
        if isinstance(node, dict):
            if isinstance(node.get("$ref"), str):
                refs.append((base, node["$ref"]))
            for value in node.values():
                walk(value, base)
        elif isinstance(node, list):
            for value in node:
                walk(value, base)

    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        walk(doc, doc["$id"])
    assert len(refs) > 100
    for base, ref in refs:
        REGISTRY.resolver(base_uri=base).lookup(ref)


def test_13_rich_document_validates(neutral_copy, rsa2048):
    root = neutral_copy("asm_mixed")
    (root / "pki").mkdir()
    (root / "pki" / "ca.pem").write_bytes(
        _pem(make_cert(rsa2048, ca=True, cn="Root", hash_alg=hashes.SHA256())))
    (root / "nginx.conf").write_text(
        (Path(__file__).resolve().parents[1] / "fixtures" / "asm_nginx_hybrid" / "nginx.conf").read_text())
    out = scan(root)  # scan() validates
    types = {a["cryptoProperties"]["assetType"] for a in assets(out.document)}
    assert {"algorithm", "certificate", "protocol"} <= types
    assert out.document["specVersion"] == "1.6"
    assert out.document["bomFormat"] == "CycloneDX"


# --------------------------------------------------------------------------- 14


def test_14_no_network_with_every_llm_toggle_on(neutral_copy, monkeypatch):
    """Core path (analyze + assemble) only. The agent-run version of case 14 (the
    request's LLM toggles forced off, no LLM, L5 judge or memory call) is S7's."""
    for name, value in {
        "VULTURE_USE_LLM": "true", "VULTURE_LLM_TIER3": "true", "OPENAI_API_KEY": "sk-test-0110",
        "OPENAI_BASE_URL": "http://127.0.0.1:9/v1", "VULTURE_BACKEND_URL": "http://127.0.0.1:9",
        "VULTURE_EMBEDDING_URL": "http://127.0.0.1:9",
    }.items():
        monkeypatch.setenv(name, value)
    attempts: list[str] = []

    def refuse(*args, **kwargs):
        attempts.append(repr(args)[:80])
        raise OSError("network blocked by test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    root = neutral_copy("asm_mixed")
    out = scan(root)
    assert attempts == []
    assert out.findings  # the run did real work


# --------------------------------------------------------------------------- 15


def test_15_vultureignored_paths_not_inventoried(neutral_copy):
    root = neutral_copy("asm_ignore")
    out = scan(root, unreached=("legacy/",))
    paths = {rel(root, f["file_path"]) for f in out.findings}
    assert "legacy/old.py" not in paths
    locations = {o["location"] for a in assets(out.document) for o in occurrences(a)}
    assert not any(loc.startswith("legacy/") for loc in locations)
    assert "app/new.py" in locations  # the kept file still is


# --------------------------------------------------------------------------- 16


def test_16_nginx_tls10_and_12_broken_one_high_finding(neutral_copy):
    root = neutral_copy("asm_nginx_old")
    out = scan(root)
    protocols = asset_of_type(out.document, "protocol")
    assert len(protocols) == 1
    proto = protocols[0]
    assert props(proto)["vulture:pqc_class"] == "broken"
    text = json.dumps(proto["cryptoProperties"]["protocolProperties"])
    assert "1.0" in text and "1.2" in text
    tls = [f for f in out.findings if f["check_id"] == "cbom.protocol.tls"]
    assert len(tls) == 1
    assert tls[0]["severity"] == "high"
    assert tls[0]["category"] == "CWE-327"
    assert len(out.findings) == 1


# --------------------------------------------------------------------------- 17


def test_17_nginx_tls13_hybrid_mlkem1024_ready_no_finding(neutral_copy):
    root = neutral_copy("asm_nginx_hybrid")
    out = scan(root)
    assert out.findings == []
    protocols = asset_of_type(out.document, "protocol")
    assert len(protocols) == 1
    assert props(protocols[0])["vulture:pqc_class"] == "hybrid_approved"
    pp = protocols[0]["cryptoProperties"]["protocolProperties"]
    assert pp.get("type") == "tls"
    assert any(s.get("name") == "TLS_AES_256_GCM_SHA384" for s in pp.get("cipherSuites", []))
    assert out.pqc_readiness["ready"] >= 1
    assert out.pqc_readiness["not_ready"] == 0
    assert out.score == 100


# --------------------------------------------------------------------------- 18


def test_18_go_tls13_without_groups_unknown_low(neutral_copy):
    root = neutral_copy("asm_go_tls13")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding["check_id"] == "cbom.protocol.tls"
    assert finding["severity"] == "low"
    assert finding["category"] == "pqc.protocol"  # computed item (D16)
    desc = " ".join(finding["description"].split())
    assert "the key establishment mechanism must be separately configured" in desc  # footnote 2
    assert "Do not leave non-PQC defaults in place." in desc  # action 5
    assert props(asset_of_type(out.document, "protocol")[0])["vulture:pqc_class"] == "unknown"
    assert out.pqc_readiness["not_ready"] == 1
    assert out.score == 0


# --------------------------------------------------------------------------- 19


def test_19_codeowners_owner_in_document_and_finding(neutral_copy):
    root = neutral_copy("asm_owners")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert rel(root, finding["file_path"]) == "payments/sign.py"
    assert owner_refs(finding) == ["owner:@payments-team"]
    assert "Owner: @payments-team" in finding["description"]
    occ = occurrences(asset_at(out.document, "payments/sign.py"))
    assert all("@payments-team" in (o.get("additionalContext") or "") for o in occ)
    assert all((o.get("additionalContext") or "").startswith("owners=") for o in occ)


def test_19_github_codeowners_wins_over_root(neutral_copy):
    root = neutral_copy("asm_owners_both")
    out = scan(root)
    assert owner_refs(out.findings[0]) == ["owner:@gh-team"]
    assert "@root-team" not in blob(out)


def test_19_no_codeowners_no_owner_no_error(neutral_copy):
    root = neutral_copy("asm_owners_none")
    out = scan(root)
    assert len(out.findings) == 1
    assert owner_refs(out.findings[0]) == []
    assert "Owner:" not in out.findings[0]["description"]
    occ = occurrences(asset_at(out.document, "payments/sign.py"))
    assert not any("owners=" in (o.get("additionalContext") or "") for o in occ)


# --------------------------------------------------------------------------- 21


HUGE_DIRS = ("a" * 100, "b" * 100, "c" * 100)


def _huge_repo(root: Path, files: int = 50, lines: int = 1000) -> tuple[str, list[int], int]:
    """50,000 SHA-256 occurrences under ~320-character paths (the occurrence list alone
    is over twice the 8 MiB budget before trimming) plus one file of 30 RSA-2048 key
    generation calls (the findings). Returns the RSA file, its lines and a lower bound
    on the untrimmed occurrence bytes."""
    deep = root.joinpath(*HUGE_DIRS)
    deep.mkdir(parents=True)
    body = "import hashlib\n" + "".join(f"h{i} = hashlib.sha256(b'{i}')\n" for i in range(lines))
    floor = 0
    for n in range(files):
        name = f"digest_{n:04d}.py"
        (deep / name).write_text(body, encoding="utf-8")
        location = "/".join((*HUGE_DIRS, name))
        floor += lines * len(json.dumps({"location": location, "line": 1}, separators=(",", ":")))
    rsa_lines = list(range(3, 3 + 30))
    (root / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
        + "".join(f"k{i} = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                  for i in range(len(rsa_lines))),
        encoding="utf-8",
    )
    return "keys.py", rsa_lines, floor


def test_21_huge_inventory_fits_budget_findings_intact(neutral_dir):
    root = neutral_dir / "repo"
    root.mkdir()
    keys_file, rsa_lines, floor = _huge_repo(root)
    assert floor >= 2 * MAX_RESULT_FRAME_BYTES  # the input really is over budget
    out = scan(root)
    assert MAX_RESULT_FRAME_BYTES == 8 * 1024 * 1024
    assert len(blob(out)) <= MAX_RESULT_FRAME_BYTES  # ensure_ascii: chars == bytes
    rsa_findings = [f for f in out.findings if f["check_id"] == "cbom.key_establishment.rsa"]
    assert sorted(f["line_start"] for f in rsa_findings) == rsa_lines
    assert {rel(root, f["file_path"]) for f in rsa_findings} == {keys_file}
    # Step 1 (occurrences beyond the first 20 per asset) is enough here.
    assert out.document is not None
    assert out.pqc_readiness["document"] == "included"
    assert all(len(occurrences(a)) <= 20 for a in assets(out.document))
    assert incomplete(out.document)


# --------------------------------------------------------------------------- 22


def test_22_no_crypto_score_100_all_zero(neutral_copy):
    root = neutral_copy("asm_nocrypto")
    out = scan(root)
    ready = out.pqc_readiness
    assert out.findings == []
    assert out.score == 100
    assert ready["in_scope_total"] == 0
    assert ready["ready"] == 0 and ready["not_ready"] == 0
    assert all(v == 0 for v in ready["counts"].values())
    assert all(v == 0 for per in ready["by_function"].values() for v in per.values())
    assert all(v == 0 for v in ready["quantum"].values())
    assert ready["shor_vulnerable_key_establishment"] == 0
    assert assets(out.document) == []


# --------------------------------------------------------------------------- 23


def test_23_one_ready_two_not_ready_scores_33(neutral_copy):
    root = neutral_copy("asm_mixed")
    out = scan(root)
    ready = out.pqc_readiness
    assert ready["in_scope_total"] == 3
    assert ready["ready"] == 1
    assert ready["not_ready"] == 2
    assert out.score == 33  # (200*1 + 3) // 6, half-up
    assert ready["shor_vulnerable_key_establishment"] == 2


# --------------------------------------------------------------------------- 24


def test_24_rsa_unseen_size_unknown_low(neutral_copy):
    root = neutral_copy("asm_py_rsa_unseen")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding["check_id"] == "cbom.key_establishment.rsa"
    assert finding["severity"] == "low"
    assert "size not visible" in finding["description"].lower()
    assert finding["line_start"] == 9
    assert props(asset_at(out.document, "app/keys.py", 9))["vulture:pqc_class"] == "unknown"
    assert out.pqc_readiness["not_ready"] == 1
    assert out.pqc_readiness["ready"] == 0
    assert out.score == 0


# --------------------------------------------------------------------------- 25


def test_25_prestandard_kyber_group_not_approved_pq_low_target_only(neutral_copy):
    root = neutral_copy("asm_nginx_kyber")
    out = scan(root)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding["severity"] == "low"
    assert "post-quantum, but not the CNSA 2.0 parameter set" in finding["description"]
    assert "ML-KEM-1024" in finding["recommendation"]
    assert "P-384" not in finding["recommendation"]  # pq item: target column only (§5.9.7)
    classes = {(props(a)["vulture:pqc_class"], props(a)["vulture:quantum"]) for a in assets(out.document)}
    assert ("not_approved", "pq") in classes
    assert out.pqc_readiness["not_ready"] >= 1
