"""0110 assemble(): which items raise findings, their shape, and readiness.

Design: §5.9.7 (recommendation columns), §5.9.8 (which items raise findings and
how severe, D10/D11), §5.9.9 (finding shape, D16), §5.10 (readiness, D12), §5.6
(no key bytes, BEGIN line only, DER at line 0), §10.1a readiness cases.

Every sample is written into a neutral temp dir (D4) and scanned through the
public path: walker listing -> `analyze()` -> `assemble()`.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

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

NSA = "nsa:pp-26-4956:"
SEVERITIES = {"critical", "high", "medium", "low", "info"}
CLASS_WORDS = ("broken", "not_approved", "not approved", "cnsa", "interim", "hybrid_approved")
NOT_APPROVED_UNSCOPED = re.compile(r"not approved(?!\s+in\s+CNSA\s+2\.0\s+or\s+CNSA\s+1\.0)",
                                   re.IGNORECASE)
MANIFEST_NAMES = {"package.json", "package-lock.json"}
FOOTNOTE_3 = "2K may be required for legacy support in certain instances."
ACTION_3 = "base size for roots"  # "Verify the use of RSA 3K ... or P-384 as the base size for roots"
PQ_LOW_TEXT = "post-quantum, but not the CNSA 2.0 parameter set"
READINESS_KEYS = {
    "status", "scope", "policy", "in_scope_total", "ready", "not_ready", "counts",
    "by_function", "quantum", "shor_vulnerable_key_establishment", "libraries",
    "incomplete_sources", "incomplete_sources_total", "document",
}
CLASSES = {"cnsa2", "cnsa2_restricted", "hybrid_approved", "cnsa1_interim", "not_approved",
           "broken", "unknown", "not_covered"}
FUNCTIONS = {"key_establishment", "signature", "certificate", "protocol", "symmetric", "hash",
             "kdf", "mac", "drbg"}

PY_HEADER = (
    "import hashlib\n"
    "from cryptography.hazmat.primitives import hashes\n"
    "from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, rsa, x25519\n"
    "from cryptography.hazmat.primitives.ciphers import algorithms\n"
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
    "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
    "\n"
    "\n"
    "def make(curve, data, key):\n"
)
PY_CALL_LINE = PY_HEADER.count("\n") + 1


# --------------------------------------------------------------------------- helpers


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
    inv = analyze(files, root, CbomConfig())
    return assemble(inv, load_policy(), scope=scope, status=status)


def py_repo(neutral_dir: Path, *calls: str) -> Path:
    body = "".join(f"    {call}\n" for call in calls)
    return write(neutral_dir / "repo", {"app/sample.py": PY_HEADER + body})


def go_repo(neutral_dir: Path, imports: str, call: str) -> tuple[Path, int]:
    text = f"package keys\n\nimport (\n{imports}\n)\n\nfunc Make() {{\n\t_, _ = {call}\n}}\n"
    line = text.splitlines().index(f"\t_, _ = {call}") + 1
    return write(neutral_dir / "repo", {"keys.go": text}), line


def rel(root: Path, file_path: str) -> str:
    path = Path(file_path)
    if path.is_absolute():
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def props(component: dict) -> dict[str, str]:
    return {p["name"]: p.get("value") for p in component.get("properties", [])}


def assets_at(doc: dict, location: str, line: int | None = None) -> list[dict]:
    return [
        c for c in doc.get("components", [])
        if c.get("type") == "cryptographic-asset"
        and any(o.get("location") == location and (line is None or o.get("line") == line)
                for o in (c.get("evidence") or {}).get("occurrences") or [])
    ]


def flat(text: str) -> str:
    return " ".join(text.split())


def only(findings: list[dict]) -> dict:
    assert len(findings) == 1, [(f["check_id"], f["line_start"]) for f in findings]
    return findings[0]


def check_id_matches(actual: str, expected: str) -> bool:
    return actual.startswith(expected) if expected.endswith(".") else actual == expected


# --------------------------------------------------------------------------- §5.9.8 table

# (id, call, check_id (exact, or a prefix ending with "."), severity, category or None,
#  row ids (any one of them cited) or None)
PY_FINDINGS = [
    ("rsa_1024", "rsa.generate_private_key(public_exponent=65537, key_size=1024)",
     "cbom.key_establishment.rsa", "high", "CWE-326", {"33"}),
    ("rsa_2047", "rsa.generate_private_key(public_exponent=65537, key_size=2047)",
     "cbom.key_establishment.rsa", "high", "CWE-326", {"33"}),
    ("rsa_2048", "rsa.generate_private_key(public_exponent=65537, key_size=2048)",
     "cbom.key_establishment.rsa", "high", "CWE-326", {"31"}),
    ("rsa_3071", "rsa.generate_private_key(public_exponent=65537, key_size=3071)",
     "cbom.key_establishment.rsa", "high", "CWE-326", {"31"}),
    ("rsa_3072", "rsa.generate_private_key(public_exponent=65537, key_size=3072)",
     "cbom.key_establishment.rsa", "medium", "pqc.key_establishment", {"29"}),
    ("rsa_4096", "rsa.generate_private_key(public_exponent=65537, key_size=4096)",
     "cbom.key_establishment.rsa", "medium", "pqc.key_establishment", {"29"}),
    # Row id left open: the status file lists a "classical-weak tier for DH < 2048";
    # severity high and CWE-326 hold under either reading.
    ("dh_2047", "dh.generate_parameters(generator=2, key_size=2047)",
     "cbom.key_establishment.", "high", "CWE-326", None),
    ("dh_2048", "dh.generate_parameters(generator=2, key_size=2048)",
     "cbom.key_establishment.", "high", "CWE-326", {"37"}),
    ("dh_3071", "dh.generate_parameters(generator=2, key_size=3071)",
     "cbom.key_establishment.", "high", "CWE-326", {"37"}),
    ("dh_3072", "dh.generate_parameters(generator=2, key_size=3072)",
     "cbom.key_establishment.", "medium", "pqc.key_establishment", {"35", "36"}),
    ("ec_p256", "ec.generate_private_key(ec.SECP256R1())",
     "cbom.key_establishment.", "high", "pqc.key_establishment", {"24"}),
    ("ec_secp256k1", "ec.generate_private_key(ec.SECP256K1())",
     "cbom.key_establishment.", "high", "pqc.key_establishment", {"24"}),
    ("ec_p384", "ec.generate_private_key(ec.SECP384R1())",
     "cbom.key_establishment.", "medium", "pqc.key_establishment", {"20"}),
    ("ec_p521", "ec.generate_private_key(ec.SECP521R1())",
     "cbom.key_establishment.", "medium", "pqc.key_establishment", {"22"}),
    ("x25519", "x25519.X25519PrivateKey.generate()",
     "cbom.key_establishment.", "high", "pqc.key_establishment", {"26"}),
    ("ed25519", "ed25519.Ed25519PrivateKey.generate()",
     "cbom.signature.eddsa", "medium", "pqc.signature", {"27"}),
    ("dsa_2048", "dsa.generate_private_key(key_size=2048)",
     "cbom.signature.dsa", "medium", "pqc.signature", {"28"}),
    ("sha3_384", "hashlib.sha3_384(data)", "cbom.hash.", "info", "pqc.hash", {"7"}),
    ("sha3_512", "hashlib.sha3_512(data)", "cbom.hash.", "info", "pqc.hash", {"7"}),
]


@pytest.mark.parametrize(("name", "call", "check_id", "severity", "category", "rows"),
                         PY_FINDINGS, ids=[c[0] for c in PY_FINDINGS])
def test_python_item_raises_one_finding(neutral_dir, name, call, check_id, severity, category, rows):
    root = py_repo(neutral_dir, f"return {call}")
    out = scan(root)
    finding = only(out.findings)
    assert check_id_matches(finding["check_id"], check_id), finding["check_id"]
    assert finding["severity"] == severity
    if category is not None:
        assert finding["category"] == category
    assert finding["line_start"] == PY_CALL_LINE
    assert rel(root, finding["file_path"]) == "app/sample.py"
    if rows is not None:
        assert {r[len(NSA):] for r in finding["references"] if r.startswith(NSA)} & rows


GO_FINDINGS = [
    ("ecdsa_p256", '\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"',
     "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "cbom.signature.ecdsa", "medium", {"25"}),
    ("ecdsa_p384", '\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"',
     "ecdsa.GenerateKey(elliptic.P384(), rand.Reader)", "cbom.signature.ecdsa", "low", {"21"}),
    ("ecdsa_p521", '\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"',
     "ecdsa.GenerateKey(elliptic.P521(), rand.Reader)", "cbom.signature.ecdsa", "low", {"23"}),
    ("ecdh_p384", '\t"crypto/ecdh"\n\t"crypto/rand"',
     "ecdh.P384().GenerateKey(rand.Reader)", "cbom.key_establishment.ecdh", "medium", {"20"}),
    ("ecdh_x25519", '\t"crypto/ecdh"\n\t"crypto/rand"',
     "ecdh.X25519().GenerateKey(rand.Reader)", "cbom.key_establishment.", "high", {"26"}),
    ("mlkem_768", '\t"crypto/mlkem"', "mlkem.GenerateKey768()",
     "cbom.key_establishment.", "low", {"12"}),
]


@pytest.mark.parametrize(("name", "imports", "call", "check_id", "severity", "rows"),
                         GO_FINDINGS, ids=[c[0] for c in GO_FINDINGS])
def test_go_item_raises_one_finding(neutral_dir, name, imports, call, check_id, severity, rows):
    root, line = go_repo(neutral_dir, imports, call)
    finding = only(scan(root).findings)
    assert check_id_matches(finding["check_id"], check_id), finding["check_id"]
    assert finding["severity"] == severity
    assert finding["line_start"] == line
    assert {r[len(NSA):] for r in finding["references"] if r.startswith(NSA)} & rows


def test_pq_below_cnsa2_parameter_set_is_low_with_its_text(neutral_dir):
    root, _ = go_repo(neutral_dir, '\t"crypto/mlkem"', "mlkem.GenerateKey768()")
    finding = only(scan(root).findings)
    assert PQ_LOW_TEXT in flat(finding["description"])


# (id, call, expected class) - inventory only, no finding (D10)
PY_INVENTORY = [
    ("md5", "hashlib.md5(data)", "broken"),
    ("sha1", "hashlib.sha1(data)", "broken"),
    ("sha256", "hashlib.sha256(data)", "not_approved"),
    ("sha384", "hashlib.sha384(data)", "cnsa2"),
    ("sha3_256", "hashlib.sha3_256(data)", "not_approved"),
    ("aes_128", "AESGCM.generate_key(bit_length=128)", "not_approved"),
    ("aes_256", "AESGCM.generate_key(bit_length=256)", "cnsa2"),
    ("tdes", "algorithms.TripleDES(key)", "broken"),
    ("pbkdf2", "PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=key, iterations=600000)",
     "not_covered"),
]


@pytest.mark.parametrize(("name", "call", "cls"), PY_INVENTORY, ids=[c[0] for c in PY_INVENTORY])
def test_symmetric_hash_and_kdf_are_inventory_only(neutral_dir, name, call, cls):
    root = py_repo(neutral_dir, f"return {call}")
    out = scan(root)
    assert out.findings == []
    found = assets_at(out.document, "app/sample.py", PY_CALL_LINE)
    assert found, "an inventory-only item must still be in the document"
    assert cls in {props(a)["vulture:pqc_class"] for a in found}
    assert out.pqc_readiness["in_scope_total"] == 0
    assert out.score == 100


def test_mlkem1024_raises_no_finding(neutral_dir):
    root, line = go_repo(neutral_dir, '\t"crypto/mlkem"', "mlkem.GenerateKey1024()")
    out = scan(root)
    assert out.findings == []
    assert assets_at(out.document, "keys.go", line)


@pytest.mark.parametrize("call", [
    "rsa.generate_private_key(public_exponent=65537, key_size=bits)",
    "ec.generate_private_key(curve)",
], ids=["rsa", "ec"])
def test_shor_family_with_unseen_size_is_low_size_not_visible(neutral_dir, call):
    root = py_repo(neutral_dir, "bits = len(key)", f"return {call}")
    out = scan(root)
    finding = only(out.findings)
    assert finding["severity"] == "low"
    assert "size not visible" in finding["description"].lower()
    assert out.pqc_readiness["not_ready"] == 1
    assert out.pqc_readiness["ready"] == 0


# --------------------------------------------------------------------------- certificates (C1, C2)


@pytest.fixture(scope="session")
def keys():
    """One key per spec for the whole session (3071/3072-bit RSA generated once)."""
    made: dict[str, object] = {}

    def get(spec: str):
        if spec not in made:
            made[spec] = _new_key(spec)
        return made[spec]

    return get


def _new_key(spec: str):
    if spec.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(spec[3:]))
    curves = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1}
    if spec in curves:
        return ec.generate_private_key(curves[spec]())
    if spec == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    return {"mldsa87": mldsa.MLDSA87PrivateKey, "mldsa65": mldsa.MLDSA65PrivateKey}[spec].generate()


HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512, None: None}


def make_cert(key, *, ca: bool, hash_name: str | None, issuer_key=None) -> x509.Certificate:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "subject.example.invalid")])
    issuer = subject if issuer_key is None else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Issuing CA")])
    hash_cls = HASHES[hash_name]
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(77)
        .not_valid_before(start).not_valid_after(start + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key or key, hash_cls() if hash_cls else None)
    )


# (id, key, hash, ca root, severity or None, check_id, action-3 ref, footnote 3)
CERTS = [
    ("leaf_rsa2047_sha256", "rsa2047", "sha256", False, "high", "cbom.certificate.rsa", False, False),
    ("leaf_rsa2048_sha256", "rsa2048", "sha256", False, "medium", "cbom.certificate.rsa", False, False),
    ("leaf_rsa3071_sha384", "rsa3071", "sha384", False, "medium", "cbom.certificate.rsa", False, False),
    ("leaf_rsa3072_sha384", "rsa3072", "sha384", False, "low", "cbom.certificate.rsa", False, False),
    ("leaf_rsa3072_sha256", "rsa3072", "sha256", False, "medium", "cbom.certificate.rsa", False, False),
    ("leaf_p384_sha384", "p384", "sha384", False, "low", "cbom.certificate.", False, False),
    ("leaf_p256_sha256", "p256", "sha256", False, "medium", "cbom.certificate.", False, False),
    ("leaf_ed25519", "ed25519", None, False, "medium", "cbom.certificate.", False, False),
    ("leaf_mldsa65", "mldsa65", None, False, "low", "cbom.certificate.", False, False),
    ("leaf_mldsa87", "mldsa87", None, False, None, None, False, False),
    ("root_rsa2048_sha256", "rsa2048", "sha256", True, "medium", "cbom.certificate.rsa", True, True),
    ("root_rsa3072_sha384", "rsa3072", "sha384", True, "low", "cbom.certificate.rsa", False, False),
    ("root_p256_sha256", "p256", "sha256", True, "medium", "cbom.certificate.", True, False),
    ("root_p384_sha384", "p384", "sha384", True, "low", "cbom.certificate.", False, False),
    ("root_p521_sha512", "p521", "sha512", True, "low", "cbom.certificate.", False, False),
    ("root_mldsa87", "mldsa87", None, True, None, None, False, False),
]


@pytest.mark.parametrize(("name", "key", "hash_name", "ca", "severity", "check_id", "action3", "fn3"),
                         CERTS, ids=[c[0] for c in CERTS])
def test_certificate_finding(neutral_dir, keys, name, key, hash_name, ca, severity, check_id,
                             action3, fn3):
    cert = make_cert(keys(key), ca=ca, hash_name=hash_name)
    root = write(neutral_dir / "repo", {"pki/cert.pem": cert.public_bytes(serialization.Encoding.PEM)})
    out = scan(root)
    assert assets_at(out.document, "pki/cert.pem")
    if severity is None:
        assert out.findings == []
        assert out.pqc_readiness["ready"] == 1
        return
    finding = only(out.findings)  # C1/C2: one finding per certificate, never a second row
    assert check_id_matches(finding["check_id"], check_id), finding["check_id"]
    assert finding["severity"] == severity
    assert finding["category"] == "pqc.certificate"  # computed item (D16)
    assert (NSA + "action-3" in finding["references"]) is action3
    prose = flat(f"{finding['description']} {finding['recommendation']}")
    assert (ACTION_3 in prose) is action3  # C2 adds the action-3 text to roots only
    if fn3:
        assert FOOTNOTE_3 in prose  # C2: RSA-2048 root
    elif not action3:
        assert FOOTNOTE_3 not in prose
    else:
        assert FOOTNOTE_3 not in flat(finding["description"])  # C2: "for RSA-2048" only


def test_intermediate_ca_is_not_a_root(neutral_dir, keys):
    """C2 covers self-signed roots only; an intermediate (CA=true, other issuer) gets no action 3."""
    cert = make_cert(keys("rsa2048"), ca=True, hash_name="sha256", issuer_key=keys("p384"))
    root = write(neutral_dir / "repo", {"pki/intermediate.pem": cert.public_bytes(serialization.Encoding.PEM)})
    finding = only(scan(root).findings)
    assert finding["check_id"].startswith("cbom.certificate.")
    assert NSA + "action-3" not in finding["references"]


def test_der_certificate_cites_line_zero_without_snippet(neutral_dir, keys):
    cert = make_cert(keys("rsa2048"), ca=False, hash_name="sha256")
    der = cert.public_bytes(serialization.Encoding.DER)
    root = write(neutral_dir / "repo", {"certs/leaf.der": der})
    finding = only(scan(root).findings)
    assert finding["line_start"] == 0
    assert not finding.get("code_snippet")


def test_pem_certificate_snippet_is_the_begin_line_only(neutral_dir, keys):
    pem = make_cert(keys("rsa2048"), ca=False, hash_name="sha256").public_bytes(serialization.Encoding.PEM)
    root = write(neutral_dir / "repo", {"certs/leaf.pem": b"# service cert\n" + pem})
    finding = only(scan(root).findings)
    assert finding["line_start"] == 2
    body = [line for line in pem.decode().splitlines() if not line.startswith("-----")]
    for line in body:
        assert line not in (finding.get("code_snippet") or "")


# --------------------------------------------------------------------------- §5.9.9 shape


def test_finding_carries_the_d16_fields(neutral_dir):
    root = py_repo(neutral_dir, "return rsa.generate_private_key(public_exponent=65537, key_size=2048)")
    out = scan(root)
    finding = only(out.findings)
    for key in ("check_id", "title", "description", "severity", "category", "file_path",
                "line_start", "recommendation", "references"):
        assert key in finding, key
    assert finding["severity"] in SEVERITIES
    assert "RSA" in finding["title"] and "2048" in finding["title"]
    cbom_refs = [r for r in finding["references"] if r.startswith("cbom:")]
    assert len(cbom_refs) == 1
    bom_refs = {c["bom-ref"] for c in out.document["components"]}
    assert cbom_refs[0][len("cbom:"):] in bom_refs
    assert NSA + "31" in finding["references"]
    assert "not approved in CNSA 2.0 or CNSA 1.0" in flat(finding["description"])


ALL_FINDING_CALLS = [c[1] for c in PY_FINDINGS] + [
    "rsa.generate_private_key(public_exponent=65537, key_size=bits)",
]


def test_titles_carry_no_class_word_and_text_never_says_bare_not_approved(neutral_dir):
    root = py_repo(neutral_dir, *[f"_ = {call}" for call in ALL_FINDING_CALLS])
    out = scan(root)
    assert len(out.findings) == len(ALL_FINDING_CALLS)
    for finding in out.findings:
        title = finding["title"].lower()
        assert not any(word in title for word in CLASS_WORDS), finding["title"]
        for key in ("description", "recommendation"):
            assert not NOT_APPROVED_UNSCOPED.search(finding[key]), (key, finding[key])


def test_parameters_on_one_line_merge_into_one_finding_title_sorted(neutral_dir):
    call = ("a, b = rsa.generate_private_key(public_exponent=65537, key_size=2048), "
            "rsa.generate_private_key(public_exponent=65537, key_size=1024)")
    root = py_repo(neutral_dir, call)
    finding = only(scan(root).findings)
    assert finding["check_id"] == "cbom.key_establishment.rsa"
    assert finding["category"] == "CWE-326"
    title = finding["title"]
    assert "1024" in title and "2048" in title
    assert title.index("1024") < title.index("2048")


def test_same_call_on_two_lines_gives_two_findings(neutral_dir):
    call = "_ = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
    root = py_repo(neutral_dir, call, call)
    out = scan(root)
    assert sorted(f["line_start"] for f in out.findings) == [PY_CALL_LINE, PY_CALL_LINE + 1]
    assert len({(f["check_id"], f["category"], f["file_path"], f["line_start"]) for f in out.findings}) == 2


# --------------------------------------------------------------------------- §5.9.7 recommendation


def test_classical_not_approved_gets_target_and_interim(neutral_dir):
    root = py_repo(neutral_dir, "return rsa.generate_private_key(public_exponent=65537, key_size=2048)")
    rec = flat(only(scan(root).findings)["recommendation"])
    assert "ML-KEM-1024" in rec
    assert "P-384" in rec


def test_interim_item_gets_target_only(neutral_dir):
    root = py_repo(neutral_dir, "return rsa.generate_private_key(public_exponent=65537, key_size=3072)")
    rec = flat(only(scan(root).findings)["recommendation"])
    assert "ML-KEM-1024" in rec
    assert "P-384" not in rec


def test_pq_item_gets_target_only(neutral_dir):
    root, _ = go_repo(neutral_dir, '\t"crypto/mlkem"', "mlkem.GenerateKey768()")
    rec = flat(only(scan(root).findings)["recommendation"])
    assert "ML-KEM-1024" in rec
    assert "P-384" not in rec


# --------------------------------------------------------------------------- §5.10 readiness


def test_readiness_block_shape(neutral_dir):
    root = py_repo(neutral_dir, "return rsa.generate_private_key(public_exponent=65537, key_size=2048)")
    out = scan(root)
    ready = out.pqc_readiness
    assert READINESS_KEYS <= set(ready)
    assert "score" not in ready  # one home for the score (§5.10)
    assert ready["status"] == "complete"
    assert ready["scope"] == "full"
    assert ready["policy"]["id"] == "nsa-pp-26-4956-v1"
    assert re.fullmatch(r"[0-9a-f]{64}", ready["policy"]["sha256"])
    assert ready["document"] == "included"
    assert set(ready["quantum"]) == {"shor_vulnerable", "pq", "symmetric"}
    assert set(ready["counts"]) <= CLASSES
    assert set(ready["by_function"]) <= FUNCTIONS
    assert all(set(v) <= CLASSES for v in ready["by_function"].values())
    assert isinstance(out.score, int)


@pytest.mark.parametrize("scope", ["full", "changed-files"])
def test_scope_is_copied_through(neutral_dir, scope):
    root = py_repo(neutral_dir, "return hashlib.sha256(data)")
    assert scan(root, scope=scope).pqc_readiness["scope"] == scope


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_failed_or_partial_scores_zero(neutral_dir, status):
    """D8: failure is never ready, even when every item found is ready."""
    root, _ = go_repo(neutral_dir, '\t"crypto/mlkem"', "mlkem.GenerateKey1024()")
    out = scan(root, status=status)
    assert out.pqc_readiness["status"] == status
    assert out.score == 0


def _mlkem_go(n: int) -> dict[str, str]:
    return {f"kem{n}.go": f"package kem\n\nimport \"crypto/mlkem\"\n\nfunc K{n}() {{\n"
                          "\t_, _ = mlkem.GenerateKey1024()\n}\n"}


def _rsa_py(n: int) -> dict[str, str]:
    return {f"app/rsa{n}.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
                              "KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"}


@pytest.mark.parametrize(("ready", "not_ready", "score"), [
    (0, 0, 100), (1, 0, 100), (0, 1, 0), (1, 1, 50), (1, 2, 33), (2, 1, 67), (1, 7, 13),
])
def test_score_half_up_over_in_scope_units(neutral_dir, ready, not_ready, score):
    files: dict[str, str] = {"app/main.py": "print('hello')\n"}
    for n in range(ready):
        files |= _mlkem_go(n)
    for n in range(not_ready):
        files |= _rsa_py(n)
    out = scan(write(neutral_dir / "repo", files))
    assert out.pqc_readiness["ready"] == ready
    assert out.pqc_readiness["not_ready"] == not_ready
    assert out.pqc_readiness["in_scope_total"] == ready + not_ready
    assert out.score == score


def test_one_unit_per_asset_and_file(neutral_dir):
    call = "KEY{} = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    head = "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
    root = write(neutral_dir / "repo", {
        "app/a.py": head + "".join(call.format(i) for i in range(3)),
        "app/b.py": head + call.format(9),
    })
    out = scan(root)
    assert len(out.findings) == 4  # findings stay per line
    assert out.pqc_readiness["in_scope_total"] == 2  # units: (bom-ref, file)
    assert out.pqc_readiness["not_ready"] == 2


def test_counts_cover_every_item_score_only_in_scope(neutral_dir):
    root = py_repo(
        neutral_dir,
        "_ = hashlib.md5(data)",
        "_ = hashlib.sha256(data)",
        "_ = AESGCM.generate_key(bit_length=256)",
        "return rsa.generate_private_key(public_exponent=65537, key_size=2048)",
    )
    ready = scan(root).pqc_readiness
    assert ready["in_scope_total"] == 1
    assert ready["counts"]["broken"] == 1
    assert ready["by_function"]["hash"]["broken"] == 1
    assert ready["by_function"]["hash"]["not_approved"] == 1
    assert ready["by_function"]["symmetric"]["cnsa2"] == 1
    assert ready["by_function"]["key_establishment"]["not_approved"] == 1
    assert ready["quantum"]["symmetric"] == 3
    assert ready["quantum"]["shor_vulnerable"] == 1


def test_shor_vulnerable_key_establishment_counts_ke_and_protocol_only(neutral_dir):
    root = write(neutral_dir / "repo", {
        **_rsa_py(0),
        **_mlkem_go(0),
        "agree.go": "package kem\n\nimport (\n\t\"crypto/ecdh\"\n\t\"crypto/rand\"\n)\n\n"
                    "func A() {\n\t_, _ = ecdh.P256().GenerateKey(rand.Reader)\n}\n",
        "sign.go": "package kem\n\nimport (\n\t\"crypto/ed25519\"\n\t\"crypto/rand\"\n)\n\n"
                   "func S() {\n\t_, _, _ = ed25519.GenerateKey(rand.Reader)\n}\n",
        "nginx.conf": "server {\n    ssl_protocols TLSv1;\n}\n",
    })
    ready = scan(root).pqc_readiness
    assert ready["shor_vulnerable_key_establishment"] == 3  # RSA, ECDH, TLS 1.0
    assert ready["in_scope_total"] == 5


@pytest.mark.parametrize(("bad", "listed"), [(50, 50), (51, 50), (60, 50), (1, 1)])
def test_incomplete_sources_capped_at_50_with_total(neutral_dir, bad, listed):
    files = {f"svc{n:02d}/package-lock.json": "{ not json" for n in range(bad)}
    ready = scan(write(neutral_dir / "repo", files)).pqc_readiness
    assert ready["incomplete_sources_total"] == bad
    assert len(ready["incomplete_sources"]) == listed


def test_library_count(neutral_dir):
    lock = ('{"name": "s", "lockfileVersion": 3, "packages": {'
            '"": {"name": "s", "dependencies": {"node-forge": "1.3.1", "left-pad": "1.3.0"}},'
            '"node_modules/node-forge": {"version": "1.3.1"},'
            '"node_modules/left-pad": {"version": "1.3.0"}}}')
    root = write(neutral_dir / "repo", {
        "package.json": '{"name": "s", "dependencies": {"node-forge": "1.3.1", "left-pad": "1.3.0"}}',
        "package-lock.json": lock,
    })
    out = scan(root)
    assert out.pqc_readiness["libraries"] == 2
    assert out.findings == []  # presence is not use (§5.4)
