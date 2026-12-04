"""0110 round 2, #4 / D32 (RED): a CA bundle raises one finding for the file (§5.9.9).

Found by scanning WordPress: its vendored CA trust bundle gave one finding per root (118 for
one file). Pinned here:
- a file holding two or more CA certificates (basicConstraints CA, roots and intermediates)
  raises ONE finding for the file: the title names it a bundle and gives the number of
  certificates; the description counts the certificates per class and the SHA-1-signed ones;
  the severity is the worst certificate's; the line is the first certificate's BEGIN line;
  the references cite every certificate asset;
- every certificate stays its own CycloneDX asset and counts in readiness exactly as when each
  sits in a file of its own;
- one CA certificate, leaf certificates (no CA), or one CA beside a leaf: unchanged, one
  finding per certificate at its own line.

Certificates are generated here with `cryptography`; the SHA-1-signed root is an RSA
certificate whose signature OID is rewritten (same DER length), because `cryptography` refuses
to sign with SHA-1. The signature is never verified by the agent.
"""

from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.offline.verdict import SEVERITIES
from shared.tools.file_scanner import clear_caches, tree_files

START = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
# DER of the two signature OIDs: same length, so the rewrite keeps every TLV length valid.
SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")
SHA1_RSA = bytes.fromhex("06092a864886f70d010105")
BUNDLE = "vendor-certs/ca-bundle.crt"
HEADER = "##\n## Bundle of CA Root Certificates (synthetic)\n##\n\n"

# --------------------------------------------------------------------------- certificates


@pytest.fixture(scope="module")
def keys() -> dict[str, Any]:
    return {
        "rsa2048": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "rsa1024": rsa.generate_private_key(public_exponent=65537, key_size=1024),
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "p384": ec.generate_private_key(ec.SECP384R1()),
    }


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(key: Any, *, cn: str, days: int, ca: bool = True, issuer: Any = None,
          digest: Any = hashes.SHA256) -> x509.Certificate:
    """Self-signed unless `issuer` is given; `days` shifts the validity, so two certificates of
    the same shape are two assets (asset ids are content-derived)."""
    begin = START + datetime.timedelta(days=days)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(_name("Other Root" if issuer else cn))
        .public_key(key.public_key()).serial_number(1000 + days)
        .not_valid_before(begin).not_valid_after(begin + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer or key, digest())
    )


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _sha1_rsa_pem(key: Any, *, cn: str, days: int) -> str:
    der = _cert(key, cn=cn, days=days).public_bytes(serialization.Encoding.DER)
    assert der.count(SHA256_RSA) == 2
    patched = x509.load_der_x509_certificate(der.replace(SHA256_RSA, SHA1_RSA))
    assert patched.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA1
    return _pem(patched)


def _bundle_pems(keys: dict[str, Any]) -> list[str]:
    """Seven CA certificates: a P-384 root first (the mildest), four SHA-1-signed RSA-2048
    roots, an RSA-1024 root (the worst) and a P-256 intermediate (CA, issued by another key).
    Four SHA-1 roots, so the count is a number no policy wording ("CNSA 2.0", "SHA-1") holds."""
    return [
        _pem(_cert(keys["p384"], cn="EC Root", days=4, digest=hashes.SHA384)),
        _sha1_rsa_pem(keys["rsa2048"], cn="Legacy Root A", days=1),
        _pem(_cert(keys["rsa1024"], cn="Small Root", days=2)),
        _sha1_rsa_pem(keys["rsa2048"], cn="Legacy Root B", days=3),
        _sha1_rsa_pem(keys["rsa2048"], cn="Legacy Root C", days=6),
        _sha1_rsa_pem(keys["rsa2048"], cn="Legacy Root D", days=7),
        _pem(_cert(keys["p256"], cn="EC Intermediate", days=5, issuer=keys["p384"])),
    ]


def _bundle_text(pems: list[str]) -> str:
    """ca-bundle.crt layout: a header, then per certificate a name, an underline and the PEM."""
    parts = [HEADER]
    for n, pem in enumerate(pems):
        parts.append(f"Root {n}\n=======\n{pem}\n")
    return "".join(parts)


# --------------------------------------------------------------------------- scanning


def _repo(neutral_dir: Path, name: str, files: dict[str, str]) -> Path:
    root = neutral_dir.resolve() / name
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path) -> Any:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return assemble(inv, load_policy(), scope="full", status="complete")


def _begin_lines(text: str) -> list[int]:
    return [n for n, line in enumerate(text.splitlines(), 1)
            if line.startswith("-----BEGIN CERTIFICATE")]


def _cert_assets(doc: dict, rel: str) -> list[dict]:
    return [c for c in doc.get("components", [])
            if c.get("type") == "cryptographic-asset"
            and (c.get("cryptoProperties") or {}).get("assetType") == "certificate"
            and any(o.get("location") == rel
                    for o in (c.get("evidence") or {}).get("occurrences") or [])]


def _prop(component: dict, name: str) -> str | None:
    return next((p["value"] for p in component.get("properties", []) if p["name"] == name), None)


def _in_file(out: Any, rel: str) -> list[dict]:
    return [f for f in out.findings if f["file_path"] == rel]


def _count(number: int) -> re.Pattern[str]:
    """`number` standing alone: no digit, `.` or `-` beside it (not "CNSA 2.0", not "SHA-1")."""
    return re.compile(rf"(?<![\d.\-]){number}(?![\d.\-])")


def _worst(severities: list[str]) -> str:
    return max(severities, key=SEVERITIES.index)


def _readiness_view(block: dict) -> dict:
    keys = ("in_scope_total", "ready", "not_ready", "counts", "by_function", "quantum",
            "shor_vulnerable_key_establishment")
    return {k: block[k] for k in keys}


# --------------------------------------------------------------------------- the bundle


@pytest.fixture(scope="module")
def bundle(keys: dict[str, Any]) -> dict[str, Any]:
    """The bundle's certificates, generated once per module."""
    return {"pems": _bundle_pems(keys)}


def test_ca_bundle_raises_one_finding_for_the_file(neutral_dir: Path,
                                                   bundle: dict[str, Any]) -> None:
    pems = bundle["pems"]
    text = _bundle_text(pems)
    out = _scan(_repo(neutral_dir, "repo", {BUNDLE: text}))
    assets = _cert_assets(out.document, BUNDLE)
    assert len(assets) == len(pems)  # precondition: seven distinct certificate assets

    findings = _in_file(out, BUNDLE)
    assert len(findings) == 1, [(f["line_start"], f["title"]) for f in findings]
    finding = findings[0]
    assert "bundle" in finding["title"].lower(), finding["title"]
    assert _count(len(pems)).search(finding["title"]), finding["title"]
    assert finding["line_start"] == _begin_lines(text)[0] == 7
    assert finding["category"] == "pqc.certificate"
    refs = set(finding["references"])
    assert {f"cbom:{a['bom-ref']}" for a in assets} <= refs, sorted(refs)


def test_ca_bundle_finding_counts_classes_and_sha1(neutral_dir: Path,
                                                   bundle: dict[str, Any]) -> None:
    pems = bundle["pems"]
    out = _scan(_repo(neutral_dir, "repo", {BUNDLE: _bundle_text(pems)}))
    findings = _in_file(out, BUNDLE)
    assert len(findings) == 1, [(f["line_start"], f["title"]) for f in findings]
    finding = findings[0]
    lines = finding["description"].splitlines()
    sha1 = [line for line in lines if re.search(r"sha-?1(?!\d)", line, re.IGNORECASE)]
    assert any(_count(4).search(line) for line in sha1), finding["description"]

    policy = load_policy()
    classes: dict[str, int] = {}
    for asset in _cert_assets(out.document, BUNDLE):
        cls = _prop(asset, "vulture:pqc_class")
        assert cls is not None, asset["bom-ref"]
        classes[cls] = classes.get(cls, 0) + 1
    counted = {cls: n for cls, n in classes.items() if n >= 3}  # 1 and 2 occur in the wording
    assert counted, classes  # precondition: some class has a count to look for
    for cls, count in counted.items():
        names = (cls.lower(), cls.replace("_", " ").lower(), policy.class_label(cls).lower())
        hit = [line for line in lines if any(n in line.lower() for n in names)
               and _count(count).search(line)]
        assert hit, (cls, count, finding["description"])


def test_ca_bundle_severity_is_the_worst_certificate(neutral_dir: Path,
                                                     bundle: dict[str, Any]) -> None:
    pems = bundle["pems"]
    out = _scan(_repo(neutral_dir, "repo", {BUNDLE: _bundle_text(pems)}))
    alone = [_scan(_repo(neutral_dir, f"alone{n}", {"pki/one.pem": pem}))
             for n, pem in enumerate(pems)]
    severities = [f["severity"] for one in alone for f in one.findings]
    assert len(severities) == len(pems)  # every certificate raises on its own
    assert severities[0] != _worst(severities)  # the first certificate is not the worst
    findings = _in_file(out, BUNDLE)
    assert len(findings) == 1, [(f["line_start"], f["severity"]) for f in findings]
    assert findings[0]["severity"] == _worst(severities), severities


def test_ca_bundle_readiness_counts_every_certificate(neutral_dir: Path,
                                                      bundle: dict[str, Any]) -> None:
    """Guard: one unit per certificate, as when each sits in a file of its own."""
    pems = bundle["pems"]
    together = _scan(_repo(neutral_dir, "together", {BUNDLE: _bundle_text(pems)}))
    apart = _scan(_repo(neutral_dir, "apart",
                        {f"pki/cert{n}.pem": pem for n, pem in enumerate(pems)}))
    assert together.pqc_readiness["in_scope_total"] == len(pems)
    assert _readiness_view(together.pqc_readiness) == _readiness_view(apart.pqc_readiness)


def test_two_intermediates_are_a_bundle(neutral_dir: Path, keys: dict[str, Any]) -> None:
    """basicConstraints CA decides, not self-signing."""
    pems = [_pem(_cert(keys["p256"], cn="Issuing CA 1", days=11, issuer=keys["p384"])),
            _pem(_cert(keys["rsa2048"], cn="Issuing CA 2", days=12, issuer=keys["p384"]))]
    text = _bundle_text(pems)
    out = _scan(_repo(neutral_dir, "repo", {"pki/intermediates.pem": text}))
    findings = _in_file(out, "pki/intermediates.pem")
    assert len(findings) == 1, [(f["line_start"], f["title"]) for f in findings]
    assert "bundle" in findings[0]["title"].lower()
    assert findings[0]["line_start"] == _begin_lines(text)[0]


# --------------------------------------------------------------------------- unchanged shapes


def _per_certificate(out: Any, rel: str, text: str) -> None:
    findings = _in_file(out, rel)
    assert sorted(f["line_start"] for f in findings) == _begin_lines(text)
    assert all("bundle" not in f["title"].lower() for f in findings)
    assert all(f["title"].startswith("Certificate:") for f in findings)


def test_single_ca_certificate_keeps_its_finding(neutral_dir: Path, keys: dict[str, Any]) -> None:
    text = HEADER + _pem(_cert(keys["rsa2048"], cn="Only Root", days=21))
    out = _scan(_repo(neutral_dir, "repo", {"pki/root.pem": text}))
    _per_certificate(out, "pki/root.pem", text)


def test_leaf_chain_keeps_one_finding_per_certificate(neutral_dir: Path,
                                                      keys: dict[str, Any]) -> None:
    pems = [_pem(_cert(keys["rsa2048"], cn="api", days=31, ca=False, issuer=keys["p384"])),
            _pem(_cert(keys["p256"], cn="web", days=32, ca=False, issuer=keys["p384"]))]
    text = _bundle_text(pems)
    out = _scan(_repo(neutral_dir, "repo", {"deploy/chain.pem": text}))
    _per_certificate(out, "deploy/chain.pem", text)


def test_one_ca_beside_a_leaf_is_not_a_bundle(neutral_dir: Path, keys: dict[str, Any]) -> None:
    pems = [_pem(_cert(keys["rsa2048"], cn="api", days=41, ca=False, issuer=keys["p384"])),
            _pem(_cert(keys["p256"], cn="Issuing CA", days=42, issuer=keys["p384"]))]
    text = _bundle_text(pems)
    out = _scan(_repo(neutral_dir, "repo", {"deploy/fullchain.pem": text}))
    _per_certificate(out, "deploy/fullchain.pem", text)


def test_findings_stay_unique_per_check_category_file_line(neutral_dir: Path,
                                                           bundle: dict[str, Any]) -> None:
    out = _scan(_repo(neutral_dir, "repo", {BUNDLE: _bundle_text(bundle["pems"]),
                                            "pki/root.pem": bundle["pems"][1]}))
    keys = [(f["check_id"], f["category"], f["file_path"], f["line_start"]) for f in out.findings]
    assert len(keys) == len(set(keys))
    assert len(_in_file(out, BUNDLE)) == 1
    assert len(_in_file(out, "pki/root.pem")) == 1
