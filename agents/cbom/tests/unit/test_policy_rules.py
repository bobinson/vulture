"""0110 combination rules, severity and finding shape (design §5.9.6-§5.9.9; D10-D14, D16).

Rules V1, V2, C1, C2, T1, T2, T3 and H1 each get their own table (§10.2). Items use the
vocabulary documented in `test_matrix_rows.py`. Pinned here as well:
- A certificate is one item, function `certificate`, `source_kind` `"certificate"`, family and
  parameter of its subject key, whose `parts` are the subject key, the signature algorithm and
  the signature's hash (none for a pure post-quantum signature).
- A self-signed CA root (`basicConstraints CA=true`) has `source_kind` `"ca_root"`; the design
  gives `CryptoItem` no other field that could carry it.
"""

import json
import re
import shutil
from pathlib import Path

import pytest

from cbom_agent.core.assemble import assemble
from cbom_agent.core.model import CryptoItem, Inventory
from cbom_agent.core.policy import load_policy

POLICY_FILE = Path(__file__).resolve().parents[2] / "cbom_agent" / "data" / "pqc_policy.json"
ADVISORY_FILE = POLICY_FILE.with_name("pp-26-4956.txt")
ANY = object()  # severity left unpinned where the §5.9.8 table and D11 read differently

FOOTNOTE_2 = "the key establishment mechanism must be separately configured"
ACTION_5 = "Do not leave non-PQC defaults in place."
FOOTNOTE_3 = "2K may be required for legacy support in certain instances."
ACTION_3_REF = "nsa:pp-26-4956:action-3"
ACTION_3_TEXT = "P-384 as the base size for roots"
PQ_LOW_TEXT = "post-quantum, but not the CNSA 2.0 parameter set"
SIZE_TEXT = "quantum-vulnerable; size not visible"
RESTRICTED_TEXT = "confirm the use"
FULL_NOT_APPROVED = "not approved in CNSA 2.0 or CNSA 1.0"
CLASS_WORDS = ("cnsa", "not_approved", "not approved", "broken", "interim", "approved", "ready")


def item(
    family: str,
    parameter: str | None = None,
    *,
    function: str | None = None,
    primitive: str | None = None,
    parts: tuple = (),
    source_kind: str = "code",
    path: str = "src/app.py",
    line: int = 10,
) -> CryptoItem:
    return CryptoItem(
        family=family,
        parameter=parameter,
        primitive=primitive,
        function=function,
        source_kind=source_kind,
        path=path,
        line=line,
        evidence=f"{family} {parameter or ''}".strip(),
        library=None,
        parts=tuple(parts),
    )


def inventory(items: list[CryptoItem]) -> Inventory:
    return Inventory(
        items=list(items),
        libraries=[],
        owners={},
        not_scanned=[],
        complete=True,
        long_lines_skipped=0,
    )


def kex(family: str, parameter: str | None = None) -> CryptoItem:
    if family == "rsa":
        return item(family, parameter, function="key_establishment", primitive="pke")
    primitive = "kem" if family in ("ml-kem", "kyber") else "key-agree"
    return item(family, parameter, function="key_establishment", primitive=primitive)


def sig(family: str, parameter: str | None = None) -> CryptoItem:
    return item(family, parameter, function="signature", primitive="signature")


def sym(family: str, parameter: str | None = None, primitive: str = "block-cipher") -> CryptoItem:
    return item(family, parameter, function="symmetric", primitive=primitive)


def hsh(family: str) -> CryptoItem:
    return item(family, None, function="hash", primitive="hash")


def kdf(family: str) -> CryptoItem:
    return item(family, None, function="kdf", primitive="kdf")


def hybrid(name: str, *parts: CryptoItem) -> CryptoItem:
    return item("hybrid", name, function="key_establishment", primitive="kem", parts=parts)


def tls(
    version: str, *parts: CryptoItem, path: str = "conf/nginx.conf"
) -> CryptoItem:
    return item("tls", version, function="protocol", source_kind="config", path=path,
                parts=parts)


def cert(key: CryptoItem, *rest: CryptoItem, root: bool = False) -> CryptoItem:
    return item(
        key.family,
        key.parameter,
        function="certificate",
        source_kind="ca_root" if root else "certificate",
        path="certs/server.pem",
        line=1,
        parts=(key, *rest),
    )


def rsa_cert(bits: str, hash_family: str = "sha-256", *, root: bool = False) -> CryptoItem:
    return cert(sig("rsa", bits), sig("rsa", bits), hsh(hash_family), root=root)


def ec_cert(curve: str, hash_family: str = "sha-384", *, root: bool = False) -> CryptoItem:
    return cert(sig("ecdsa", curve), sig("ecdsa", curve), hsh(hash_family), root=root)


S256_384 = (sym("aes", "256", "ae"), hsh("sha-384"))
S128_256 = (sym("aes", "128", "ae"), hsh("sha-256"))
SCHACHA = (sym("chacha20", None, "ae"), hsh("sha-256"))
H_APPROVED = hybrid("SecP384r1MLKEM1024", kex("ml-kem", "1024"), kex("ecdh", "P-384"))
H_P521 = hybrid("SecP521r1MLKEM1024", kex("ml-kem", "1024"), kex("ecdh", "P-521"))
H_X25519_768 = hybrid("X25519MLKEM768", kex("x25519"), kex("ml-kem", "768"))
H_X25519_1024 = hybrid("X25519MLKEM1024", kex("x25519"), kex("ml-kem", "1024"))
H_P384_768 = hybrid("SecP384r1MLKEM768", kex("ml-kem", "768"), kex("ecdh", "P-384"))
H_P256_768 = hybrid("SecP256r1MLKEM768", kex("ecdh", "P-256"), kex("ml-kem", "768"))
H_KYBER = hybrid("X25519Kyber768Draft00", kex("x25519"), kex("kyber", "768"))
TLS12_TABLE_II = (kex("ecdh", "P-384"), sig("rsa", "3072"), *S256_384)


@pytest.fixture(scope="module")
def policy():
    return load_policy()


def _assemble(policy, items: list[CryptoItem]):
    return assemble(inventory(items), policy, scope="full", status="complete")


def _one(policy, built: CryptoItem) -> dict:
    findings = _assemble(policy, [built]).findings
    assert len(findings) == 1, findings
    return findings[0]


def _text(finding: dict) -> str:
    return f"{finding.get('description', '')}\n{finding.get('recommendation', '')}"


def _ids(value):
    return f"{value.family}-{value.parameter}" if isinstance(value, CryptoItem) else str(value)


# --------------------------------------------------------------------------- V1


@pytest.mark.parametrize(
    ("built", "cls"),
    [
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kex("ecdh")), "unknown",
                     id="unknown+ready->unknown"),
        pytest.param(hybrid("h", kex("ml-kem", "768"), kex("ecdh")), "not_approved",
                     id="unknown+not_ready->not_ready"),
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kex("ecdh", "P-384")), "cnsa1_interim",
                     id="cnsa2+interim->interim"),
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kex("ecdh", "P-256")), "not_approved",
                     id="cnsa2+not_approved"),
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kex("rsa", "1024")), "broken",
                     id="cnsa2+broken"),
        pytest.param(hybrid("h", kex("rsa", "1024"), kex("ecdh", "P-256")), "broken",
                     id="broken<not_approved"),
        pytest.param(hybrid("h", kex("ecdh", "P-384"), kex("ecdh", "P-256")), "not_approved",
                     id="not_approved<interim"),
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kex("kyber", "1024")), "not_approved",
                     id="cnsa2+kyber"),
        pytest.param(hybrid("h", kex("ml-kem", "1024"), kdf("hkdf")), "cnsa2",
                     id="not_covered_ignored"),
        pytest.param(hybrid("h", kdf("hkdf"), item("hmac", function="mac", primitive="mac")),
                     "not_covered", id="all_not_covered"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("lms", "SHA-256/192")), "cnsa2_restricted",
                     id="restricted+cnsa2->restricted"),
        pytest.param(cert(sig("rsa"), sig("lms", "SHA-256/192")), "unknown",
                     id="restricted+unknown->unknown"),
        pytest.param(tls("1.3", H_APPROVED, kex("ml-kem", "1024"), *S256_384), "hybrid_approved",
                     id="hybrid_approved<cnsa2"),
    ],
)
def test_v1_worse_of_several_parts(policy, built, cls):
    assert policy.classify(built).cls == cls


# --------------------------------------------------------------------------- V2


@pytest.mark.parametrize(
    ("built", "cls", "quantum", "row"),
    [
        (sig("dsa"), "not_approved", "shor_vulnerable", 28),
        (sig("eddsa"), "not_approved", "shor_vulnerable", 27),
        (kex("x25519"), "not_approved", "shor_vulnerable", 26),
        (kex("x448"), "not_approved", "shor_vulnerable", 26),
        (item("bls", None, primitive="signature"), "not_approved", "shor_vulnerable", 38),
        (sig("slh-dsa"), "not_approved", "pq", 16),
        (kex("kyber"), "not_approved", "pq", 17),
        (sig("dilithium"), "not_approved", "pq", 18),
        (sig("lms"), "cnsa2_restricted", "pq", 15),
        (sym("3des"), "broken", "symmetric", 4),
        (hsh("md5"), "broken", "symmetric", 9),
    ],
    ids=_ids,
)
def test_v2_single_class_family_applies_without_parameter(policy, built, cls, quantum, row):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum, verdict.row_ids) == (cls, quantum, (row,))


@pytest.mark.parametrize(
    ("built", "function"),
    [
        (kex("rsa"), "key_establishment"),
        (sig("rsa"), "signature"),
        (sig("ecdsa"), "signature"),
        (kex("ecdh"), "key_establishment"),
        (kex("dh"), "key_establishment"),
    ],
    ids=_ids,
)
def test_v2_shor_family_with_unseen_size_is_unknown_low(policy, built, function):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum, verdict.severity) == ("unknown", "shor_vulnerable", "low")
    finding = _one(policy, built)
    assert finding["severity"] == "low"
    assert finding["check_id"] == f"cbom.{function}.{built.family}"
    assert SIZE_TEXT in finding["description"]
    readiness = _assemble(policy, [built]).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"]) == (0, 1)


@pytest.mark.parametrize(
    ("built", "quantum"),
    [(kex("ml-kem"), "pq"), (sig("ml-dsa"), "pq"), (sym("aes"), "symmetric")],
    ids=_ids,
)
def test_v2_non_shor_family_with_unseen_parameter_is_unknown_without_finding(
    policy, built, quantum
):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum, verdict.severity) == ("unknown", quantum, None)
    assert _assemble(policy, [built]).findings == []


def test_v2_unknown_in_scope_counts_not_ready(policy):
    readiness = _assemble(policy, [kex("ml-kem")]).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"], readiness["in_scope_total"]) == (0, 1, 1)


# --------------------------------------------------------------------------- quantum


@pytest.mark.parametrize(
    ("built", "quantum"),
    [
        pytest.param(H_APPROVED, "pq", id="hybrid->pq"),
        pytest.param(hybrid("h", kex("ml-kem", "768"), kex("x25519")), "pq", id="ssh-hybrid->pq"),
        pytest.param(tls("1.3", kex("ml-kem", "1024"), H_APPROVED, *S256_384), "pq",
                     id="tls-all-groups-pq"),
        pytest.param(tls("1.3", kex("ml-kem", "1024"), kex("ecdh", "P-384"), *S256_384),
                     "shor_vulnerable", id="tls-one-classical-group"),
        pytest.param(tls("1.3", *S256_384), "shor_vulnerable", id="tls-groups-not-visible"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("ml-dsa", "87")), "pq", id="cert-pq"),
        pytest.param(rsa_cert("3072", "sha-384"), "shor_vulnerable", id="cert-rsa"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("rsa", "3072"), hsh("sha-384")),
                     "shor_vulnerable", id="cert-mixed"),
    ],
)
def test_quantum_of_a_combination(policy, built, quantum):
    assert policy.classify(built).quantum == quantum


# --------------------------------------------------------------------------- C1


@pytest.mark.parametrize(
    ("built", "cls", "quantum", "severity"),
    [
        pytest.param(rsa_cert("2048"), "not_approved", "shor_vulnerable", "medium", id="rsa2048"),
        pytest.param(rsa_cert("3072", "sha-384"), "cnsa1_interim", "shor_vulnerable", "low",
                     id="rsa3072-sha384"),
        pytest.param(rsa_cert("3072", "sha-256"), "not_approved", "shor_vulnerable", "medium",
                     id="rsa3072-sha256"),
        pytest.param(rsa_cert("3072", "md5"), "broken", "shor_vulnerable", "high",
                     id="rsa3072-md5"),
        pytest.param(rsa_cert("3072", "sha-1"), "broken", "shor_vulnerable", "high",
                     id="rsa3072-sha1"),
        pytest.param(rsa_cert("1024", "sha-384"), "broken", "shor_vulnerable", "high",
                     id="rsa1024"),
        pytest.param(ec_cert("P-384"), "cnsa1_interim", "shor_vulnerable", "low", id="p384"),
        pytest.param(ec_cert("P-521", "sha-512"), "cnsa1_interim", "shor_vulnerable", "low",
                     id="p521"),
        pytest.param(ec_cert("P-256", "sha-256"), "not_approved", "shor_vulnerable", "medium",
                     id="p256"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("ml-dsa", "87")), "cnsa2", "pq", None,
                     id="mldsa87"),
        pytest.param(cert(sig("ml-dsa", "65"), sig("ml-dsa", "65")), "not_approved", "pq", "low",
                     id="mldsa65"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("lms", "SHA-256/192")), "cnsa2_restricted",
                     "pq", "info", id="lms-signed"),
        pytest.param(cert(sig("rsa"), sig("rsa"), hsh("sha-384")), "unknown", "shor_vulnerable",
                     "low", id="rsa-unparseable"),
    ],
)
def test_c1_certificates(policy, built, cls, quantum, severity):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum, verdict.severity) == (cls, quantum, severity)


@pytest.mark.parametrize(
    "built",
    [rsa_cert("2048"), rsa_cert("3072", "md5"), ec_cert("P-256", "sha-256"), rsa_cert("1024")],
    ids=lambda c: f"{c.parameter}-{c.parts[-1].family}",
)
def test_c1_one_finding_per_certificate_with_pqc_category(policy, built):
    finding = _one(policy, built)
    assert finding["check_id"] == f"cbom.certificate.{built.family}"
    assert finding["category"] == "pqc.certificate"


@pytest.mark.parametrize(
    ("built", "interim"),
    [
        pytest.param(rsa_cert("2048"), True, id="rsa2048-both-columns"),
        pytest.param(rsa_cert("1024"), True, id="rsa1024-both-columns"),
        pytest.param(rsa_cert("3072", "sha-384"), False, id="interim-target-only"),
        pytest.param(cert(sig("ml-dsa", "65"), sig("ml-dsa", "65")), False, id="pq-target-only"),
    ],
)
def test_c1_certificate_recommendation_columns(policy, built, interim):
    # §5.9.7 `certificate` row: target always; the interim cell only for a classical
    # broken or not-approved certificate.
    text = policy.classify(built).recommendation
    assert "ML-DSA-87" in text
    assert ("signed with SHA-384" in text) is interim


def test_c1_ml_dsa_87_certificate_raises_no_finding_and_is_ready(policy):
    result = _assemble(policy, [cert(sig("ml-dsa", "87"), sig("ml-dsa", "87"))])
    assert result.findings == []
    assert (result.pqc_readiness["ready"], result.pqc_readiness["not_ready"]) == (1, 0)


# --------------------------------------------------------------------------- C2


@pytest.mark.parametrize(
    ("built", "fires", "footnote"),
    [
        pytest.param(rsa_cert("2048", root=True), True, True, id="root-rsa2048"),
        pytest.param(rsa_cert("3071", "sha-384", root=True), True, None, id="root-rsa3071"),
        pytest.param(ec_cert("P-256", "sha-256", root=True), True, None, id="root-p256"),
        pytest.param(ec_cert("brainpoolP384r1", root=True), True, None, id="root-brainpool"),
        pytest.param(rsa_cert("3072", "sha-384", root=True), False, False, id="root-rsa3072"),
        pytest.param(rsa_cert("4096", "sha-384", root=True), False, False, id="root-rsa4096"),
        pytest.param(ec_cert("P-384", root=True), False, False, id="root-p384"),
        pytest.param(ec_cert("P-521", "sha-512", root=True), False, False, id="root-p521"),
        pytest.param(cert(sig("ml-dsa", "87"), sig("ml-dsa", "87"), root=True), False, False,
                     id="root-mldsa87"),
        pytest.param(rsa_cert("2048"), False, False, id="intermediate-or-leaf-rsa2048"),
        pytest.param(ec_cert("P-256", "sha-256"), False, False, id="leaf-p256"),
    ],
)
def test_c2_ca_roots(policy, built, fires, footnote):
    findings = _assemble(policy, [built]).findings
    if built.family == "ml-dsa":
        assert findings == []
        return
    assert len(findings) == 1
    finding = findings[0]
    assert finding["check_id"] == f"cbom.certificate.{built.family}"
    assert (ACTION_3_REF in finding["references"]) is fires
    assert (ACTION_3_TEXT in _text(finding)) is fires
    if footnote is not None:  # §5.9.7 ca_root cell vs C2 "for RSA-2048": left open otherwise
        assert (FOOTNOTE_3 in _text(finding)) is footnote


# --------------------------------------------------------------------------- T1 (TLS 1.3)


@pytest.mark.parametrize(
    ("built", "cls", "quantum", "severity"),
    [
        pytest.param(tls("1.3", kex("ml-kem", "1024"), *S256_384), "cnsa2", "pq", None,
                     id="mlkem1024+aes256"),
        pytest.param(tls("1.3", H_APPROVED, *S256_384), "hybrid_approved", "pq", None,
                     id="hybrid-row40"),
        # Severity open: the table's `pq` column gives low, but D11 keeps that low for PQ
        # below the CNSA 2.0 parameter set, and here the PQ group is ML-KEM-1024.
        pytest.param(tls("1.3", kex("ml-kem", "1024"), *S256_384, *S128_256), "not_approved",
                     "pq", ANY, id="aes128-suite"),
        pytest.param(tls("1.3", kex("ml-kem", "1024"), *S256_384, *SCHACHA), "not_approved",
                     "pq", ANY, id="chacha-suite"),
        pytest.param(tls("1.3", kex("ml-kem", "1024")), "unknown", "pq", "low",
                     id="no-suite-list"),
        pytest.param(tls("1.3", *S256_384), "unknown", "shor_vulnerable", "low",
                     id="no-group-list"),
        pytest.param(tls("1.3"), "unknown", "shor_vulnerable", "low", id="nothing-visible"),
        pytest.param(tls("1.3", kex("x25519"), *S256_384), "not_approved", "shor_vulnerable",
                     "high", id="x25519"),
        pytest.param(tls("1.3", kex("ecdh", "P-384"), *S256_384), "cnsa1_interim",
                     "shor_vulnerable", "medium", id="p384"),
        pytest.param(tls("1.3", kex("dh", "ffdhe2048"), *S256_384), "not_approved",
                     "shor_vulnerable", "high", id="ffdhe2048"),
        pytest.param(tls("1.3", kex("ml-kem", "1024"), kex("ecdh", "P-256"), *S256_384),
                     "not_approved", "shor_vulnerable", "high", id="mlkem+p256"),
        pytest.param(tls("1.3", kex("ml-kem", "512"), *S256_384), "not_approved", "pq", "low",
                     id="mlkem512"),
    ],
)
def test_t1_tls_1_3(policy, built, cls, quantum, severity):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum) == (cls, quantum)
    if severity is not ANY:
        assert verdict.severity == severity
    assert 43 in verdict.row_ids


def test_t1_no_group_list_finding_cites_footnote_2_and_action_5(policy):
    finding = _one(policy, tls("1.3", *S256_384))
    assert (finding["severity"], finding["check_id"]) == ("low", "cbom.protocol.tls")
    assert finding["category"] == "pqc.protocol"
    assert FOOTNOTE_2 in _text(finding)
    assert ACTION_5 in _text(finding)


def test_t1_no_suite_list_finding_names_the_missing_suite_list(policy):
    finding = _one(policy, tls("1.3", kex("ml-kem", "1024")))
    assert finding["severity"] == "low"
    assert "suite" in finding["description"].lower()


def test_t1_ready_settings_count_ready(policy):
    settings = [
        tls("1.3", kex("ml-kem", "1024"), *S256_384),
        tls("1.3", H_APPROVED, *S256_384, path="conf/b.conf"),
    ]
    readiness = _assemble(policy, settings).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"]) == (2, 0)


# --------------------------------------------------------------------------- T2 (TLS 1.2)


@pytest.mark.parametrize(
    ("parts", "cls"),
    [
        pytest.param(TLS12_TABLE_II, "cnsa1_interim", id="all-table-ii"),
        pytest.param((kex("dh", "modp3072"), sig("rsa", "3072"), *S256_384), "cnsa1_interim",
                     id="dhe3072"),
        pytest.param((kex("ecdh", "P-384"), sig("ecdsa", "P-384"), *S256_384), "cnsa1_interim",
                     id="ecdsa-p384-auth"),
        pytest.param((kex("ecdh", "P-384"), sig("rsa", "3072"), sym("rc4", None, "stream-cipher"),
                      hsh("sha-384")), "broken", id="rc4"),
        pytest.param((kex("ecdh", "P-384"), sig("rsa", "3072"), sym("3des"), hsh("sha-384")),
                     "broken", id="3des"),
        pytest.param((kex("ecdh", "P-384"), sig("rsa", "3072"), sym("aes", "128", "ae"),
                      hsh("sha-384")), "not_approved", id="aes128"),
        pytest.param((kex("ecdh", "P-256"), sig("rsa", "3072"), *S256_384), "not_approved",
                     id="p256"),
        pytest.param((kex("ecdh", "P-384"), sig("rsa", "3072"), sym("aes", "256", "ae"),
                      hsh("sha-256")), "not_approved", id="sha256"),
        pytest.param((kex("ecdh", "P-384"), sig("rsa", "2048"), *S256_384), "not_approved",
                     id="rsa2048-auth"),
        pytest.param((kex("dh", "ffdhe2048"), sig("rsa", "3072"), *S256_384), "not_approved",
                     id="dhe2048"),
    ],
)
def test_t2_tls_1_2(policy, parts, cls):
    verdict = policy.classify(tls("1.2", *parts))
    assert verdict.cls == cls
    assert 44 in verdict.row_ids


def test_t2_never_better_than_interim(policy):
    better = {"cnsa2", "cnsa2_restricted", "hybrid_approved"}
    built = tls("1.2", kex("ml-kem", "1024"), H_APPROVED, *S256_384)
    assert policy.classify(built).cls not in better


def test_t2_interim_finding_is_medium_protocol(policy):
    finding = _one(policy, tls("1.2", *TLS12_TABLE_II))
    assert (finding["severity"], finding["category"]) == ("medium", "pqc.protocol")
    assert finding["check_id"] == "cbom.protocol.tls"


# --------------------------------------------------------------------------- T3


@pytest.mark.parametrize(
    ("built", "row"),
    [
        pytest.param(tls("1.0", kex("ml-kem", "1024"), *S256_384), 45, id="tls1.0"),
        pytest.param(tls("1.1", *TLS12_TABLE_II), 45, id="tls1.1"),
        pytest.param(tls("1.1"), 45, id="tls1.1-bare"),
        pytest.param(tls("SSL3.0"), 46, id="ssl3"),
        pytest.param(tls("SSL2.0"), 46, id="ssl2"),
    ],
)
def test_t3_below_tls_1_2_is_broken_whatever_the_suites(policy, built, row):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.severity) == ("broken", "high")
    assert row in verdict.row_ids
    finding = _one(policy, built)
    assert finding["category"] == "CWE-327"
    assert finding["check_id"] == f"cbom.protocol.{built.family}"


# --------------------------------------------------------------------------- H1


@pytest.mark.parametrize(
    ("group", "cls", "row"),
    [
        pytest.param(H_APPROVED, "hybrid_approved", 40, id="P384+MLKEM1024"),
        pytest.param(H_P521, "hybrid_approved", 40, id="P521+MLKEM1024"),
        pytest.param(H_X25519_768, "not_approved", 41, id="X25519MLKEM768"),
        pytest.param(H_X25519_1024, "not_approved", 41, id="X25519+MLKEM1024"),
        pytest.param(H_P256_768, "not_approved", 41, id="SecP256r1MLKEM768"),
        pytest.param(H_P384_768, "not_approved", 41, id="P384+MLKEM768"),
        pytest.param(H_KYBER, "not_approved", 41, id="X25519Kyber768Draft00"),
    ],
)
def test_h1_hybrid_in_tls_1_3_group_setting(policy, group, cls, row):
    verdict = policy.classify(tls("1.3", group, *S256_384))
    assert (verdict.cls, verdict.quantum) == (cls, "pq")
    assert row in verdict.row_ids


@pytest.mark.parametrize(
    "group",
    [H_APPROVED, H_P521, H_X25519_768, H_KYBER],
    ids=lambda g: g.parameter,
)
def test_h1_hybrid_outside_tls_1_3_is_row_42_never_hybrid_approved(policy, group):
    verdict = policy.classify(group)
    assert verdict.cls != "hybrid_approved"
    assert verdict.quantum == "pq"
    assert 42 in verdict.row_ids


def test_h1_approved_parts_outside_tls_take_the_worst_part(policy):
    assert policy.classify(H_APPROVED).cls == "cnsa1_interim"


def test_h1_pre_standard_hybrid_is_low_with_target_only(policy):
    finding = _one(policy, tls("1.3", H_KYBER, *S256_384))
    assert finding["severity"] == "low"
    assert "ML-KEM-1024" in finding["recommendation"]
    assert "strongest approved classical options" not in finding["recommendation"]
    assert PQ_LOW_TEXT in finding["description"]


# --------------------------------------------------------------------------- severity (§5.9.8)


@pytest.mark.parametrize(
    ("built", "severity"),
    [
        pytest.param(kex("rsa", "1024"), "high", id="broken.key_establishment"),
        pytest.param(sig("rsa", "1024"), "high", id="broken.signature"),
        pytest.param(rsa_cert("1024"), "high", id="broken.certificate"),
        pytest.param(tls("1.0"), "high", id="broken.protocol"),
        pytest.param(kex("ecdh", "P-256"), "high", id="not_approved.key_establishment"),
        pytest.param(tls("1.3", kex("x25519"), *S256_384), "high", id="not_approved.protocol"),
        pytest.param(sig("ecdsa", "P-256"), "medium", id="not_approved.signature"),
        pytest.param(rsa_cert("2048"), "medium", id="not_approved.certificate"),
        pytest.param(kex("ml-kem", "512"), "low", id="not_approved.pq.key_establishment"),
        pytest.param(sig("ml-dsa", "44"), "low", id="not_approved.pq.signature"),
        pytest.param(kex("ecdh", "P-384"), "medium", id="cnsa1_interim.key_establishment"),
        pytest.param(tls("1.2", *TLS12_TABLE_II), "medium", id="cnsa1_interim.protocol"),
        pytest.param(sig("ecdsa", "P-384"), "low", id="cnsa1_interim.signature"),
        pytest.param(ec_cert("P-384"), "low", id="cnsa1_interim.certificate"),
        pytest.param(kex("rsa"), "low", id="unknown.shor"),
        pytest.param(kex("ml-kem"), None, id="unknown.pq"),
        pytest.param(sig("lms", "SHA-256/192"), "info", id="cnsa2_restricted.signature"),
        pytest.param(hsh("sha3-512"), "info", id="cnsa2_restricted.hash"),
        pytest.param(kex("ml-kem", "1024"), None, id="cnsa2"),
        pytest.param(tls("1.3", H_APPROVED, *S256_384), None, id="hybrid_approved"),
        pytest.param(kdf("hkdf"), None, id="not_covered"),
    ],
)
def test_default_severity_table(policy, built, severity):
    assert policy.classify(built).severity == severity


@pytest.mark.parametrize(
    ("built", "phrase"),
    [
        pytest.param(kex("ml-kem", "768"), PQ_LOW_TEXT, id="pq-low"),
        pytest.param(sig("slh-dsa", "SHA2-128s"), PQ_LOW_TEXT, id="slh-dsa"),
        pytest.param(kex("rsa"), SIZE_TEXT, id="size-not-visible"),
        pytest.param(sig("lms", "SHA-256/192"), RESTRICTED_TEXT, id="lms"),
        pytest.param(hsh("sha3-384"), RESTRICTED_TEXT, id="sha3-384"),
    ],
)
def test_severity_reason_text_in_description(policy, built, phrase):
    assert phrase in _one(policy, built)["description"]


# --------------------------------------------------------------------------- D10


@pytest.mark.parametrize(
    "built",
    [hsh("md5"), hsh("sha-1"), hsh("sha-256"), sym("aes", "128"), sym("des"),
     sym("aes", "256"), kdf("pbkdf2")],
    ids=_ids,
)
def test_d10_symmetric_hash_and_out_of_scope_items_raise_no_finding(policy, built):
    assert _assemble(policy, [built]).findings == []


@pytest.mark.parametrize("family", ["sha3-384", "sha3-512"])
def test_d10_restricted_hash_always_reported_at_info(policy, family):
    finding = _one(policy, hsh(family))
    assert finding["severity"] == "info"
    assert finding["check_id"] == f"cbom.hash.{family}"
    assert finding["category"] == "pqc.hash"


def test_d10_lms_reported_at_info(policy):
    finding = _one(policy, sig("lms", "SHA-256/192"))
    assert (finding["severity"], finding["check_id"]) == ("info", "cbom.signature.lms")
    assert finding["category"] == "pqc.signature"


# --------------------------------------------------------------------------- D16 finding shape


@pytest.mark.parametrize(
    ("built", "check_id", "category"),
    [
        (kex("rsa", "2048"), "cbom.key_establishment.rsa", "CWE-326"),
        (sig("rsa", "2048"), "cbom.signature.rsa", "CWE-326"),
        (kex("rsa", "1024"), "cbom.key_establishment.rsa", "CWE-326"),
        (kex("dh", "ffdhe2048"), "cbom.key_establishment.dh", "CWE-326"),
        (sig("ecdsa", "P-256"), "cbom.signature.ecdsa", "pqc.signature"),
        (kex("ecdh", "P-256"), "cbom.key_establishment.ecdh", "pqc.key_establishment"),
        (sig("eddsa", "Ed25519"), "cbom.signature.eddsa", "pqc.signature"),
        (tls("1.0"), "cbom.protocol.tls", "CWE-327"),
        (tls("1.3", kex("x25519"), *S256_384), "cbom.protocol.tls", "pqc.protocol"),
        (H_X25519_768, "cbom.key_establishment.hybrid", "pqc.key_establishment"),
    ],
    ids=_ids,
)
def test_d16_check_id_and_category(policy, built, check_id, category):
    finding = _one(policy, built)
    assert (finding["check_id"], finding["category"]) == (check_id, category)


def test_d16_title_names_family_and_parameter_only(policy):
    finding = _one(policy, kex("rsa", "2048"))
    title = finding["title"]
    assert "rsa" in title.lower()
    assert "2048" in title
    assert not [w for w in CLASS_WORDS if w in title.lower()]


@pytest.mark.parametrize(
    "built",
    [kex("ecdh", "P-256"), tls("1.0"), rsa_cert("2048"), sig("dsa", "2048")],
    ids=_ids,
)
def test_d16_title_has_no_class_word(policy, built):
    title = _one(policy, built)["title"].lower()
    assert not [w for w in CLASS_WORDS if w in title]


def test_d16_location_and_references(policy):
    finding = _one(policy, kex("rsa", "2048"))
    assert finding["file_path"] == "src/app.py"
    assert finding["line_start"] == 10
    refs = finding["references"]
    assert any(r.startswith("cbom:") for r in refs)
    assert "nsa:pp-26-4956:31" in refs


def test_d16_parameters_on_one_line_merge_into_one_sorted_title(policy):
    # Both row 31 (CWE-326): same (check_id, category, file, line) -> one finding.
    findings = _assemble(policy, [kex("rsa", "3071"), kex("rsa", "2048")]).findings
    assert len(findings) == 1
    title = findings[0]["title"]
    assert title.index("2048") < title.index("3071")


def test_d16_different_category_on_one_line_stays_two_findings(policy):
    # RSA-2048 is row 31 (CWE-326), RSA-4096 row 29 (pqc.key_establishment).
    findings = _assemble(policy, [kex("rsa", "4096"), kex("rsa", "2048")]).findings
    assert sorted(f["category"] for f in findings) == ["CWE-326", "pqc.key_establishment"]


def test_d16_same_family_on_two_lines_gives_two_findings(policy):
    items = [kex("rsa", "2048"), item("rsa", "2048", function="key_establishment",
                                      primitive="pke", line=11)]
    assert len(_assemble(policy, items).findings) == 2


def _edited_policy(neutral_dir: Path) -> Path:
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))

    def edit(node):
        if isinstance(node, dict):
            return {k: edit(v) for k, v in node.items()}
        if isinstance(node, list):
            return [edit(v) for v in node]
        return f"{node} (edited)" if isinstance(node, str) else node

    raw["replacements"] = edit(raw["replacements"])
    for row in raw["rows"]:
        if row.get("note"):
            row["note"] = f"{row['note']} (edited)"
    shutil.copyfile(ADVISORY_FILE, neutral_dir / ADVISORY_FILE.name)  # meta.source_file
    path = neutral_dir / "pqc_policy.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "built",
    [kex("rsa", "2048"), tls("1.3", kex("x25519"), *S256_384), rsa_cert("2048")],
    ids=_ids,
)
def test_d16_policy_text_edits_never_change_identity(policy, neutral_dir, built):
    edited = load_policy(_edited_policy(neutral_dir))
    before = _one(policy, built)
    after = _one(edited, built)
    for key in ("check_id", "title", "category", "file_path", "line_start"):
        assert before[key] == after[key], key
    assert before["recommendation"] != after["recommendation"]


# --------------------------------------------------------------------------- footnote 1 wording


@pytest.mark.parametrize(
    "built",
    [kex("rsa", "2048"), kex("ecdh", "P-256"), kex("x25519"), sig("dsa", "2048"),
     sig("eddsa", "Ed25519"), tls("1.3", kex("x25519"), *S256_384)],
    ids=_ids,
)
def test_not_approved_text_is_always_qualified(policy, built):
    text = _text(_one(policy, built))
    assert FULL_NOT_APPROVED in text
    bare = re.findall(r"not approved(?! in CNSA 2\.0 or CNSA 1\.0)", text, re.IGNORECASE)
    assert bare == []
