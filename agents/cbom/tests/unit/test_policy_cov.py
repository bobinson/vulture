"""Coverage of `cbom_agent.core.policy` / `model` paths the frozen suites reach only through
`assemble()` (function, category, reasons, references), plus loader and helper edges."""

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from cbom_agent.core.analyze import CbomConfig
from cbom_agent.core.assemble import Assembled
from cbom_agent.core.model import CryptoItem, Inventory, Library, NotScanned
from cbom_agent.core.policy import (
    DEFAULT_POLICY,
    Policy,
    PolicyError,
    bits,
    load_policy,
    norm,
)

ADVISORY = DEFAULT_POLICY.with_name("pp-26-4956.txt")
FOOTNOTE_2 = "the key establishment mechanism must be separately configured"
ACTION_5 = "Do not leave non-PQC defaults in place."


def item(family: str, parameter: str | None = None, *, function: str | None = None,
         primitive: str | None = None, parts: tuple[CryptoItem, ...] = (),
         source_kind: str = "code") -> CryptoItem:
    return CryptoItem(family=family, parameter=parameter, primitive=primitive,
                      function=function, source_kind=source_kind, path="a.py", line=3,
                      parts=tuple(parts))


def kex(family: str, parameter: str | None = None) -> CryptoItem:
    return item(family, parameter, function="key_establishment", primitive="key-agree")


def sig(family: str, parameter: str | None = None) -> CryptoItem:
    return item(family, parameter, function="signature", primitive="signature")


def tls(version: str | None, *parts: CryptoItem) -> CryptoItem:
    return item("tls", version, function="protocol", source_kind="config", parts=parts)


def cert(*parts: CryptoItem, root: bool = False, family: str = "rsa",
         parameter: str = "2048") -> CryptoItem:
    return item(family, parameter, function="certificate",
                source_kind="ca_root" if root else "certificate", parts=parts)


AES = item("aes", "256", function="symmetric", primitive="ae")
SHA384 = item("sha-384", function="hash", primitive="hash")


@pytest.fixture(scope="module")
def policy() -> Policy:
    return load_policy()


# ---------------------------------------------------------------------- model / stubs


def test_model_defaults_and_hashable() -> None:
    built = CryptoItem("rsa", "2048", "pke", None, "code", "a.py", 1)
    assert (built.evidence, built.library, built.parts) == ("", None, ())
    assert hash(built) == hash(CryptoItem("rsa", "2048", "pke", None, "code", "a.py", 1))
    inv = Inventory(items=[built], libraries=[Library("pypi", "x", "1", "pkg:pypi/x@1", "p")])
    assert (inv.owners, inv.not_scanned, inv.complete, inv.long_lines_skipped) == ({}, [], True, 0)
    entry = NotScanned("app/keys.py", "long_lines_skipped", "2")
    assert "app/keys.py" in repr(entry) and "long_lines_skipped" in repr(entry)


def test_config_defaults() -> None:
    config = CbomConfig()
    assert config.finding_functions == (
        "key_establishment", "signature", "certificate", "protocol")
    assert "tls" in config.detectors and config.ecosystems is None
    assert config.severity_overrides == {}


def test_assembled_holds_its_parts() -> None:
    assert Assembled([], {}, 0, None).document is None


# ---------------------------------------------------------------------- helpers


def test_norm_and_bits() -> None:
    assert norm("ML-KEM") == "mlkem" and norm(None) == ""
    assert bits("2048") == 2048 and bits("P-384") is None and bits("9" * 40) is None


# ---------------------------------------------------------------------- function / category


@pytest.mark.parametrize(
    ("built", "function"),
    [
        (item("bls", "BLS12-381", primitive="key-agree"), "key_establishment"),
        (item("bls"), "signature"),
        (item("elgamal", "2048"), "key_establishment"),
        (item("sm2"), "signature"),
        (item("falcon", "512", primitive="key-agree"), "signature"),
        (item("hmac"), "mac"),
        (item("rsa", "2048"), "key_establishment"),
        (item("rsa", "2048", primitive="signature"), "signature"),
        (item("mystery", primitive="hash"), "hash"),
        (item("mystery"), "key_establishment"),
        (cert(sig("rsa", "2048")), "certificate"),
    ],
    ids=lambda v: f"{v.family}-{v.primitive}" if isinstance(v, CryptoItem) else v,
)
def test_function_of(policy: Policy, built: CryptoItem, function: str) -> None:
    assert policy.function_of(built) == function
    assert policy.assess(built).function == function


@pytest.mark.parametrize(
    ("built", "category", "computed"),
    [
        (kex("rsa", "2048"), "CWE-326", False),
        (kex("ecdh", "P-256"), "pqc.key_establishment", False),
        (tls("1.0"), "CWE-327", False),
        (tls("1.3", kex("x25519"), AES, SHA384), "pqc.protocol", True),
        (cert(sig("rsa", "2048"), SHA384), "pqc.certificate", True),
        (kex("rsa"), "pqc.key_establishment", False),
        (item("hybrid", "X", function="key_establishment", parts=(kex("x25519"),)),
         "pqc.key_establishment", True),
    ],
    ids=lambda v: v.family if isinstance(v, CryptoItem) else str(v),
)
def test_category_and_computed(policy: Policy, built: CryptoItem, category: str, computed: bool) -> None:
    assessed = policy.assess(built)
    assert (assessed.category, assessed.computed) == (category, computed)


# ---------------------------------------------------------------------- reasons / references


def test_reasons_cover_tls_visibility(policy: Policy) -> None:
    assessed = policy.assess(tls("1.3", AES, SHA384))
    text = " ".join(assessed.reasons)
    assert FOOTNOTE_2 in text and ACTION_5 in text
    suites = " ".join(policy.assess(tls("1.3", kex("ml-kem", "1024"))).reasons)
    assert "suite" in suites.lower()
    assert assessed.verdict.severity == "low"


@pytest.mark.parametrize(
    ("built", "phrase"),
    [
        (kex("ml-kem", "768"), "post-quantum, but not the CNSA 2.0 parameter set"),
        (kex("rsa"), "quantum-vulnerable; size not visible"),
        (sig("lms"), "confirm the use"),
        (item("mystery", function="signature"), "algorithm not visible"),
    ],
    ids=lambda v: v.family if isinstance(v, CryptoItem) else v[:12],
)
def test_reason_phrases(policy: Policy, built: CryptoItem, phrase: str) -> None:
    assert phrase in " ".join(policy.assess(built).reasons)


def test_unrecognised_family_never_raises(policy: Policy) -> None:
    verdict = policy.classify(item("unknown", None, function="signature"))
    assert (verdict.cls, verdict.quantum, verdict.severity, verdict.row_ids) == (
        "unknown", "shor_vulnerable", "low", ())
    assert policy.classify(item("mystery", function="hash")).quantum == "symmetric"


def test_references_and_ca_root(policy: Policy) -> None:
    root = cert(sig("rsa", "2048"), sig("rsa", "2048"), item("sha-256", function="hash"),
                root=True)
    assessed = policy.assess(root)
    assert assessed.ca_root
    assert "nsa:pp-26-4956:action-3" in assessed.references
    assert "nsa:pp-26-4956:32" in assessed.references
    assert "2K may be required" in assessed.verdict.recommendation
    assert any("RSA 3K or P-384" in r for r in assessed.reasons)
    assert policy.assess(kex("rsa", "2048")).references == ("nsa:pp-26-4956:31",)


@pytest.mark.parametrize(
    ("key", "fires"),
    [
        (sig("rsa"), False),
        (sig("ecdsa"), False),
        (sig("eddsa", "Ed25519"), False),
        (sig("ecdsa", "secp256r1"), True),
        (sig("ecdsa", "secp384r1"), False),
    ],
    ids=lambda v: f"{v.family}-{v.parameter}" if isinstance(v, CryptoItem) else str(v),
)
def test_ca_root_edges(policy: Policy, key: CryptoItem, fires: bool) -> None:
    assert policy.assess(cert(key, root=True)).ca_root is fires


def test_certificate_without_parts_uses_its_own_key(policy: Policy) -> None:
    verdict = policy.classify(cert(family="rsa", parameter="3072"))
    assert (verdict.cls, verdict.row_ids) == ("cnsa1_interim", (30,))


def test_certificate_of_hash_only_is_shor(policy: Policy) -> None:
    assert policy.classify(cert(SHA384)).quantum == "shor_vulnerable"


# ---------------------------------------------------------------------- rule edges


def test_curve_alias_parameter(policy: Policy) -> None:
    assert policy.classify(kex("ecdh", "secp384r1")).row_ids == (20,)


def test_parameter_not_matched_is_unknown(policy: Policy) -> None:
    verdict = policy.classify(kex("rsa", "P-256"))
    assert (verdict.cls, verdict.quantum) == ("unknown", "shor_vulnerable")


def test_tls_version_not_visible(policy: Policy) -> None:
    verdict = policy.classify(tls(None))
    assert (verdict.cls, verdict.quantum, verdict.severity) == ("unknown", "shor_vulnerable", "low")


@pytest.mark.parametrize(
    ("group", "cls", "row"),
    [
        (item("hybrid", "h", function="key_establishment",
              parts=(kex("ml-kem", "1024"), kex("ecdh"))), "unknown", 41),
        (item("hybrid", "h", function="key_establishment",
              parts=(kex("ml-kem", "1024"), kex("rsa", "1024"))), "broken", 41),
        (item("hybrid", "h", function="key_establishment",
              parts=(kex("ecdh", "P-384"), kex("dh", "modp3072"))), "not_approved", 41),
    ],
    ids=["unknown-part", "broken-part", "no-pq-target"],
)
def test_h1_edges(policy: Policy, group: CryptoItem, cls: str, row: int) -> None:
    verdict = policy.classify(tls("1.3", group, AES, SHA384))
    assert verdict.cls == cls
    assert row in verdict.row_ids


def test_tls12_cap_and_unknown(policy: Policy) -> None:
    assert policy.classify(tls("1.2", kex("ml-kem", "1024"), AES, SHA384)).cls == "cnsa1_interim"
    assert policy.classify(tls("1.2", AES, SHA384)).cls == "unknown"


def test_worst_of_nothing_and_not_covered(policy: Policy) -> None:
    empty = item("hybrid", "h", function="key_establishment")
    assert policy.classify(empty).cls == "unknown"
    hkdf = item("hkdf", function="kdf")
    assert policy.classify(item("hybrid", "h", function="key_establishment",
                                parts=(hkdf,))).cls == "not_covered"


# ---------------------------------------------------------------------- severity / wording


def test_severity_overrides(policy: Policy) -> None:
    assert policy.severity("not_approved", "signature", "shor_vulnerable",
                           {"not_approved.signature": "high"}) == "high"
    assert policy.severity("not_approved", "signature", "shor_vulnerable",
                           {"not_approved.signature": "none"}) is None
    assert policy.severity("not_approved", "signature", "shor_vulnerable", {}) == "medium"
    assert policy.severity("unknown", "hash", "symmetric") is None
    assert policy.severity("no-such-class", "hash", "symmetric") is None


def test_symmetric_and_hash_use_the_signature_column(policy: Policy) -> None:
    assert policy.classify(item("md5", function="hash")).severity == "high"
    assert policy.classify(item("sha-256", function="hash")).severity == "medium"


def test_recommendation_rules(policy: Policy) -> None:
    both = policy.recommendation("key_establishment", "not_approved", "shor_vulnerable")
    assert "ML-KEM-1024" in both and "IETF RFC 3526 groups" in both
    pq = policy.recommendation("key_establishment", "not_approved", "pq")
    assert "IETF RFC 3526 groups" not in pq
    assert policy.recommendation("kdf", "not_covered", "symmetric") == ""
    root = policy.recommendation("certificate", "not_approved", "shor_vulnerable", ca_root=True)
    assert "Stand up PQC Certificate Authorities" in root


def test_public_lookups(policy: Policy) -> None:
    assert policy.bucket("hybrid_approved") == "ready"
    assert "CNSA 2.0 or CNSA 1.0" in policy.class_label("not_approved")
    assert set(policy.class_ids) >= {"cnsa2", "unknown", "not_covered"}
    assert policy.in_scope("protocol") and not policy.in_scope("hash")
    assert policy.in_scope_functions == frozenset(
        {"key_establishment", "signature", "certificate", "protocol"})
    assert policy.row(31).cwe == "CWE-326" and policy.row(31).spec == "FIPS SP 800-56B"
    assert policy.alias("SECP384R1") == ("ec", "P-384")
    assert policy.alias("nope") is None
    assert policy.alias_parts("X25519MLKEM768") == (("x25519", None), ("ml-kem", "768"))
    assert policy.alias_parts("x25519") == ()
    assert policy.id == "nsa-pp-26-4956-v1" and len(policy.sha256) == 64


def test_quantum_level(policy: Policy) -> None:
    assert policy.quantum_level(kex("rsa", "2048"), "shor_vulnerable") == 0
    assert policy.quantum_level(item("ml-kem", "ML-KEM-768"), "pq") == 3
    assert policy.quantum_level(item("lms", "SHA-256/192"), "pq") is None
    assert policy.quantum_level(item("ml-kem", "768"), "pq") == 3
    assert policy.quantum_level(item("aes", "256"), "symmetric") == 5


# ---------------------------------------------------------------------- loader


def _variant(tmp_path: Path, mutate: Callable[[dict], object], *,
             copy_source: bool = True) -> Path:
    doc = json.loads(DEFAULT_POLICY.read_text(encoding="utf-8"))
    mutate(doc)
    if copy_source:
        shutil.copyfile(ADVISORY, tmp_path / ADVISORY.name)
    path = tmp_path / "pqc_policy.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _row(doc: dict, row_id: int) -> dict:
    return next(r for r in doc["rows"] if r["id"] == row_id)


def _set(path_keys: list, value: object) -> Callable[[dict], None]:
    def mutate(doc: dict) -> None:
        node = doc
        for key in path_keys[:-1]:
            node = node[key] if not isinstance(key, int) else _row(doc, key)
        node[path_keys[-1]] = value
    return mutate


MUTATIONS = {
    "missing-everything": lambda doc: (doc.clear(), doc.update({"x": 1})),
    "missing-reasons": lambda doc: doc.pop("reasons"),
    "sha-mismatch": _set(["meta", "source_sha256"], "0" * 64),
    "dup-class": lambda doc: doc["classes"].append(dict(doc["classes"][0])),
    "bad-bucket": lambda doc: doc["classes"][0].update(bucket="maybe"),
    "bad-quantum": lambda doc: _row(doc, 1).update(quantum="classical"),
    "no-provenance": lambda doc: _row(doc, 1).update(provenance=[]),
    "unknown-function": lambda doc: _row(doc, 1).update(function="teleport"),
    "kind-class": lambda doc: _row(doc, 2).update({"class": "cnsa2"}),
    "derived-self": lambda doc: _row(doc, 36)["provenance"][0].update(rows=[36]),
    "severity-value": lambda doc: doc["severity"]["table"]["broken"].update(
        key_establishment="critical"),
    "severity-class": lambda doc: doc["severity"]["table"].update(meh={"any": None}),
    "no-target": lambda doc: doc["replacements"]["protocol"].update(target=""),
    "computed-without-rule": lambda doc: _row(doc, 47).update({"class": "computed"}),
    "malformed-row": lambda doc: _row(doc, 3).pop("families"),
    "dup-row": lambda doc: doc["rows"].append(dict(_row(doc, 5))),
    "unknown-kind": lambda doc: _row(doc, 5)["provenance"][0].update(kind="rumour"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_loader_rejects(tmp_path: Path, name: str) -> None:
    with pytest.raises(PolicyError):
        load_policy(_variant(tmp_path, MUTATIONS[name]))


def test_loader_rejects_a_json_array(tmp_path: Path) -> None:
    path = tmp_path / "pqc_policy.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_loader_needs_the_source_text(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(_variant(tmp_path, lambda doc: None, copy_source=False))


def test_loader_accepts_str_path() -> None:
    assert load_policy(str(DEFAULT_POLICY)).id == "nsa-pp-26-4956-v1"
