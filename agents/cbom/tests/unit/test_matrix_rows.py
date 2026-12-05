"""0110 one case per matrix row (design §5.9.5, §10.2; D10, D11, D14, D16).

Each case builds a minimal `CryptoItem` for a row of the PP-26-4956 matrix and checks
`Policy.classify` (class, quantum, severity, row ids, recommendation columns) and the finding
`assemble()` makes of it (finding or not, check_id, category, severity).

Item vocabulary, pinned by these tests (the design leaves the spelling to the builder):
- `family`: lower-case, as the check_id examples spell it (`rsa`, `ecdh`, `ecdsa`, `eddsa`,
  `md5`, `tls`); for every other row the advisory's spelling, lower-cased (`ml-kem`,
  `ml-dsa`, `sha-384`, `sha3-384`, `slh-dsa`, `x25519`, `dh`, `blake2`, ...).
  `test_family_names_come_from_the_policy_row` ties each one to the policy row's `families`.
- `parameter`: a string. Key sizes in bits (`"2048"`), curves as the §5.5 aliases print them
  (`"P-384"`), parameter-set level for ML-KEM/ML-DSA (`"1024"`, `"87"`), pre-standard Kyber
  and Dilithium by their number (`"768"`, `"5"`), DH by group name: `"modp3072"` (RFC 3526
  group 15), `"ffdhe3072"` (RFC 7919), a bare size (`"3072"`) for a custom prime. `None`
  when not visible.
- A TLS setting is one item, family `tls`, function `protocol`, parameter the version
  (`"1.3"`, `"1.0"`; `"SSL3.0"` / `"SSL2.0"` for SSL, as `test_tls_config.py` reads a
  site with SSLv3 as one `tls` item), whose `parts` are the visible parts: each enabled group
  (key establishment) and each enabled suite split into its parts (key exchange,
  authentication, cipher, hash). No key-establishment part = groups not visible; no
  symmetric part = suites not visible.
- A hybrid key exchange is one item, family `hybrid`, function `key_establishment`, whose
  `parts` are its PQ and classical parts. Inside a TLS 1.3 item it is classed by rows 40/41;
  on its own (SSH, IKEv2) by row 42 (H1).
"""

import json
import re
from pathlib import Path

import pytest

from cbom_agent.core.assemble import assemble
from cbom_agent.core.model import CryptoItem, Inventory
from cbom_agent.core.policy import load_policy

POLICY_FILE = Path(__file__).resolve().parents[2] / "cbom_agent" / "data" / "pqc_policy.json"

SKIP = object()  # severity left unpinned (inventory rows: depends on finding_functions)

FINDING_FUNCTIONS = ("key_establishment", "signature", "certificate", "protocol")

# Recommendation markers per function (§5.9.7): (CNSA 2.0 target, CNSA 1.0 interim). Each
# interim marker is a fragment found only in the interim cell and never in an item's own
# name, so "interim absent" cannot fail because the text names the item (e.g. ECDH P-384).
REC_MARKERS = {
    "key_establishment": ("ML-KEM-1024", "IETF RFC 3526 groups"),
    "signature": ("ML-DSA-87", "FIPS PUB 186-4"),
    "certificate": ("ML-DSA-87", "signed with SHA-384"),
    "protocol": ("ML-KEM-1024", "strongest approved classical options"),
}

# §5.9.9: every category a cbom finding may carry.
DECLARED_CATEGORIES = {
    "CWE-326",
    "CWE-327",
    "pqc.key_establishment",
    "pqc.signature",
    "pqc.certificate",
    "pqc.protocol",
    "pqc.hash",
    "pqc.symmetric",
}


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


# --- building blocks -------------------------------------------------------------------


def kex(family: str, parameter: str | None = None) -> CryptoItem:
    primitive = "kem" if family in ("ml-kem", "kyber") else "key-agree"
    return item(family, parameter, function="key_establishment", primitive=primitive)


def sig(family: str, parameter: str | None = None) -> CryptoItem:
    return item(family, parameter, function="signature", primitive="signature")


def sym(family: str, parameter: str | None = None, primitive: str = "block-cipher") -> CryptoItem:
    return item(family, parameter, function="symmetric", primitive=primitive)


def hsh(family: str) -> CryptoItem:
    return item(family, None, function="hash", primitive="hash")


def hybrid(name: str, *parts: CryptoItem) -> CryptoItem:
    return item("hybrid", name, function="key_establishment", primitive="kem", parts=parts)


def tls(version: str, *parts: CryptoItem) -> CryptoItem:
    return item(
        "tls",
        version,
        function="protocol",
        source_kind="config",
        path="conf/nginx.conf",
        parts=parts,
    )


SUITE_256_384 = (sym("aes", "256", "ae"), hsh("sha-384"))
HYBRID_APPROVED = hybrid("SecP384r1MLKEM1024", kex("ml-kem", "1024"), kex("ecdh", "P-384"))
HYBRID_768 = hybrid("X25519MLKEM768", kex("x25519"), kex("ml-kem", "768"))


# --- the 47 rows ---------------------------------------------------------------------
# row -> (item, function, cls, quantum, severity, row_ids_exact)

ROWS = {
    1: (sym("aes", "256"), "symmetric", "cnsa2", "symmetric", None, True),
    2: (sym("aes", "128"), "symmetric", "not_approved", "symmetric", SKIP, True),
    3: (sym("chacha20", None, "stream-cipher"), "symmetric", "not_approved", "symmetric", SKIP, True),
    4: (sym("3des"), "symmetric", "broken", "symmetric", SKIP, True),
    5: (hsh("sha-384"), "hash", "cnsa2", "symmetric", None, True),
    6: (hsh("sha-256"), "hash", "not_approved", "symmetric", SKIP, True),
    7: (hsh("sha3-384"), "hash", "cnsa2_restricted", "symmetric", "info", True),
    8: (hsh("shake256"), "hash", "not_approved", "symmetric", SKIP, True),
    9: (hsh("md5"), "hash", "broken", "symmetric", SKIP, True),
    10: (hsh("blake2"), "hash", "not_approved", "symmetric", SKIP, True),
    11: (kex("ml-kem", "1024"), "key_establishment", "cnsa2", "pq", None, True),
    12: (kex("ml-kem", "768"), "key_establishment", "not_approved", "pq", "low", True),
    13: (sig("ml-dsa", "87"), "signature", "cnsa2", "pq", None, True),
    14: (sig("ml-dsa", "65"), "signature", "not_approved", "pq", "low", True),
    15: (sig("lms", "SHA-256/192"), "signature", "cnsa2_restricted", "pq", "info", True),
    16: (sig("slh-dsa", "SHA2-256f"), "signature", "not_approved", "pq", "low", True),
    17: (kex("kyber", "768"), "key_establishment", "not_approved", "pq", "low", True),
    18: (sig("dilithium", "5"), "signature", "not_approved", "pq", "low", True),
    19: (kex("frodokem", "976"), "key_establishment", "not_approved", "pq", "low", True),
    20: (kex("ecdh", "P-384"), "key_establishment", "cnsa1_interim", "shor_vulnerable", "medium", True),
    21: (sig("ecdsa", "P-384"), "signature", "cnsa1_interim", "shor_vulnerable", "low", True),
    22: (kex("ecdh", "P-521"), "key_establishment", "cnsa1_interim", "shor_vulnerable", "medium", True),
    23: (sig("ecdsa", "P-521"), "signature", "cnsa1_interim", "shor_vulnerable", "low", True),
    24: (kex("ecdh", "P-256"), "key_establishment", "not_approved", "shor_vulnerable", "high", True),
    25: (sig("ecdsa", "P-256"), "signature", "not_approved", "shor_vulnerable", "medium", True),
    26: (kex("x25519"), "key_establishment", "not_approved", "shor_vulnerable", "high", True),
    27: (sig("eddsa", "Ed25519"), "signature", "not_approved", "shor_vulnerable", "medium", True),
    28: (sig("dsa", "2048"), "signature", "not_approved", "shor_vulnerable", "medium", True),
    29: (
        item("rsa", "3072", function="key_establishment", primitive="pke"),
        "key_establishment", "cnsa1_interim", "shor_vulnerable", "medium", True,
    ),
    30: (sig("rsa", "3072"), "signature", "cnsa1_interim", "shor_vulnerable", "low", True),
    31: (
        item("rsa", "2048", function="key_establishment", primitive="pke"),
        "key_establishment", "not_approved", "shor_vulnerable", "high", True,
    ),
    32: (sig("rsa", "2048"), "signature", "not_approved", "shor_vulnerable", "medium", True),
    33: (
        item("rsa", "1024", function="key_establishment", primitive="pke"),
        "key_establishment", "broken", "shor_vulnerable", "high", True,
    ),
    34: (sig("rsa", "1024"), "signature", "broken", "shor_vulnerable", "high", True),
    35: (kex("dh", "modp3072"), "key_establishment", "cnsa1_interim", "shor_vulnerable", "medium", True),
    36: (kex("dh", "ffdhe3072"), "key_establishment", "cnsa1_interim", "shor_vulnerable", "medium", True),
    37: (kex("dh", "ffdhe2048"), "key_establishment", "not_approved", "shor_vulnerable", "high", True),
    38: (
        item("bls", "BLS12-381", primitive="signature"),
        "signature", "not_approved", "shor_vulnerable", "medium", True,
    ),
    39: (sig("sm2"), "signature", "not_approved", "shor_vulnerable", "medium", True),
    40: (tls("1.3", HYBRID_APPROVED, *SUITE_256_384), "protocol", "hybrid_approved", "pq", None, False),
    41: (tls("1.3", HYBRID_768, *SUITE_256_384), "protocol", "not_approved", "pq", "low", False),
    42: (
        hybrid("mlkem768x25519-sha256", kex("ml-kem", "768"), kex("x25519")),
        "key_establishment", "not_approved", "pq", "low", False,
    ),
    43: (tls("1.3", kex("ml-kem", "1024"), *SUITE_256_384), "protocol", "cnsa2", "pq", None, False),
    44: (
        tls("1.2", kex("ecdh", "P-384"), sig("rsa", "3072"), *SUITE_256_384),
        "protocol", "cnsa1_interim", "shor_vulnerable", "medium", False,
    ),
    45: (tls("1.0"), "protocol", "broken", "shor_vulnerable", "high", True),
    46: (tls("SSL3.0"), "protocol", "broken", "shor_vulnerable", "high", True),
    47: (item("hkdf", None, function="kdf", primitive="kdf"), "kdf", "not_covered", "symmetric", None, True),
}

# §5.9.9: rows with a fixed cwe; every other single-row item takes `pqc.<function>`.
ROW_CWE = {31: "CWE-326", 32: "CWE-326", 33: "CWE-326", 34: "CWE-326", 37: "CWE-326",
           4: "CWE-327", 9: "CWE-327", 45: "CWE-327", 46: "CWE-327"}
COMPUTED_ROWS = (40, 41, 42, 43, 44)
PROTOCOL_VERSION_ROWS = (45, 46)  # family `tls`; the version (parameter) picks the row
PQ_ROWS = (12, 14, 16, 17, 18, 19, 41, 42)


@pytest.fixture(scope="module")
def policy():
    return load_policy()


def _findings(policy, items: list[CryptoItem]) -> list[dict]:
    return assemble(inventory(items), policy, scope="full", status="complete").findings


def _expects_finding(row: int) -> bool:
    _it, function, cls, _q, severity, _exact = ROWS[row]
    if cls == "cnsa2_restricted":
        return True
    return function in FINDING_FUNCTIONS and severity not in (None, SKIP)


# --- meta -----------------------------------------------------------------------------


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def test_every_policy_row_has_a_case(policy):
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    assert {row["id"] for row in raw["rows"]} == set(ROWS)


def test_family_names_come_from_the_policy_row():
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    names = {row["id"]: {_norm(f["name"]) for f in row["families"]} for row in raw["rows"]}
    for row, (it, *_rest) in ROWS.items():
        if row not in (*COMPUTED_ROWS, *PROTOCOL_VERSION_ROWS):
            assert _norm(it.family) in names[row], (row, it.family)


# Families the edge cases here and in `test_policy_rules.py` use beyond `ROWS`, with the row
# whose `families` holds them (compared after dropping case and punctuation).
EXTRA_FAMILIES = {
    "des": 4,
    "rc4": 4,
    "sha-512": 5,
    "sha3-512": 7,
    "sha-1": 9,
    "falcon": 19,
    "classic-mceliece": 19,
    "x448": 26,
    "elgamal": 39,
    "gost-r-34.10": 39,
    "pbkdf2": 47,
    "hmac": 47,
}


@pytest.mark.parametrize(("family", "row"), sorted(EXTRA_FAMILIES.items()))
def test_extra_family_names_come_from_the_policy_row(family, row):
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    (policy_row,) = [r for r in raw["rows"] if r["id"] == row]
    assert _norm(family) in {_norm(f["name"]) for f in policy_row["families"]}


# --- classify, one case per row --------------------------------------------------------


@pytest.mark.parametrize("row", sorted(ROWS))
def test_row_classification(policy, row):
    it, _function, cls, quantum, severity, exact = ROWS[row]
    verdict = policy.classify(it)
    assert verdict.cls == cls
    assert verdict.quantum == quantum
    if severity is not SKIP:
        assert verdict.severity == severity
    assert isinstance(verdict.row_ids, tuple)
    if exact:
        assert verdict.row_ids == (row,)
    else:
        assert row in verdict.row_ids
    assert isinstance(verdict.quotes, tuple)
    assert isinstance(verdict.recommendation, str)


@pytest.mark.parametrize("row", sorted(ROWS))
def test_row_finding(policy, row):
    it, function, cls, _q, severity, _exact = ROWS[row]
    findings = _findings(policy, [it])
    if not _expects_finding(row):
        assert findings == []
        return
    assert len(findings) == 1
    finding = findings[0]
    assert finding["check_id"] == f"cbom.{function}.{it.family}"
    expected_category = ROW_CWE.get(row) if row not in COMPUTED_ROWS else None
    assert finding["category"] == (expected_category or f"pqc.{function}")
    assert finding["category"] in DECLARED_CATEGORIES
    assert finding["severity"] == severity
    assert f"nsa:pp-26-4956:{row}" in finding["references"] or row in COMPUTED_ROWS


@pytest.mark.parametrize("row", sorted(ROWS))
def test_row_function_is_recorded(policy, row):
    # §10.2 "function": the item is counted under its resolved function (`by_function`
    # counts every item, §5.10), so rows without a finding still pin their function.
    it, function, cls, _q, _s, _exact = ROWS[row]
    by_function = assemble(inventory([it]), policy, scope="full", status="complete").pqc_readiness[
        "by_function"
    ]
    assert by_function.get(function, {}).get(cls, 0) >= 1, by_function


def test_every_produced_category_is_declared(policy):
    # §5.9.9: every category the policy can produce is in the declared CBOM vocabulary.
    items = [it for it, *_rest in ROWS.values()]
    categories = {f["category"] for f in _findings(policy, items)}
    assert categories
    assert categories <= DECLARED_CATEGORIES


@pytest.mark.parametrize("row", [r for r in sorted(ROWS) if ROWS[r][1] in REC_MARKERS])
def test_row_recommendation_columns(policy, row):
    it, function, cls, _q, _s, _exact = ROWS[row]
    if cls in ("cnsa2", "hybrid_approved", "cnsa2_restricted"):
        return
    target, interim = REC_MARKERS[function]
    text = policy.classify(it).recommendation
    assert target in text
    classical_bad = cls in ("broken", "not_approved") and row not in PQ_ROWS
    assert (interim in text) is classical_bad


# --- edge values ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bits", "cls", "severity", "row"),
    [
        ("1024", "broken", "high", 33),
        ("2047", "broken", "high", 33),
        ("2048", "not_approved", "high", 31),
        ("3071", "not_approved", "high", 31),
        ("3072", "cnsa1_interim", "medium", 29),
        ("4096", "cnsa1_interim", "medium", 29),
    ],
)
def test_rsa_key_establishment_sizes(policy, bits, cls, severity, row):
    verdict = policy.classify(item("rsa", bits, function="key_establishment", primitive="pke"))
    assert (verdict.cls, verdict.severity, verdict.row_ids) == (cls, severity, (row,))


@pytest.mark.parametrize(
    ("bits", "cls", "severity", "row"),
    [
        ("1024", "broken", "high", 34),
        ("2047", "broken", "high", 34),
        ("2048", "not_approved", "medium", 32),
        ("3071", "not_approved", "medium", 32),
        ("3072", "cnsa1_interim", "low", 30),
        ("4096", "cnsa1_interim", "low", 30),
    ],
)
def test_rsa_signature_sizes(policy, bits, cls, severity, row):
    verdict = policy.classify(sig("rsa", bits))
    assert (verdict.cls, verdict.severity, verdict.row_ids) == (cls, severity, (row,))


@pytest.mark.parametrize(
    ("parameter", "cls", "row"),
    [
        ("2047", "not_approved", 37),
        ("2048", "not_approved", 37),
        ("3071", "not_approved", 37),
        ("3072", "cnsa1_interim", 36),
        ("4096", "cnsa1_interim", 36),
        ("modp2048", "not_approved", 37),
        ("modp3072", "cnsa1_interim", 35),
        ("modp4096", "cnsa1_interim", 35),
        ("ffdhe2048", "not_approved", 37),
        ("ffdhe3072", "cnsa1_interim", 36),
        ("ffdhe8192", "cnsa1_interim", 36),
    ],
)
def test_dh_sizes_and_groups(policy, parameter, cls, row):
    verdict = policy.classify(kex("dh", parameter))
    assert (verdict.cls, verdict.row_ids, verdict.quantum) == (cls, (row,), "shor_vulnerable")
    assert verdict.severity == ("high" if cls == "not_approved" else "medium")


@pytest.mark.parametrize(
    ("built", "row", "cls"),
    [
        (kex("kyber", "512"), 17, "not_approved"),
        (kex("kyber", "768"), 17, "not_approved"),
        (kex("kyber", "1024"), 17, "not_approved"),
        (kex("ml-kem", "512"), 12, "not_approved"),
        (kex("ml-kem", "768"), 12, "not_approved"),
        (kex("ml-kem", "1024"), 11, "cnsa2"),
        (sig("dilithium", "2"), 18, "not_approved"),
        (sig("dilithium", "5"), 18, "not_approved"),
        (sig("ml-dsa", "44"), 14, "not_approved"),
        (sig("ml-dsa", "87"), 13, "cnsa2"),
    ],
    ids=lambda v: f"{v.family}-{v.parameter}" if isinstance(v, CryptoItem) else str(v),
)
def test_pre_standard_never_aliased_to_ml_kem_or_ml_dsa(policy, built, row, cls):
    verdict = policy.classify(built)
    assert (verdict.row_ids, verdict.cls, verdict.quantum) == ((row,), cls, "pq")


@pytest.mark.parametrize(
    ("built", "row"),
    [
        (sig("dsa", "1024"), 28),
        (sig("dsa", "3072"), 28),
        (sig("dsa"), 28),
        (sig("ecdsa", "P-384"), 21),
        (sig("ecdsa", "P-256"), 25),
        (sig("ml-dsa", "87"), 13),
        (sig("ml-dsa", "65"), 14),
        (sig("slh-dsa", "SHA2-128s"), 16),
        (sig("eddsa", "Ed448"), 27),
    ],
    ids=lambda v: f"{v.family}-{v.parameter}" if isinstance(v, CryptoItem) else str(v),
)
def test_dsa_token_never_matches_inside_ecdsa_or_ml_dsa(policy, built, row):
    assert policy.classify(built).row_ids == (row,)


def test_rsa_3072_signature_is_not_dsa(policy):
    assert 28 not in policy.classify(sig("rsa", "3072")).row_ids


@pytest.mark.parametrize(
    ("primitive", "function", "severity"),
    [("signature", "signature", "medium"), ("key-agree", "key_establishment", "high"),
     (None, "signature", "medium")],
)
def test_row_38_function_follows_primitive_else_default(policy, primitive, function, severity):
    built = item("bls", "BLS12-381", primitive=primitive)
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.row_ids, verdict.severity) == ("not_approved", (38,), severity)
    (finding,) = _findings(policy, [built])
    assert finding["check_id"] == f"cbom.{function}.bls"


@pytest.mark.parametrize(
    ("built", "function", "severity"),
    [
        (item("elgamal", "2048"), "key_establishment", "high"),
        (item("sm2", None), "signature", "medium"),
        (item("gost-r-34.10", "256"), "signature", "medium"),
    ],
    ids=lambda v: v.family if isinstance(v, CryptoItem) else str(v),
)
def test_row_39_function_is_fixed_per_family(policy, built, function, severity):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.row_ids, verdict.severity) == ("not_approved", (39,), severity)
    (finding,) = _findings(policy, [built])
    assert finding["check_id"] == f"cbom.{function}.{built.family}"


@pytest.mark.parametrize(
    ("built", "function"),
    [(item("falcon", "512"), "signature"), (item("frodokem", "976"), "key_establishment"),
     (item("classic-mceliece", "6960119"), "key_establishment")],
    ids=lambda v: v.family if isinstance(v, CryptoItem) else str(v),
)
def test_row_19_function_is_fixed_per_family(policy, built, function):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.row_ids, verdict.quantum, verdict.severity) == (
        "not_approved", (19,), "pq", "low")
    (finding,) = _findings(policy, [built])
    assert finding["check_id"] == f"cbom.{function}.{built.family}"


@pytest.mark.parametrize("version", ["1.0", "1.1"])
def test_tls_below_1_2_is_row_45(policy, version):
    verdict = policy.classify(tls(version, kex("ml-kem", "1024"), *SUITE_256_384))
    assert (verdict.cls, verdict.severity) == ("broken", "high")
    assert 45 in verdict.row_ids


@pytest.mark.parametrize("version", ["SSL2.0", "SSL3.0"])
def test_ssl_is_row_46(policy, version):
    verdict = policy.classify(tls(version))
    assert (verdict.cls, verdict.severity, verdict.row_ids) == ("broken", "high", (46,))


@pytest.mark.parametrize(
    "built",
    [item("pbkdf2", None, function="kdf", primitive="kdf"),
     item("hmac", None, function="mac", primitive="mac")],
    ids=lambda v: v.family,
)
def test_row_47_out_of_scope_functions(policy, built):
    verdict = policy.classify(built)
    assert (verdict.cls, verdict.quantum, verdict.severity, verdict.row_ids) == (
        "not_covered", "symmetric", None, (47,))
    assert _findings(policy, [built]) == []


@pytest.mark.parametrize(
    ("row", "quote"),
    [
        (11, "ML-KEM-1024 for all classification levels."),
        (22, "elliptic curves other than P-384 or P-521 for ECDH or ECDSA"),
        (28, "DSA"),
        (29, "Minimum 3072-bit modulus for all classification levels"),
    ],
)
def test_verdict_carries_the_row_quote(policy, row, quote):
    verdict = policy.classify(ROWS[row][0])
    assert quote in verdict.quotes


def test_classify_is_deterministic(policy):
    built = ROWS[44][0]
    assert policy.classify(built) == policy.classify(built)
