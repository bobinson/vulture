"""0110 policy file tests (design §5.9.1-§5.9.5, §5.9.7, §10.3, D14, D15).

The policy file `cbom_agent/data/pqc_policy.json` is the only place a class, a severity or a
recommendation comes from. These tests read it as data and check it against the vendored
advisory text `cbom_agent/data/pp-26-4956.txt` (the quote test of §5.9.3), and check that
`load_policy` rejects a malformed file with `PolicyError`.

Not here (they belong to the §5.5 pattern tables, slice S2, which have no named loader in the
plan's Interfaces block): the ReDoS gate and "the loader rejects unbounded patterns".
"""

import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from cbom_agent.core.policy import Policy, PolicyError, load_policy

DATA = Path(__file__).resolve().parents[2] / "cbom_agent" / "data"
POLICY_FILE = DATA / "pqc_policy.json"
ADVISORY_FILE = DATA / "pp-26-4956.txt"

ROW_IDS = tuple(range(1, 48))

CLASSES = (
    "cnsa2",
    "cnsa2_restricted",
    "hybrid_approved",
    "cnsa1_interim",
    "not_approved",
    "broken",
    "unknown",
    "not_covered",
)
BUCKETS = {
    "cnsa2": "ready",
    "cnsa2_restricted": "ready",
    "hybrid_approved": "ready",
    "cnsa1_interim": "not_ready",
    "not_approved": "not_ready",
    "broken": "not_ready",
    "unknown": "not_ready",
    "not_covered": "excluded",
}
# V1 rank, worst first (§5.9.6).
V1_ORDER = ("broken", "not_approved", "cnsa1_interim", "cnsa2_restricted", "hybrid_approved", "cnsa2")

FUNCTIONS = (
    "key_establishment",
    "signature",
    "certificate",
    "protocol",
    "symmetric",
    "hash",
    "kdf",
    "mac",
    "drbg",
)
IN_SCOPE = ("key_establishment", "signature", "certificate", "protocol")
PRIMITIVE_TO_FUNCTION = {
    "kem": "key_establishment",
    "key-agree": "key_establishment",
    "pke": "key_establishment",
    "signature": "signature",
    "block-cipher": "symmetric",
    "stream-cipher": "symmetric",
    "ae": "symmetric",
    "hash": "hash",
    "mac": "mac",
    "kdf": "kdf",
    "drbg": "drbg",
}
KINDS = ("table_i", "table_ii", "action_text", "absent", "out_of_scope", "derived", "external")
QUOTED_KINDS = ("table_i", "table_ii", "action_text")
ALLOWED_CLASSES = {
    "table_i": {"cnsa2", "cnsa2_restricted"},
    "table_ii": {"cnsa1_interim"},
    "action_text": {"cnsa1_interim", "not_approved", "hybrid_approved"},
    "absent": {"not_approved"},
    "out_of_scope": {"not_covered"},
    "external": {"broken"},
}

GLUE = {
    "TLS 1.32.": "TLS 1.3.",
    "RSA 3K3": "RSA 3K",
    "(PQC)1,": "(PQC),",
    "1.0approved": "1.0-approved",
}

# Matrix §5.9.5, column "CNSA class" ("computed" for rows 42-44).
ROW_CLASS = {
    1: "cnsa2", 2: "not_approved", 3: "not_approved", 4: "broken", 5: "cnsa2",
    6: "not_approved", 7: "cnsa2_restricted", 8: "not_approved", 9: "broken",
    10: "not_approved", 11: "cnsa2", 12: "not_approved", 13: "cnsa2", 14: "not_approved",
    15: "cnsa2_restricted", 16: "not_approved", 17: "not_approved", 18: "not_approved",
    19: "not_approved", 20: "cnsa1_interim", 21: "cnsa1_interim", 22: "cnsa1_interim",
    23: "cnsa1_interim", 24: "not_approved", 25: "not_approved", 26: "not_approved",
    27: "not_approved", 28: "not_approved", 29: "cnsa1_interim", 30: "cnsa1_interim",
    31: "not_approved", 32: "not_approved", 33: "broken", 34: "broken", 35: "cnsa1_interim",
    36: "cnsa1_interim", 37: "not_approved", 38: "not_approved", 39: "not_approved",
    40: "hybrid_approved", 41: "not_approved", 42: "computed", 43: "computed",
    44: "computed", 45: "broken", 46: "broken", 47: "not_covered",
}
# Matrix §5.9.5, column "Quantum".
_SYM = dict.fromkeys((1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 47), "symmetric")
_PQ = dict.fromkeys((11, 12, 13, 14, 15, 16, 17, 18, 19, 40, 41), "pq")
_SHOR = dict.fromkeys((*range(20, 40), 45, 46), "shor_vulnerable")
_COMPUTED = dict.fromkeys((42, 43, 44), "computed")
ROW_QUANTUM = {**_SYM, **_PQ, **_SHOR, **_COMPUTED}

# Matrix §5.9.5, column "Kind" (the set of provenance kinds per row).
_LEAD_IN_ROWS = (24, 25, 26, 27, 28, 38)
ROW_KINDS = {
    **dict.fromkeys((1, 5, 7, 11, 13, 15), {"table_i"}),
    **dict.fromkeys((20, 21, 29, 30, 35), {"table_ii"}),
    **dict.fromkeys((2, 3, 6, 8, 10, 12, 14, 16, 17, 18, 19, 31, 32, 39), {"absent"}),
    **dict.fromkeys((4, 9, 33, 34, 45, 46), {"external"}),
    **dict.fromkeys((22, 23, *_LEAD_IN_ROWS, 40), {"action_text"}),
    36: {"derived"},
    37: {"absent", "action_text"},
    41: {"action_text", "derived"},
    42: {"derived"},
    43: {"action_text", "derived"},
    44: {"action_text", "derived"},
    47: {"out_of_scope"},
}
# Rows each `derived` entry combines (matrix, "derived (rows ...)").
ROW_DERIVED = {
    36: {35},
    41: {12, 17, 24, 26, 37},
    42: {11, 12, 17, 20, 21, 22, 23, 24, 25, 26, 35, 36, 37},
    43: {1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 17, *range(20, 27), 35, 36, 37, 40, 41},
    44: {1, 2, 3, 4, 5, 6, 9, *range(20, 38)},
}
# Golden row id -> cwe (§5.9.9: a change here is a visible identity change).
ROW_CWE = {
    **dict.fromkeys(ROW_IDS),
    **dict.fromkeys((31, 32, 33, 34, 37), "CWE-326"),
    **dict.fromkeys((4, 9, 45, 46), "CWE-327"),
}
AMBIGUITY_ROWS = (22, 23, 36, 40)
# Matrix §5.9.5, column "Function". Rows 19 and 39 fix it per family (tested below); row 38
# has `functions` + `default_function`; row 47 covers the three out-of-scope functions.
_KE_ROWS = (11, 12, 17, 20, 22, 24, 26, 29, 31, 33, 35, 36, 37, 40, 41, 42)
_SIG_ROWS = (13, 14, 15, 16, 18, 21, 23, 25, 27, 28, 30, 32, 34)
ROW_FUNCTIONS = {
    **dict.fromkeys((1, 2, 3, 4), {"symmetric"}),
    **dict.fromkeys((5, 6, 7, 8, 9, 10), {"hash"}),
    **dict.fromkeys(_KE_ROWS, {"key_establishment"}),
    **dict.fromkeys(_SIG_ROWS, {"signature"}),
    19: {"key_establishment", "signature"},
    38: {"key_establishment", "signature"},
    39: {"key_establishment", "signature"},
    **dict.fromkeys((43, 44, 45, 46), {"protocol"}),
    47: {"kdf", "mac", "drbg"},
}
# Matrix §5.9.5: the `context:` quotes the design gives for a row (checked verbatim).
_REMOVING = (
    "Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) "
    "from cipher suite and key exchange preferences."
)
ROW_CONTEXT = {
    24: _REMOVING,
    26: _REMOVING,
    37: "deprecated Diffie-Hellman groups",
    41: _REMOVING,
    45: "Record servers that cannot update to TLS 1.3 or TLS 1.2 and include them in the "
    "mitigation plan.",
}
# Matrix §5.9.5: further quoted strings in the "Quote or ref" column. Each must appear in one
# of the row's provenance entries, as its `quote` or its `ref` (the design prints refs [4] and
# [5] as "ref [n] “...”", so either field may hold them).
ROW_MORE_QUOTES = {
    7: ("Secure Hash Algorithm 3 (SHA-3)",),
    15: (
        "Leighton-Micali Signature (LMS) & Xtended Merkle Signature Scheme (XMSS)",
        "LMS SHA-256/192 is recommended.",
    ),
    40: ("RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3",),
    43: (
        "Upgrade and configure them, where possible, to use TLS 1.3",
        "Internet-Draft Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for "
        "TLS 1.3",
    ),
}
# Kinds whose entry names its source in `ref` rather than quoting the tables (§5.9.2-§5.9.3).
REF_KINDS = ("absent", "out_of_scope", "derived", "external")
# §5.9.9 declared CBOM category vocabulary (plus the two fixed CWE ids a row may carry).
ROW_CWE_VALUES = {"CWE-326", "CWE-327"}
# §5.9.7 column headers.
REPLACEMENT_HEADERS = (
    "CNSA 2.0 target (Table I; actions 2–4 for TLS, hybrids, roots, certificates)",
    "Interim, CNSA 1.0 (Table II; actions 2 and 6)",
)

# A quote the design gives for a row must be among that row's provenance quotes.
ROW_QUOTES = {
    1: "Use 256-bit keys for all classification levels.",
    5: "Use SHA-384 or SHA-512 for all classification levels.",
    7: "SHA3-384 or SHA3-512 allowed for internal hardware functionality only (e.g., boot-up "
    "integrity checks)",
    11: "ML-KEM-1024 for all classification levels.",
    13: "ML-DSA-87 for all classification levels.",
    15: "All parameters approved for all classification levels.",
    20: "Use Curve P-384 for all classification levels.",
    21: "Use Curve P-384 for all classification levels.",
    22: "elliptic curves other than P-384 or P-521 for ECDH or ECDSA",
    23: "elliptic curves other than P-384 or P-521 for ECDH or ECDSA",
    24: "elliptic curves other than P-384 or P-521 for ECDH or ECDSA",
    25: "elliptic curves other than P-384 or P-521 for ECDH or ECDSA",
    26: "elliptic curves other than P-384 or P-521 for ECDH or ECDSA",
    27: "EdDSA",
    28: "DSA",
    29: "Minimum 3072-bit modulus for all classification levels",
    30: "Minimum 3072-bit modulus for all classification levels.",
    35: "Minimum 3072-bit modulus for all classification levels",
    37: "Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) "
    "from cipher suite and key exchange preferences.",
    38: "pairing-based cryptography",
    40: "If needing a hybrid key exchange, configure according to IETF RFC 10024 "
    "specifications.",
    41: "If needing a hybrid key exchange, configure according to IETF RFC 10024 "
    "specifications.",
    43: "Move TLS services to TLS 1.3 with approved crypto profiles",
    44: "Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 "
    "guidelines.",
}
LEAD_IN = "algorithms not approved in CNSA 2.0 or CNSA 1.0"

# §5.5 aliases: name or OID -> parameter, as the design prints them.
CURVE_ALIASES = {
    "secp384r1": "P-384",
    "P-384": "P-384",
    "nistp384": "P-384",
    "1.3.132.0.34": "P-384",
    "prime256v1": "P-256",
    "secp256r1": "P-256",
    "P-256": "P-256",
    "1.2.840.10045.3.1.7": "P-256",
    "secp521r1": "P-521",
    "P-521": "P-521",
    "1.3.132.0.35": "P-521",
}
# §5.6 PQC OIDs -> (family, level), compared after normalisation.
PQC_OID_ALIASES = {
    "2.16.840.1.101.3.4.3.17": ("mldsa", "44"),
    "2.16.840.1.101.3.4.3.18": ("mldsa", "65"),
    "2.16.840.1.101.3.4.3.19": ("mldsa", "87"),
    "2.16.840.1.101.3.4.4.1": ("mlkem", "512"),
    "2.16.840.1.101.3.4.4.2": ("mlkem", "768"),
    "2.16.840.1.101.3.4.4.3": ("mlkem", "1024"),
}
OTHER_ALIASES = (
    "x25519",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "ffdhe2048",
    "ecdh-sha2-nistp384",
    "curve25519-sha256",
    "ssh-ed25519",
    "ssh-dss",
)
PRE_STANDARD_ALIASES = ("Kyber768", "X25519Kyber768Draft00", "Dilithium5")


# --------------------------------------------------------------------------- helpers


def _norm(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _find_key(doc: dict, name: str):
    """A key at the top level, else one level down (e.g. `functions.primitive_to_function`)."""
    if name in doc:
        return doc[name]
    for value in doc.values():
        if isinstance(value, dict) and name in value:
            return value[name]
    raise AssertionError(f"policy has no {name!r}")


def _glue_pairs(glue) -> dict[str, str]:
    if isinstance(glue, dict):
        return dict(glue)
    pairs = {}
    for entry in glue:
        if isinstance(entry, dict):
            pairs[entry["from"]] = entry["to"]
        else:
            pairs[entry[0]] = entry[1]
    return pairs


def _alias_target(value) -> tuple[str, str | None]:
    if isinstance(value, dict):
        return value["family"], value.get("parameter")
    return value[0], value[1]


def _alias(aliases: dict, name: str) -> tuple[str, str | None]:
    folded = {k.casefold(): v for k, v in aliases.items()}
    assert name.casefold() in folded, f"alias {name!r} missing"
    return _alias_target(folded[name.casefold()])


def _row_function_names(row: dict) -> set[str]:
    """Every function a row can resolve to: row-level, `functions`, default, or per family."""
    names = set(row.get("functions") or ())
    names.update(filter(None, (row.get("function"), row.get("default_function"))))
    names.update(f["function"] for f in row["families"] if f.get("function"))
    return names


def _whole_token_count(section: str, quote: str) -> int:
    pattern = r"(?<![\w-])" + re.escape(_collapse(quote)) + r"(?![\w-])"
    return len(re.findall(pattern, section))


def _spec_parts(spec: str) -> list[str]:
    return [part.strip() for part in spec.split(";") if part.strip()]


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def raw() -> dict:
    return json.loads(POLICY_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rows(raw) -> dict[int, dict]:
    return {row["id"]: row for row in raw["rows"]}


@pytest.fixture(scope="module")
def sections(raw) -> dict[str, str]:
    """Step 1 and the section bounds of step 2 (§5.9.3)."""
    text = _collapse(ADVISORY_FILE.read_text(encoding="utf-8"))
    for before, after in _glue_pairs(raw["extraction_glue"]).items():
        text = text.replace(before, after)
    table_i = text.index("Table I: CNSA 2.0")
    table_ii = text.index("Table II: CNSA 1.0")
    disclaimer = text.index("Disclaimer of endorsement")
    appendix = text.index("Appendix: CNSA 2.0")
    return {
        "table_i": text[table_i:table_ii],
        "table_ii": text[table_ii:disclaimer],
        "action_text": text[:appendix],
        "tables": text[table_i:disclaimer],
    }


def _entries(rows: dict[int, dict]):
    for row_id, row in sorted(rows.items()):
        for entry in row["provenance"]:
            yield row_id, row, entry


# --------------------------------------------------------------------------- loader


def test_load_policy_default_path_loads_the_vendored_file():
    policy = load_policy()
    assert isinstance(policy, Policy)
    assert POLICY_FILE.is_file()


def test_load_policy_accepts_the_explicit_path():
    assert isinstance(load_policy(POLICY_FILE), Policy)


def _write_variant(neutral_dir: Path, raw: dict, mutate) -> Path:
    """The policy, changed by `mutate`, written beside a copy of the advisory text, so a
    loader that resolves `meta.source_file` next to the policy file still finds it and a
    rejection can only come from the mutation."""
    doc = json.loads(json.dumps(raw))
    mutate(doc)
    shutil.copyfile(ADVISORY_FILE, neutral_dir / ADVISORY_FILE.name)
    path = neutral_dir / "pqc_policy.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _unchanged(doc: dict) -> None:
    return None


def test_loader_accepts_an_unchanged_copy(neutral_dir, raw):
    # Positive control for the rejections below: the copy itself loads.
    assert isinstance(load_policy(_write_variant(neutral_dir, raw, _unchanged)), Policy)


def _drop_rows(doc: dict) -> None:
    del doc["rows"]


def _drop_meta(doc: dict) -> None:
    del doc["meta"]


def _unknown_class(doc: dict) -> None:
    doc["rows"][0]["class"] = "approved_ish"


def _unknown_kind(doc: dict) -> None:
    doc["rows"][0]["provenance"][0]["kind"] = "hearsay"


def _duplicate_row(doc: dict) -> None:
    doc["rows"].append(json.loads(json.dumps(doc["rows"][0])))


def _derived_without_rows(doc: dict) -> None:
    row = next(r for r in doc["rows"] if r["id"] == 36)
    for entry in row["provenance"]:
        if entry["kind"] == "derived":
            entry["rows"] = []


def _derived_unknown_row(doc: dict) -> None:
    row = next(r for r in doc["rows"] if r["id"] == 36)
    for entry in row["provenance"]:
        if entry["kind"] == "derived":
            entry["rows"] = [999]


@pytest.mark.parametrize(
    "mutate",
    [
        _drop_rows,
        _drop_meta,
        _unknown_class,
        _unknown_kind,
        _duplicate_row,
        _derived_without_rows,
        _derived_unknown_row,
    ],
    ids=lambda f: f.__name__.lstrip("_"),
)
def test_loader_rejects_a_malformed_policy(neutral_dir, raw, mutate):
    path = _write_variant(neutral_dir, raw, mutate)
    with pytest.raises(PolicyError):
        load_policy(path)


def test_loader_rejects_invalid_json(neutral_dir):
    path = neutral_dir / "pqc_policy.json"
    path.write_text("{ not json", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_loader_rejects_a_missing_file(neutral_dir):
    with pytest.raises(PolicyError):
        load_policy(neutral_dir / "absent.json")


# --------------------------------------------------------------------------- §5.9.2 schema


def test_meta(raw):
    meta = raw["meta"]
    assert meta["policy_id"] == "nsa-pp-26-4956-v1"
    assert meta["title"]
    assert meta["date"]
    assert meta["source_file"].endswith("pp-26-4956.txt")
    expected = hashlib.sha256(ADVISORY_FILE.read_bytes()).hexdigest()
    assert meta["source_sha256"] == expected


def test_classes_ids_and_buckets(raw):
    classes = {c["id"]: c for c in raw["classes"]}
    assert set(classes) == set(CLASSES)
    assert {cid: c["bucket"] for cid, c in classes.items()} == BUCKETS


def test_class_ranks_follow_v1(raw):
    rank = {c["id"]: c["rank"] for c in raw["classes"]}
    ordered = [rank[c] for c in V1_ORDER]
    assert ordered == sorted(ordered)
    assert len(set(ordered)) == len(ordered)


def test_functions_and_in_scope(raw):
    functions = raw["functions"]
    named = set(_leaf_strings(functions)) | (set(functions) if isinstance(functions, dict) else set())
    assert set(FUNCTIONS) <= named
    assert set(_find_key(raw, "in_scope")) == set(IN_SCOPE)


def test_primitive_to_function(raw):
    assert dict(_find_key(raw, "primitive_to_function")) == PRIMITIVE_TO_FUNCTION


def test_severity_table_is_labelled_vulture(raw):
    assert raw["severity"]["source"] == "vulture"


def _keys(node) -> set[str]:
    if isinstance(node, dict):
        found = set()
        for key, value in node.items():
            found.update(str(key).split("."))
            found |= _keys(value)
        return found
    if isinstance(node, list):
        return set().union(*(_keys(v) for v in node)) if node else set()
    return {node} if isinstance(node, str) else set()


def test_severity_table_covers_every_class_and_in_scope_function(raw):
    seen = _keys(raw["severity"])
    for name in (*CLASSES, *IN_SCOPE):
        assert name in seen, name


def _leaf_strings(node) -> list[str]:
    if isinstance(node, dict):
        return [s for v in node.values() for s in _leaf_strings(v)]
    if isinstance(node, list):
        return [s for v in node for s in _leaf_strings(v)]
    return [node] if isinstance(node, str) else []


def test_severity_values_are_known(raw):
    table = {k: v for k, v in raw["severity"].items() if k != "source"}
    values = {s for s in _leaf_strings(table) if s.lower() in {"high", "medium", "low", "info", "none", "critical"}}
    assert {"high", "medium", "low", "info"} <= {v.lower() for v in values}
    assert "critical" not in {v.lower() for v in values}


def test_replacement_keys_equal_finding_functions_plus_ca_root(raw):
    # Any other top-level key (column headers, however the builder names it) is not a key.
    keys = set(raw["replacements"]) & {*FUNCTIONS, "ca_root"}
    assert keys == {*IN_SCOPE, "symmetric", "hash", "ca_root"}


@pytest.mark.parametrize("header", REPLACEMENT_HEADERS)
def test_replacement_column_headers(raw, header):
    # The schema does not say where the headers live, so any string in the file counts.
    assert header in _leaf_strings(raw)


@pytest.mark.parametrize(
    ("key", "target", "interim"),
    [
        ("key_establishment", "ML-KEM-1024", "ECDH P-384"),
        ("signature", "ML-DSA-87", "ECDSA P-384"),
        ("certificate", "ML-DSA-87", "P-384"),
        ("protocol", "ML-KEM-1024", "strongest approved classical options"),
        ("symmetric", "AES-256", "AES-256"),
        ("hash", "SHA-384", "SHA-384"),
        ("ca_root", "ML-DSA-87", "2K may be required for legacy support in certain instances."),
    ],
)
def test_replacement_columns_carry_the_design_text(raw, key, target, interim):
    text = " ".join(_leaf_strings(raw["replacements"][key]))
    assert target in text
    assert interim in text


def test_quantum_levels_are_external(raw):
    levels = raw["quantum_levels"]
    assert "external" in json.dumps(levels)


def test_row_ids_are_exactly_1_to_47(raw):
    ids = [row["id"] for row in raw["rows"]]
    assert sorted(ids) == list(ROW_IDS)
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_schema(rows, row_id):
    row = rows[row_id]
    for key in ("families", "parameter", "class", "quantum", "cwe", "spec", "provenance"):
        assert key in row, key
    assert row["families"] and all(f["name"] for f in row["families"])
    per_family = all(f.get("function") for f in row["families"])
    assert "function" in row or ("functions" in row and "default_function" in row) or per_family
    assert row["provenance"]
    assert all(e["kind"] in KINDS for e in row["provenance"])


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_class_matches_matrix(rows, row_id):
    assert rows[row_id]["class"] == ROW_CLASS[row_id]


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_quantum_matches_matrix(rows, row_id):
    assert rows[row_id]["quantum"] == ROW_QUANTUM[row_id]


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_cwe_golden(rows, row_id):
    assert rows[row_id]["cwe"] == ROW_CWE[row_id]


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_provenance_kinds_match_matrix(rows, row_id):
    assert {e["kind"] for e in rows[row_id]["provenance"]} == ROW_KINDS[row_id]


@pytest.mark.parametrize("row_id", sorted(ROW_DERIVED))
def test_derived_entries_name_the_matrix_rows(rows, row_id):
    named = set()
    for entry in rows[row_id]["provenance"]:
        if entry["kind"] == "derived":
            named.update(entry["rows"])
    assert named == ROW_DERIVED[row_id]


def test_row_38_pairing_functions(rows):
    row = rows[38]
    assert set(row["functions"]) == {"signature", "key_establishment"}
    assert row["default_function"] == "signature"


def test_row_19_and_39_fix_a_function_per_family(rows):
    for row_id in (19, 39):
        assert all(f.get("function") for f in rows[row_id]["families"]), row_id
    functions_19 = {_norm(f["name"]): f["function"] for f in rows[19]["families"]}
    functions_39 = {_norm(f["name"]): f["function"] for f in rows[39]["families"]}
    assert functions_19.get("falcon", functions_19.get("fndsa")) == "signature"
    assert functions_19.get("frodokem") == "key_establishment"
    assert functions_39.get("elgamal") == "key_establishment"
    assert functions_39.get("sm2") == "signature"


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_functions_are_known(rows, row_id):
    assert _row_function_names(rows[row_id]) <= set(FUNCTIONS)


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_row_functions_match_matrix(rows, row_id):
    assert _row_function_names(rows[row_id]) == ROW_FUNCTIONS[row_id]


def test_row_cwe_values_are_the_declared_ones(rows):
    # §5.9.9: a row's fixed category is CWE-326 or CWE-327; every other row yields pqc.*.
    assert {row["cwe"] for row in rows.values()} - {None} == ROW_CWE_VALUES


# --------------------------------------------------------------------------- §5.9.3 step 1


def test_extraction_glue_is_the_design_list(raw):
    assert _glue_pairs(raw["extraction_glue"]) == GLUE


def test_each_policy_glue_occurs_exactly_once(raw):
    text = _collapse(ADVISORY_FILE.read_text(encoding="utf-8"))
    counts = {glued: text.count(glued) for glued in _glue_pairs(raw["extraction_glue"])}
    assert counts == dict.fromkeys(GLUE, 1)


# --------------------------------------------------------------------------- steps 2-3


def test_every_quoted_kind_carries_a_quote(rows):
    missing = [
        (row_id, entry["kind"])
        for row_id, _row, entry in _entries(rows)
        if entry["kind"] in QUOTED_KINDS and not (entry.get("quote") or "").strip()
    ]
    assert missing == []


def test_every_quote_occurs_in_its_own_section(rows, sections):
    misses = []
    for row_id, _row, entry in _entries(rows):
        quote = entry.get("quote")
        in_section = quote and entry["kind"] in QUOTED_KINDS
        if in_section and _whole_token_count(sections[entry["kind"]], quote) < 1:
            misses.append((row_id, entry["kind"], quote))
    assert misses == []


def test_every_action_text_quote_occurs_exactly_once(rows, sections):
    wrong = []
    for row_id, _row, entry in _entries(rows):
        if entry["kind"] == "action_text" and entry.get("quote"):
            count = _whole_token_count(sections["action_text"], entry["quote"])
            if count != 1:
                wrong.append((row_id, entry["quote"], count))
    assert wrong == []


def test_context_quotes_occur_verbatim(rows, sections):
    misses = []
    for row_id, row in sorted(rows.items()):
        for quote in row.get("context") or ():
            hits = [_whole_token_count(sections[s], quote) for s in QUOTED_KINDS]
            if not any(hits):
                misses.append((row_id, quote))
    assert misses == []


@pytest.mark.parametrize("row_id", sorted(ROW_QUOTES))
def test_design_quote_is_among_the_row_quotes(rows, row_id):
    quotes = {_collapse(e["quote"]) for e in rows[row_id]["provenance"] if e.get("quote")}
    assert _collapse(ROW_QUOTES[row_id]) in quotes


@pytest.mark.parametrize("row_id", sorted(ROW_CONTEXT))
def test_design_context_quote_is_on_the_row(rows, row_id):
    assert _collapse(ROW_CONTEXT[row_id]) in {_collapse(q) for q in rows[row_id].get("context") or ()}


@pytest.mark.parametrize(
    ("row_id", "quote"),
    [(row_id, quote) for row_id, quotes in sorted(ROW_MORE_QUOTES.items()) for quote in quotes],
)
def test_design_further_quotes_are_on_the_row(rows, row_id, quote):
    # Equal to a `quote`, or contained in a `ref` (which may add "ref [5]" or similar).
    entries = rows[row_id]["provenance"]
    quotes = {_collapse(e.get("quote") or "") for e in entries}
    refs = [_collapse(e.get("ref") or "") for e in entries]
    wanted = _collapse(quote)
    assert wanted in quotes or any(wanted in ref for ref in refs)


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_unquoted_kinds_name_their_source_in_ref(rows, row_id):
    missing = [
        entry["kind"]
        for entry in rows[row_id]["provenance"]
        if entry["kind"] in REF_KINDS and not (entry.get("ref") or "").strip()
    ]
    assert missing == []


@pytest.mark.parametrize("row_id", _LEAD_IN_ROWS)
def test_action_1_rows_carry_the_lead_in(rows, row_id):
    quotes = {
        _collapse(e["quote"])
        for e in rows[row_id]["provenance"]
        if e["kind"] == "action_text" and e.get("quote")
    }
    assert LEAD_IN in quotes


def test_dsa_quote_counts_once_in_action_text(sections):
    assert _whole_token_count(sections["action_text"], "DSA") == 1


def test_glue_makes_the_tls_1_3_quote_a_whole_token(sections):
    quote = "Upgrade and configure them, where possible, to use TLS 1.3"
    assert _whole_token_count(sections["action_text"], quote) == 1
    raw_text = _collapse(ADVISORY_FILE.read_text(encoding="utf-8"))
    assert _whole_token_count(raw_text, quote) == 0


# --------------------------------------------------------------------------- step 4


def test_kind_allows_the_row_class(rows):
    bad = []
    for row_id, row, entry in _entries(rows):
        cls = row["class"]
        if cls == "computed" or entry["kind"] == "derived":
            continue
        if cls not in ALLOWED_CLASSES[entry["kind"]]:
            bad.append((row_id, entry["kind"], cls))
    assert bad == []


def test_external_never_gives_an_approved_class(rows):
    approved = {"cnsa2", "cnsa2_restricted", "hybrid_approved", "cnsa1_interim"}
    for row_id, row, entry in _entries(rows):
        if entry["kind"] == "external":
            assert row["class"] not in approved, row_id


def test_derived_entries_name_existing_rows(rows):
    for row_id, _row, entry in _entries(rows):
        if entry["kind"] == "derived":
            assert entry.get("rows"), row_id
            assert set(entry["rows"]) <= set(rows), row_id
            assert row_id not in entry["rows"], row_id


def _v1_worst(classes: list[str]) -> str:
    return min(classes, key=V1_ORDER.index)


def test_derived_class_is_the_combination_of_named_rows(rows):
    for row_id, row, entry in _entries(rows):
        if entry["kind"] != "derived" or row["class"] == "computed":
            continue
        named = [rows[r]["class"] for r in entry["rows"]]
        if "computed" in named:
            continue
        assert row["class"] == _v1_worst(named), row_id


@pytest.mark.parametrize("row_id", AMBIGUITY_ROWS)
def test_ambiguity_note_required(rows, row_id):
    assert (rows[row_id].get("ambiguity") or "").strip()


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_spec_required_for_table_and_absent_rows(rows, row_id):
    kinds = {e["kind"] for e in rows[row_id]["provenance"]}
    if kinds & {"table_i", "table_ii", "absent"}:
        assert (rows[row_id]["spec"] or "").strip()


@pytest.mark.parametrize("row_id", ROW_IDS)
def test_spec_occurs_in_its_table_section(rows, sections, row_id):
    row = rows[row_id]
    if not row["spec"]:
        return
    kinds = {e["kind"] for e in row["provenance"]}
    section = "table_i" if "table_i" in kinds else "table_ii" if "table_ii" in kinds else "tables"
    for part in _spec_parts(row["spec"]):
        assert part in sections[section], (row_id, part)


# --------------------------------------------------------------------------- aliases (§5.5, D14)


@pytest.mark.parametrize(("name", "parameter"), sorted(CURVE_ALIASES.items()))
def test_curve_alias(raw, name, parameter):
    _family, param = _alias(raw["aliases"], name)
    assert param == parameter


def test_prime384v1_is_not_an_alias(raw):
    assert "prime384v1" not in {k.casefold() for k in raw["aliases"]}


@pytest.mark.parametrize(("oid", "expected"), sorted(PQC_OID_ALIASES.items()))
def test_pqc_oid_alias(raw, oid, expected):
    family, param = _alias(raw["aliases"], oid)
    assert _norm(family).startswith(expected[0]) or _norm(param).startswith(expected[0])
    assert expected[1] in _norm(param) or expected[1] in _norm(family)


@pytest.mark.parametrize("name", OTHER_ALIASES)
def test_named_alias_present(raw, name):
    family, _param = _alias(raw["aliases"], name)
    assert family


@pytest.mark.parametrize("name", PRE_STANDARD_ALIASES)
def test_pre_standard_alias_has_its_own_family(raw, name):
    family, param = _alias(raw["aliases"], name)
    joined = _norm(family) + "|" + _norm(param)
    assert "mlkem" not in joined
    assert "mldsa" not in joined


def test_no_alias_maps_a_pre_standard_name_to_ml_kem_or_ml_dsa(raw):
    for name, value in raw["aliases"].items():
        if re.search(r"kyber|dilithium", name, re.IGNORECASE):
            family, param = _alias_target(value)
            joined = _norm(family) + "|" + _norm(param)
            assert "mlkem" not in joined and "mldsa" not in joined, name


def test_no_alias_maps_ecdsa_or_ml_dsa_names_to_dsa(raw):
    for name, value in raw["aliases"].items():
        if re.search(r"ecdsa|ml-?dsa", name, re.IGNORECASE):
            family, _param = _alias_target(value)
            assert _norm(family) != "dsa", name


def test_pre_standard_families_belong_to_rows_17_and_18(raw, rows):
    families_17 = {_norm(f["name"]) for f in rows[17]["families"]}
    families_18 = {_norm(f["name"]) for f in rows[18]["families"]}
    kyber, _ = _alias(raw["aliases"], "Kyber768")
    dilithium, _ = _alias(raw["aliases"], "Dilithium5")
    assert _norm(kyber) in families_17
    assert _norm(dilithium) in families_18
    for row_id in (11, 12, 13, 14):
        names = {_norm(f["name"]) for f in rows[row_id]["families"]}
        assert _norm(kyber) not in names and _norm(dilithium) not in names, row_id
