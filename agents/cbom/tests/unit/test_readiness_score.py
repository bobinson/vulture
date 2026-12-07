"""0110 readiness score (design §5.10, §10.1a "Readiness"; D8, D12).

`score = (200 * ready + total) // (2 * total)`, `total = ready + not_ready`, over in-scope
items only (key establishment, signature, certificate, protocol), one unit per
`(asset bom-ref, file)`. Exercised through `assemble()` (the plan names no separate
function). Items use the vocabulary documented in `test_matrix_rows.py`.
"""

import pytest

from cbom_agent.core.assemble import assemble
from cbom_agent.core.model import CryptoItem, Inventory, Library
from cbom_agent.core.policy import load_policy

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
READINESS_KEYS = {
    "status",
    "scope",
    "policy",
    "in_scope_total",
    "ready",
    "not_ready",
    "counts",
    "by_function",
    "quantum",
    "shor_vulnerable_key_establishment",
    "libraries",
    "incomplete_sources",
    "incomplete_sources_total",
    "document",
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


def inventory(items: list[CryptoItem], libraries: list[Library] | None = None) -> Inventory:
    return Inventory(
        items=list(items),
        libraries=list(libraries or []),
        owners={},
        not_scanned=[],
        complete=True,
        long_lines_skipped=0,
    )


def ready_item(path: str = "src/ready.py", line: int = 1) -> CryptoItem:
    return item("ml-kem", "1024", function="key_establishment", primitive="kem", path=path,
                line=line)


def not_ready_item(path: str = "src/legacy.py", line: int = 1) -> CryptoItem:
    return item("rsa", "2048", function="key_establishment", primitive="pke", path=path,
                line=line)


def tls(version: str, *parts: CryptoItem, path: str = "conf/nginx.conf") -> CryptoItem:
    return item("tls", version, function="protocol", source_kind="config", path=path,
                parts=parts)


@pytest.fixture(scope="module")
def policy():
    return load_policy()


def _run(policy, items, *, scope="full", status="complete", libraries=None):
    return assemble(inventory(items, libraries), policy, scope=scope, status=status)


def _items(ready: int, not_ready: int) -> list[CryptoItem]:
    return [ready_item(path=f"src/r{i}.py") for i in range(ready)] + [
        not_ready_item(path=f"src/n{i}.py") for i in range(not_ready)
    ]


# --------------------------------------------------------------------------- formula


@pytest.mark.parametrize(
    ("ready", "not_ready", "score"),
    [
        (1, 0, 100),
        (0, 1, 0),
        (0, 3, 0),
        (1, 1, 50),
        (1, 2, 33),
        (2, 1, 67),
        (1, 5, 17),
        (1, 7, 13),
        (5, 3, 63),
        (3, 5, 38),
        (7, 1, 88),
    ],
)
def test_score_half_up(policy, ready, not_ready, score):
    result = _run(policy, _items(ready, not_ready))
    assert result.score == score
    assert result.score == (200 * ready + (ready + not_ready)) // (2 * (ready + not_ready))
    readiness = result.pqc_readiness
    assert readiness["ready"] == ready
    assert readiness["not_ready"] == not_ready
    assert readiness["in_scope_total"] == ready + not_ready


def test_exact_half_rounds_up(policy):
    # 1 of 200 = 0.5 %, half-up gives 1, not 0 (banker's rounding would give 0).
    assert _run(policy, _items(1, 199)).score == 1


def test_example_one_ready_two_not_ready_is_33(policy):
    items = [
        ready_item(),
        not_ready_item(),
        item("ecdsa", "P-256", function="signature", primitive="signature", path="src/s.py"),
    ]
    assert _run(policy, items).score == 33


def test_example_one_ready_of_eight_is_13(policy):
    assert _run(policy, _items(1, 7)).score == 13


def test_no_in_scope_item_scores_100_with_total_zero(policy):
    result = _run(policy, [])
    assert result.score == 100
    readiness = result.pqc_readiness
    assert (readiness["in_scope_total"], readiness["ready"], readiness["not_ready"]) == (0, 0, 0)
    assert all(n == 0 for n in readiness["counts"].values())
    assert readiness["shor_vulnerable_key_establishment"] == 0


def test_only_out_of_scope_items_score_100_with_total_zero(policy):
    items = [
        item("md5", function="hash", primitive="hash"),
        item("aes", "128", function="symmetric", primitive="block-cipher"),
        item("hkdf", function="kdf", primitive="kdf"),
    ]
    result = _run(policy, items)
    assert result.score == 100
    assert result.pqc_readiness["in_scope_total"] == 0


# --------------------------------------------------------------------------- D8


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_failed_or_partial_scores_zero(policy, status):
    result = _run(policy, _items(3, 0), status=status)
    assert result.score == 0
    assert result.pqc_readiness["status"] == status


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_failed_or_partial_with_nothing_found_is_not_100(policy, status):
    assert _run(policy, [], status=status).score == 0


def test_complete_status_copied(policy):
    assert _run(policy, _items(1, 0)).pqc_readiness["status"] == "complete"


# --------------------------------------------------------------------------- what counts


@pytest.mark.parametrize(
    ("built", "ready"),
    [
        pytest.param(ready_item(), True, id="cnsa2"),
        pytest.param(item("lms", "SHA-256/192", function="signature", primitive="signature"),
                     True, id="lms-restricted"),
        pytest.param(
            tls("1.3",
                item("hybrid", "SecP384r1MLKEM1024", function="key_establishment",
                     primitive="kem",
                     parts=(item("ml-kem", "1024", function="key_establishment",
                                 primitive="kem"),
                            item("ecdh", "P-384", function="key_establishment",
                                 primitive="key-agree"))),
                item("aes", "256", function="symmetric", primitive="ae"),
                item("sha-384", function="hash", primitive="hash")),
            True, id="hybrid_approved"),
        pytest.param(item("ecdh", "P-384", function="key_establishment", primitive="key-agree"),
                     False, id="cnsa1_interim"),
        pytest.param(not_ready_item(), False, id="not_approved"),
        pytest.param(item("rsa", "1024", function="signature", primitive="signature"), False,
                     id="broken"),
        pytest.param(item("rsa", None, function="key_establishment", primitive="pke"), False,
                     id="unknown-shor"),
        pytest.param(item("ml-kem", None, function="key_establishment", primitive="kem"), False,
                     id="unknown-pq"),
        pytest.param(tls("1.3"), False, id="tls13-nothing-visible"),
    ],
)
def test_in_scope_bucket(policy, built, ready):
    readiness = _run(policy, [built]).pqc_readiness
    assert readiness["in_scope_total"] == 1
    assert (readiness["ready"], readiness["not_ready"]) == ((1, 0) if ready else (0, 1))


@pytest.mark.parametrize(
    "built",
    [
        pytest.param(item("md5", function="hash", primitive="hash"), id="hash-broken"),
        pytest.param(item("sha3-384", function="hash", primitive="hash"), id="hash-restricted"),
        pytest.param(item("sha-384", function="hash", primitive="hash"), id="hash-cnsa2"),
        pytest.param(item("aes", "256", function="symmetric", primitive="block-cipher"),
                     id="symmetric-cnsa2"),
        pytest.param(item("des", function="symmetric", primitive="block-cipher"),
                     id="symmetric-broken"),
        pytest.param(item("hkdf", function="kdf", primitive="kdf"), id="not_covered"),
        pytest.param(item("hmac", function="mac", primitive="mac"), id="mac"),
    ],
)
def test_out_of_scope_items_never_move_the_score(policy, built):
    base = _items(1, 1)
    with_extra = _run(policy, [*base, built])
    assert with_extra.score == _run(policy, base).score == 50
    assert with_extra.pqc_readiness["in_scope_total"] == 2


def test_one_unit_per_bom_ref_and_file(policy):
    same_file = [not_ready_item(line=1), not_ready_item(line=40), ready_item()]
    readiness = _run(policy, same_file).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"]) == (1, 1)


def test_same_asset_in_two_files_counts_twice(policy):
    items = [not_ready_item(path="a.py"), not_ready_item(path="b.py"), ready_item()]
    readiness = _run(policy, items).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"]) == (1, 2)


def test_different_assets_in_one_file_count_separately(policy):
    items = [
        not_ready_item(path="x.py"),
        item("rsa", "1024", function="key_establishment", primitive="pke", path="x.py", line=2),
        ready_item(path="x.py", line=3),
    ]
    readiness = _run(policy, items).pqc_readiness
    assert (readiness["ready"], readiness["not_ready"]) == (1, 2)


# --------------------------------------------------------------------------- the block


def test_readiness_block_keys(policy):
    readiness = _run(policy, _items(1, 1)).pqc_readiness
    assert set(readiness) == READINESS_KEYS
    assert "score" not in readiness


def test_policy_reference(policy):
    ref = _run(policy, []).pqc_readiness["policy"]
    assert ref["id"] == "nsa-pp-26-4956-v1"
    assert len(ref["sha256"]) == 64
    int(ref["sha256"], 16)


@pytest.mark.parametrize("scope", ["full", "changed-files"])
def test_scope_copied_through(policy, scope):
    assert _run(policy, _items(1, 0), scope=scope).pqc_readiness["scope"] == scope


def test_counts_has_every_class_key(policy):
    counts = _run(policy, []).pqc_readiness["counts"]
    assert set(counts) == set(CLASSES)


def test_counts_by_function_and_quantum_count_every_item(policy):
    items = [
        item("md5", function="hash", primitive="hash", path="h.py"),
        item("aes", "128", function="symmetric", primitive="block-cipher", path="c.py"),
        item("hkdf", function="kdf", primitive="kdf", path="k.py"),
        not_ready_item(),
        ready_item(),
        item("ecdsa", "P-384", function="signature", primitive="signature", path="s.py"),
    ]
    readiness = _run(policy, items).pqc_readiness
    counts = readiness["counts"]
    assert counts["broken"] == 1
    assert counts["not_approved"] == 2
    assert counts["not_covered"] == 1
    assert counts["cnsa2"] == 1
    assert counts["cnsa1_interim"] == 1
    by_function = readiness["by_function"]
    expected = {
        "hash": {"broken": 1},
        "symmetric": {"not_approved": 1},
        "kdf": {"not_covered": 1},
        "key_establishment": {"not_approved": 1, "cnsa2": 1},
        "signature": {"cnsa1_interim": 1},
    }
    for function, classes in expected.items():
        nonzero = {k: v for k, v in by_function[function].items() if v}
        assert nonzero == classes, function
    assert readiness["quantum"] == {"shor_vulnerable": 2, "pq": 1, "symmetric": 3}
    assert readiness["in_scope_total"] == 3


def test_shor_vulnerable_key_establishment(policy):
    items = [
        not_ready_item(path="a.py"),
        item("ecdh", "P-384", function="key_establishment", primitive="key-agree", path="b.py"),
        tls("1.3", item("aes", "256", function="symmetric", primitive="ae")),
        item("ecdsa", "P-256", function="signature", primitive="signature", path="c.py"),
        ready_item(),
        item("md5", function="hash", primitive="hash"),
    ]
    readiness = _run(policy, items).pqc_readiness
    # RSA and ECDH key establishment plus the TLS setting (groups not visible -> shor).
    assert readiness["shor_vulnerable_key_establishment"] == 3


def test_libraries_count(policy):
    libraries = [
        Library(ecosystem="pypi", name="cryptography", version="42.0.0",
                purl="pkg:pypi/cryptography@42.0.0", path="poetry.lock"),
        Library(ecosystem="npm", name="node-forge", version="1.3.1",
                purl="pkg:npm/node-forge@1.3.1", path="package-lock.json"),
    ]
    assert _run(policy, [], libraries=libraries).pqc_readiness["libraries"] == 2


def test_document_state_is_a_known_value(policy):
    document = _run(policy, _items(1, 0)).pqc_readiness["document"]
    assert document in {"included", "dropped_for_size", "not_built", "not_stored"}


def test_score_is_the_assembled_score_not_a_second_copy(policy):
    result = _run(policy, _items(1, 2))
    assert isinstance(result.score, int)
    assert "score" not in result.pqc_readiness
