"""0110 round 2 coverage: the branches the round 2 RED files do not reach.

Key structure (#5), the CA marker of a certificate with unreadable extensions and the CA
bundle edges (#4), the confirmation keys of a row and the `alg` fallback (#9), the place
of an asset seen and inferred on one line (#8), and the PHP rows the RED file does not name
(#3).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509

from cbom_agent.core import detect, keys
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.assets import Assessed
from cbom_agent.core.curves import DIR, FILE
from cbom_agent.core.cyclonedx import _add_place, _inferred_properties
from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

# --------------------------------------------------------------------------- helpers


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path, config: CbomConfig | None = None) -> tuple[Any, Any]:
    clear_caches()
    config = config or CbomConfig()
    inv = analyze(sorted(tree_files(str(root))), root, config)
    return inv, assemble(inv, load_policy(), scope="full", status="complete", config=config)


def _items(inv: Any, rel: str) -> list[tuple[int, str, str | None, str | None]]:
    return [(i.line, i.family, i.parameter, i.function) for i in inv.items if i.path == rel]


# --------------------------------------------------------------------------- #5 DER structure


@pytest.mark.parametrize(("data", "shaped"), [
    (b"\x30\x2e\x02" + b"\x00" * 45, True),       # short form, INTEGER first (a private key)
    (b"\x30\x2a\x30" + b"\x00" * 41, True),       # short form, SEQUENCE first (SPKI)
    (b"\x30\x00", False),                          # empty SEQUENCE: nothing to read
    (b"\x30\x2e\x02" + b"\x00" * 10, False),       # short form longer than the file
    (b"0abc-not-a-key-but-a-text-secret-of-sixty-or-more-characters-for-sure-ok", False),
    (b"0x0" + b"1" * 200, True),                    # [V] text shaped like DER: residual
    (b"\x30\x81\x80" + b"\x00" * 4, True),         # long form, one length byte
    (b"\x30\x84\x00\x00\x01\x00", True),           # long form, four length bytes
    (b"\x30\x80" + b"\x00" * 8, False),            # indefinite length: not DER
    (b"\x30\x85\x00\x00\x00\x01\x00", False),      # five length bytes
    (b"\x30\x82\x01", False),                      # length bytes missing
    (b"\x30", False),                              # no length at all
    (b"\x31\x02\x00\x00", False),                  # a SET, not a SEQUENCE
    (b"", False),
], ids=["short-int", "short-seq", "empty-seq", "short-overlong", "text", "text-residual",
        "long-1", "long-4", "indefinite", "long-5", "cut", "tag-only", "set", "empty"])
def test_der_shape(data: bytes, shaped: bool) -> None:
    assert keys.der_shaped(data) is shaped


# --------------------------------------------------------------------------- #4 CA marker


class _BadExtensions:
    """A certificate whose extensions do not parse."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    @property
    def extensions(self) -> Any:
        raise self.error


@pytest.mark.parametrize("error", [
    ValueError("bad extension"),
    x509.DuplicateExtension("duplicate", x509.oid.ExtensionOID.BASIC_CONSTRAINTS),
], ids=["value-error", "duplicate"])
def test_unparseable_extensions_read_as_no_ca(error: Exception) -> None:
    assert keys._is_ca(_BadExtensions(error)) is False


# --------------------------------------------------------------------------- #4 bundle edges


def _ca_cert(family: str, parameter: str, line: int, *, sha1: bool = False,
             root: bool = True) -> CryptoItem:
    key = CryptoItem(family, parameter, "signature", "signature", "certificate", "pki/b.pem", line)
    digest = CryptoItem("sha-1" if sha1 else "sha-384", None, "hash", "hash", "certificate",
                        "pki/b.pem", line)
    details = () if root else (("ca", "true"),)
    return CryptoItem(family, parameter, "signature", "certificate",
                      "ca_root" if root else "certificate", "pki/b.pem", line,
                      "-----BEGIN CERTIFICATE-----", parts=(key, digest), details=details)


def _assembled(items: list[CryptoItem], config: CbomConfig | None = None) -> Any:
    from cbom_agent.core.model import Inventory

    return assemble(Inventory(items, []), load_policy(), scope="full", status="complete",
                    config=config)


def test_bundle_without_sha1_has_no_sha1_line_and_counts_quiet_certificates() -> None:
    """A CA that raises nothing (ML-DSA-87, CNSA 2.0) still counts and is still cited."""
    items = [_ca_cert("ml-dsa", "87", 3, root=False), _ca_cert("rsa", "2048", 10)]
    out = _assembled(items)
    (finding,) = out.findings
    assert finding["check_id"] == "cbom.certificate.bundle"
    assert finding["title"] == "CA bundle: 2 certificates"
    assert finding["line_start"] == 3
    assert "SHA-1" not in finding["description"]
    assert len([r for r in finding["references"] if r.startswith("cbom:crypto/")]) == 2


def test_bundle_raises_nothing_when_certificates_are_not_finding_functions() -> None:
    items = [_ca_cert("rsa", "2048", 3, sha1=True), _ca_cert("rsa", "3072", 10)]
    config = CbomConfig(finding_functions=("key_establishment",))
    assert _assembled(items, config).findings == []


def test_leaf_beside_a_bundle_keeps_its_own_finding() -> None:
    leaf = CryptoItem("rsa", "2048", "signature", "certificate", "certificate", "pki/b.pem", 20,
                      "-----BEGIN CERTIFICATE-----")
    items = [_ca_cert("rsa", "2048", 3, sha1=True), _ca_cert("ecdsa", "P-256", 10), leaf]
    out = _assembled(items)
    lines = sorted((f["line_start"], f["check_id"]) for f in out.findings)
    assert lines == [(3, "cbom.certificate.bundle"), (20, "cbom.certificate.rsa")]
    assert "Signed with SHA-1: 1" in out.findings[0]["description"]


# --------------------------------------------------------------------------- #9 row keys


def _raw(**extra: Any) -> dict[str, Any]:
    return {"id": "t-row", "kind": "algorithm", "family": "rsa", "languages": ["go"],
            "anchors": ["x("], "regex": r"x\(", "ignore_case": False, "captures": {},
            "provider": "stdlib", **extra}


@pytest.mark.parametrize("extra", [
    {"within": 8},
    {"confirmed_by": "m"},
    {"confirmed_by": "m", "within": 0},
    {"confirmed_by": "m", "within": 21},
    {"confirmed_by": "m", "within": True},
    {"confirmed_by": 3, "within": 8},
], ids=["within-alone", "confirmed-alone", "zero", "too-wide", "bool", "id-not-text"])
def test_bad_confirmation_keys_are_refused(extra: dict[str, Any]) -> None:
    with pytest.raises(detect.PatternError):
        detect._row(_raw(**extra))


def test_confirmation_keys_are_accepted() -> None:
    row = detect._row(_raw(confirmed_by="m", within=20))
    assert row.paired and row.extra["within"] == 20


def test_family_map_without_an_alg_match_keeps_the_row_family() -> None:
    row = detect._row(_raw(regex=r"x\((?:(?P<alg>md5)|)", family_map={"md5": "md5"}))
    match = row.regex.search("x(")
    assert match is not None and row.family_for(match) == "rsa"


def test_parse_whose_check_row_is_not_in_play_is_dropped(neutral_dir: Path) -> None:
    """No type-check anchor anywhere in the file: the marker row is not in play, and the
    parse still needs it."""
    root = _write(neutral_dir.resolve() / "repo", {"k/load.go": (
        "package k\n\nfunc f() {\n\tparsed, err := x509.ParsePKIXPublicKey(b)\n\t_ = parsed\n}\n")})
    inv, _ = _scan(root)
    assert inv.items == []


def test_two_parses_share_one_type_check(neutral_dir: Path) -> None:
    root = _write(neutral_dir.resolve() / "repo", {"k/load.go": (
        "package k\n\nfunc f() {\n"
        "\ta, _ := x509.ParsePKIXPublicKey(b)\n"
        "\tc, _ := x509.ParsePKIXPublicKey(d)\n"
        "\tk, ok := c.(*rsa.PublicKey)\n}\n")})
    inv, _ = _scan(root)
    assert _items(inv, "k/load.go") == [(4, "rsa", None, "key_establishment"),
                                         (5, "rsa", None, "key_establishment")]


# --------------------------------------------------------------------------- #8 places


def _entry(line: int, inferred: str | None) -> Assessed:
    item = CryptoItem("ecdsa", "P-256", "signature", "signature", "code", "a.go", line)
    return Assessed(item, load_policy().assess(item), "crypto/ecdsa/P-256/signature", inferred)


@pytest.mark.parametrize("order", [(None, FILE), (FILE, None), (DIR, FILE)],
                         ids=["seen-first", "inferred-first", "both-inferred"])
def test_a_place_seen_on_its_line_is_never_marked_inferred(order: tuple[Any, Any]) -> None:
    places: dict[tuple[str, int], str | None] = {}
    for source in order:
        _add_place(places, _entry(4, source))
    expected = None if None in order else order[-1]
    assert places == {("a.go", 4): expected}


def test_inferred_places_are_properties_in_place_order() -> None:
    places = {("b.go", 2): DIR, ("a.go", 9): None, ("a.go", 4): FILE}
    assert _inferred_properties(places) == [
        {"name": "vulture:parameter_source", "value": "inferred_file a.go:4"},
        {"name": "vulture:parameter_source", "value": "inferred_dir b.go:2"},
    ]


def test_owner_context_is_unchanged_by_inference(neutral_dir: Path) -> None:
    """The occurrence context stays `owners=...` (read by prefix downstream)."""
    root = _write(neutral_dir.resolve() / "repo", {
        "CODEOWNERS": "* @crypto\n",
        "t/es.go": 'package t\n\nfunc f() {\n\ta := "ES256"\n\tok := ecdsa.Verify(p, h, r, s)\n}\n'})
    _, out = _scan(root)
    (asset,) = [c for c in out.document["components"] if c["bom-ref"].startswith("crypto/ecdsa/")]
    assert {o["additionalContext"] for o in asset["evidence"]["occurrences"]} == {"owners=@crypto"}
    assert {"name": "vulture:parameter_source", "value": "inferred_file t/es.go:5"} in asset[
        "properties"]


def test_jwt_name_and_curveless_call_on_one_line(neutral_dir: Path) -> None:
    root = _write(neutral_dir.resolve() / "repo", {"t/es.go": (
        'package t\n\nfunc f() {\n\tok := ecdsa.Verify(pub, h, r, s) && alg == "ES256"\n}\n')})
    _, out = _scan(root)
    (asset,) = [c for c in out.document["components"] if c["bom-ref"].startswith("crypto/ecdsa/")]
    assert asset["bom-ref"].startswith("crypto/ecdsa/P-256/")
    assert asset["evidence"]["occurrences"] == [{"location": "t/es.go", "line": 4}]


def test_a_curveless_use_with_no_curve_nearby_stays_unknown(neutral_dir: Path) -> None:
    """No curve of the family in the file or the directory: the use stays unknown and the
    document says nothing about inference."""
    root = _write(neutral_dir.resolve() / "repo", {"app/kex.py": "s = k.exchange(ec.ECDH(), p)\n"})
    inv, out = _scan(root)
    assert _items(inv, "app/kex.py") == [(1, "ecdh", None, "key_establishment")]
    assert "inferred" not in str(out.document).lower()


# --------------------------------------------------------------------------- #3 more PHP rows

PHP_ROWS = [
    ("$c = sodium_crypto_secretstream_xchacha20poly1305_init_push($k);", "xchacha20-poly1305",
     None),
    ("$c = sodium_crypto_secretbox_xchacha20poly1305($m, $n, $k);", "xchacha20-poly1305", None),
    ("$s = sodium_crypto_stream_chacha20_ietf_xor($m, $n, $k);", "chacha20", None),
    ("$s = sodium_crypto_stream_salsa20($l, $n, $k);", "salsa20", None),
    ("$c = sodium_crypto_aead_aegis128l_encrypt($m, $a, $n, $k);", "aegis-128l", None),
    ("$c = ParagonIE_Sodium_Compat::crypto_aead_aes256gcm_encrypt($m, $a, $n, $k);", "aes", "256"),
    ("$r = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA, "
     "'private_key_bits' => 2048]);", "dsa", "2048"),
    ("$ok = openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA384);", "sha-384", None),
]


@pytest.mark.parametrize(("code", "family", "parameter"), PHP_ROWS,
                         ids=[re.search(r"(?:crypto|openssl)_\w+", r[0]).group(0) + str(n)
                              for n, r in enumerate(PHP_ROWS)])
def test_more_php_rows(neutral_dir: Path, code: str, family: str, parameter: str | None) -> None:
    root = _write(neutral_dir.resolve() / "repo", {"src/C.php": f"<?php\n{code}\n"})
    inv, _ = _scan(root)
    found = {(f, p) for _, f, p, _ in _items(inv, "src/C.php")}
    assert (family, parameter) in found, found


def test_ristretto_scalarmult_is_not_x25519(neutral_dir: Path) -> None:
    root = _write(neutral_dir.resolve() / "repo", {
        "src/R.php": "<?php\n$q = sodium_crypto_scalarmult_ristretto255($n, $p);\n"})
    inv, _ = _scan(root)
    assert inv.items == []


# --------------------------------------------------------------------------- #6 Go HMAC


def test_go_hmac_names_its_hash_when_visible(neutral_dir: Path) -> None:
    root = _write(neutral_dir.resolve() / "repo", {"m/mac.go": (
        "package m\n\nfunc f() {\n"
        "\ta := hmac.New(sha256.New, key)\n"
        "\tb := hmac.New(newHash, key)\n"
        "\tc := hmac.New(sha1.NewFoo, key)\n}\n")})
    inv, out = _scan(root)
    assert _items(inv, "m/mac.go") == [(4, "hmac", "SHA-256", "mac"), (5, "hmac", None, "mac"),
                                        (6, "hmac", None, "mac")]  # `sha1.NewFoo` is not SHA-1
    assert {load_policy().assess(i).verdict.cls for i in inv.items} == {"not_covered"}
    assert out.findings == []
