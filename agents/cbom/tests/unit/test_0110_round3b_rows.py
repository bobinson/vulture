"""0110 round 3b edges (B, D): the `label` and `signer` row keys, the label line rule, the
signer binding, and the bounded quantifiers of the two code-level patterns behind them."""

from __future__ import annotations

import re._parser as sre_parse  # type: ignore[import-not-found]
from pathlib import Path
from typing import Any

import pytest
from _round3b import assert_default, scan

from cbom_agent.core import detect


def _raw(**changes: Any) -> dict[str, Any]:
    raw = {"id": "t", "kind": "algorithm", "family": "rsa", "languages": ["python"],
           "anchors": ["x"], "regex": r"x(?P<who>\w{1,8})", "ignore_case": False, "captures": {}}
    return {**raw, **changes}


@pytest.mark.parametrize("changes", [
    {"label": "yes"},
    {"label": 1},
    {"signer": "nobody"},
    {"signer": 3},
], ids=["label-string", "label-int", "signer-no-group", "signer-not-a-name"])
def test_loader_refuses_a_malformed_label_or_signer(changes: dict[str, Any]) -> None:
    with pytest.raises(detect.PatternError):
        detect._row(_raw(**changes))


def test_a_row_without_the_keys_is_neither_label_nor_signer() -> None:
    row = detect._row(_raw())
    assert row.signer is None
    assert not row.is_label("x = 'RS256'")


def test_a_signer_row_names_its_group() -> None:
    assert detect._row(_raw(signer="who")).signer == "who"


@pytest.mark.parametrize(("line", "label"), [
    ("const ALG = 'RS256';", True),
    ('rec := KeyRecord{Algo: "RS256"}', True),
    ("VALUES ($1, $2, 'RS256') ON CONFLICT (key_name) DO NOTHING", True),
    ("x = jwt.GetSigningMethod(\"RS256\")", True),
    ("const t = jwt.sign(p, k, { algorithm: 'RS256' });", False),
    ("token = jwt.encode(payload, key, algorithm=\"RS256\")", False),
    ("JWT.encode(payload, rsa_private, 'RS256')", False),
    ("$t = JWT::decode($jwt, new Key($key, 'RS256'));", False),
    ("jws.verify(sig, 'RS256', pub)", False),
    ("jsonwebtoken.sign (p, k, { algorithm: 'PS256' })", False),
], ids=["const", "struct", "sql", "lookup", "js-sign", "py-encode", "rb-encode", "php-decode",
        "jws-verify", "space"])
def test_a_label_is_a_quoted_name_on_a_line_that_calls_no_jwt_method(line: str,
                                                                      label: bool) -> None:
    row = next(r for r in detect.rows_by_language()["javascript"] if r.id == "jwt-rsa")
    assert row.is_label(line) is label


@pytest.mark.parametrize("pattern", [detect._LABEL_CALL.pattern, detect._BINDS.pattern],
                         ids=["label-call", "binds"])
def test_the_code_level_patterns_are_bounded(pattern: str) -> None:
    assert not list(detect.problems(sre_parse.parse(pattern)))


@pytest.mark.parametrize(("prefix", "name"), [
    ("\tkey, err := ", "key"),
    ("var key = ", "key"),
    ("    private_key = ", "private_key"),
    ("if key == ", None),
    ("return ", None),
    ("cfg.key = ", None),
])
def test_the_name_a_key_line_assigns(prefix: str, name: str | None) -> None:
    bound = detect._BINDS.fullmatch(prefix)
    assert (bound.group("name") if bound else None) == name


def _items(neutral_dir: Path, rel: str, text: str) -> list[tuple[int, str, str | None, str | None]]:
    inv, _ = scan(neutral_dir, {rel: text})
    return [(i.line, i.family, i.parameter, i.function) for i in inv.items if i.path == rel]


def test_a_signer_takes_the_family_of_its_key_never_its_size(neutral_dir: Path) -> None:
    text = ("package pki\n\nfunc f() {\n"
            "\tkey, err := rsa.GenerateKey(rand.Reader, 3072)\n"
            "\tder, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)\n}\n")
    assert (5, "rsa", None, "signature") in _items(neutral_dir, "pki/issue.go", text)


def test_a_signer_resolves_through_a_confirmed_key(neutral_dir: Path) -> None:
    """A PKCS#8 key confirmed RSA by its type check, then signing a certificate."""
    text = ("package pki\n\nfunc f() {\n"
            "\tk, err := x509.ParsePKCS8PrivateKey(der)\n"
            "\tpriv := k.(*rsa.PrivateKey)\n"
            "\tout, err := x509.CreateCertificate(rand.Reader, t, t, pub, k)\n}\n")
    assert (6, "rsa", None, "signature") in _items(neutral_dir, "pki/issue.go", text)


def test_a_signer_used_before_its_key_is_made_gives_nothing(neutral_dir: Path) -> None:
    text = ("package pki\n\nfunc f() {\n"
            "\tder, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)\n"
            "\tkey, err := rsa.GenerateKey(rand.Reader, 3072)\n}\n")
    assert [line for line, *_ in _items(neutral_dir, "pki/issue.go", text)] == [5]


def test_a_name_rebound_to_another_algorithm_no_longer_names_the_key(neutral_dir: Path) -> None:
    """`key` first holds an RSA key, then an ECDSA key that signs: the RSA key is not the
    signer, so no RSA signature is read on the signing line and the RSA key keeps the
    default."""
    text = ("package pki\n\nfunc f() {\n"
            "\tkey, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
            "\t_ = key\n"
            "\tkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"
            "\tder, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)\n}\n")
    found = _items(neutral_dir, "pki/issue.go", text)
    assert [line for line, *_ in found] == [4, 6], found
    _, out = scan(neutral_dir, {"pki/issue.go": text})
    assert_default(out, "pki/issue.go", 4)
