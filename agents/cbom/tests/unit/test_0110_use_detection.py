"""0110 D-A (RED): cryptography in USE is inventoried, not only key generation (§5.5).

Found by running `vulture check --types cbom` on this repository: the Go rows saw only
`ecdsa.GenerateKey` / `rsa.GenerateKey`, so the broker's ES256 signer (sign / verify with
`ecdsa.Sign` / `ecdsa.Verify`, keys parsed with `x509.Parse*`, curve checked with
`elliptic.P256()`) left no trace in the CBOM.

Covers, per language, signature use and key loading:
- Go: `ecdsa.Sign|SignASN1|Verify|VerifyASN1`, `elliptic.P256|P384|P521()` (an ECDSA curve
  unless `ecdh.` is on the line), `rsa.SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS`,
  `rsa.EncryptOAEP|EncryptPKCS1v15|DecryptOAEP`, `ed25519.Sign|Verify`,
  `x509.ParseECPrivateKey`, `x509.ParsePKCS1PrivateKey`;
- JWT algorithm names as string literals (`"ES256"` ... `"EdDSA"`); `HS*` are MACs: no item;
- Python `cryptography`: `ec.ECDSA(`, `.sign(` with `padding.PSS` / `padding.PKCS1v15`,
  `ec.ECDH(`, `ed25519.Ed25519PrivateKey.generate()`;
- Node: `createSign` / `createVerify('RSA-SHA256')`, `generateKeyPair[Sync]('ec'|'ed25519')`,
  `jsonwebtoken` / `jose` algorithm options (through the JWT names).

A parameter is captured only from its literal on the matched line (as every row). The same
asset (bom-ref) gathers every occurrence; findings stay one per
`(check_id, category, file, line)` (§5.9.9, frozen `test_findings_shape`). Comment lines,
test files and lines over 400 characters are not matched.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

LINE_CAP = 400  # D26

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _inventory(root: Path) -> Any:
    clear_caches()
    return analyze(sorted(tree_files(str(root))), root, CbomConfig())


def _assembled(root: Path) -> Any:
    return assemble(_inventory(root), load_policy(), scope="full", status="complete")


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _unknown(param: Any) -> bool:
    return _norm(param) in ("", "unknown")


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _triples(items: list[Any]) -> set[tuple[str, str, str]]:
    return {(_norm(i.family), _norm(i.parameter), _norm(i.function)) for i in items}


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def _one_line_file(root: Path, rel: str, marker: str, code: str) -> None:
    """The code on line 3 under a two-line comment header."""
    _write(root, {rel: f"{marker} header line\n{marker} second header line\n{code}\n"})


def _assert_item(inv: Any, rel: str, line: int, family: str, function: str,
                 param: str | None) -> None:
    """Some item at `rel:line` has the family and function; its parameter is `param`
    (normalised), or unknown when `param` is None."""
    found = [i for i in _at(inv, rel, line)
             if _norm(i.family) == _norm(family) and _norm(i.function) == _norm(function)]
    assert found, _show(inv)
    params = {_norm(i.parameter) for i in found}
    if param is None:
        assert all(_unknown(p) for p in params), params
    else:
        assert params == {_norm(param)}, params


def _assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def _occurrences(component: dict) -> list[tuple[str, int]]:
    occ = (component.get("evidence") or {}).get("occurrences") or []
    return [(o["location"], o.get("line", 0)) for o in occ]


def _ecdsa_p256_assets(doc: dict) -> list[dict]:
    return [a for a in _assets(doc)
            if "ecdsa" in a["bom-ref"].lower() and "p256" in _norm(a["bom-ref"])]


# --------------------------------------------------------------------------- Go: use and loading

# (rel, code, family, function, parameter or None for unknown)
GO_USES = [
    ("cmd/sign.go", "r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])",
     "ecdsa", "signature", None),
    ("cmd/sign_asn1.go", "sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])",
     "ecdsa", "signature", None),
    ("cmd/verify.go", "if !ecdsa.Verify(pub, digest[:], r, s) {",
     "ecdsa", "signature", None),
    ("cmd/verify_asn1.go", "ok := ecdsa.VerifyASN1(pub, digest[:], sig)",
     "ecdsa", "signature", None),
    ("cmd/curve256.go", "if key.Curve != elliptic.P256() {", "ecdsa", "signature", "P-256"),
    ("cmd/curve384.go", "if key.Curve != elliptic.P384() {", "ecdsa", "signature", "P-384"),
    ("cmd/curve521.go", "if key.Curve != elliptic.P521() {", "ecdsa", "signature", "P-521"),
    ("cmd/rsa_sign.go", "sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hashed[:])",
     "rsa", "signature", None),
    ("cmd/rsa_pss.go", "sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, hashed[:], nil)",
     "rsa", "signature", None),
    ("cmd/rsa_verify.go", "err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, hashed[:], sig)",
     "rsa", "signature", None),
    ("cmd/rsa_vpss.go", "err := rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, hashed[:], sig, nil)",
     "rsa", "signature", None),
    ("cmd/rsa_oaep.go", "ct, err := rsa.EncryptOAEP(hash, rand.Reader, &pub, msg, nil)",
     "rsa", "key_establishment", None),
    ("cmd/rsa_v15.go", "ct, err := rsa.EncryptPKCS1v15(rand.Reader, &pub, msg)",
     "rsa", "key_establishment", None),
    ("cmd/rsa_dec.go", "pt, err := rsa.DecryptOAEP(hash, rand.Reader, priv, ct, nil)",
     "rsa", "key_establishment", None),
    ("cmd/ed_sign.go", "sig := ed25519.Sign(priv, msg)", "eddsa", "signature", "ignore"),
    ("cmd/ed_verify.go", "ok := ed25519.Verify(pub, msg, sig)", "eddsa", "signature", "ignore"),
]


@pytest.mark.parametrize(("rel", "code", "family", "function", "param"), GO_USES,
                         ids=[r[0] for r in GO_USES])
def test_go_signature_and_encryption_use_is_detected(
    neutral_dir: Path, rel: str, code: str, family: str, function: str, param: str | None,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, rel, "//", code)
    inv = _inventory(root)
    if param == "ignore":  # Ed25519 is the only parameter; its spelling is the builder's
        assert any(_norm(i.family) == family and _norm(i.function) == _norm(function)
                   for i in _at(inv, rel, 3)), _show(inv)
        return
    _assert_item(inv, rel, 3, family, function, param)


@pytest.mark.parametrize(("code", "family"), [
    ("key, err := x509.ParseECPrivateKey(block.Bytes)", "ecdsa"),
    ("key, err := x509.ParsePKCS1PrivateKey(block.Bytes)", "rsa"),
], ids=["ec", "pkcs1"])
def test_go_key_loading_is_detected(neutral_dir: Path, code: str, family: str) -> None:
    # [V] the function of a parsed key (signature or key establishment) is the builder's
    # call; the family and the line are decidable, the parameter is not on the line.
    root = _root(neutral_dir)
    _one_line_file(root, "cmd/load.go", "//", code)
    inv = _inventory(root)
    found = [i for i in _at(inv, "cmd/load.go", 3) if _norm(i.family) == family]
    assert found, _show(inv)
    assert all(_unknown(i.parameter) for i in found)


def test_curve_literal_on_the_sign_line_is_captured(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, "cmd/sign.go", "//",
                   "sig, err := ecdsa.SignASN1(rand.Reader, mustKey(elliptic.P384()), digest[:])")
    inv = _inventory(root)
    items = _at(inv, "cmd/sign.go", 3)
    assert _triples(items) == {("ecdsa", "p384", "signature")}, _show(inv)


def test_curve_on_another_line_is_not_captured(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"cmd/sign.go": (
        "package cmd\n"
        "var curve = elliptic.P384()\n"
        "func s() { sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:]) }\n"
    )})
    inv = _inventory(root)
    _assert_item(inv, "cmd/sign.go", 2, "ecdsa", "signature", "P-384")
    _assert_item(inv, "cmd/sign.go", 3, "ecdsa", "signature", None)


def test_elliptic_curve_beside_ecdh_is_not_an_ecdsa_item(neutral_dir: Path) -> None:
    # [V] stdlib curves serve ECDSA and ECDH; `ecdh.` on the line means it is not ECDSA.
    root = _root(neutral_dir)
    _write(root, {"cmd/kex.go": (
        "package cmd\n"
        "pub, err := ecdh.P256().NewPublicKey(elliptic.Marshal(elliptic.P256(), x, y))\n"
        "if key.Curve != elliptic.P256() {\n"
    )})
    inv = _inventory(root)
    assert not [i for i in _at(inv, "cmd/kex.go", 2) if _norm(i.family) == "ecdsa"], _show(inv)
    _assert_item(inv, "cmd/kex.go", 3, "ecdsa", "signature", "P-256")


def test_generate_key_with_curve_is_still_one_item(neutral_dir: Path) -> None:
    """Guard: the curve row must not double the design-named GenerateKey shape."""
    root = _root(neutral_dir)
    _one_line_file(root, "cmd/gen.go", "//",
                   "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)")
    inv = _inventory(root)
    hits = [i for i in _at(inv, "cmd/gen.go", 3) if i.function == "signature"]
    assert len(hits) == 1, _show(inv)


# --------------------------------------------------------------------------- JWT names

# (literal, family, parameter or None)
JWT_NAMES = [
    ("ES256", "ecdsa", "P-256"), ("ES384", "ecdsa", "P-384"), ("ES512", "ecdsa", "P-521"),
    ("RS256", "rsa", None), ("RS384", "rsa", None), ("RS512", "rsa", None),
    ("PS256", "rsa", None), ("PS384", "rsa", None), ("PS512", "rsa", None),
    ("EdDSA", "eddsa", "ignore"),
]


def _check_jwt(inv: Any, rel: str, family: str, param: str | None) -> None:
    if param == "ignore":
        assert any(_norm(i.family) == family and i.function == "signature"
                   for i in _at(inv, rel, 3)), _show(inv)
        return
    _assert_item(inv, rel, 3, family, "signature", param)


@pytest.mark.parametrize(("name", "family", "param"), JWT_NAMES, ids=[r[0] for r in JWT_NAMES])
def test_jwt_algorithm_literal_in_go(
    neutral_dir: Path, name: str, family: str, param: str | None,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, "auth/jwt.go", "//", f'\talgName = "{name}"')
    _check_jwt(_inventory(root), "auth/jwt.go", family, param)


@pytest.mark.parametrize(("name", "family", "param"), JWT_NAMES, ids=[r[0] for r in JWT_NAMES])
def test_jwt_algorithm_literal_in_python(
    neutral_dir: Path, name: str, family: str, param: str | None,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, "app/auth.py", "#",
                   f"claims = jwt.decode(token, key, algorithms=['{name}'])")
    _check_jwt(_inventory(root), "app/auth.py", family, param)


@pytest.mark.parametrize(("rel", "code", "family", "param"), [
    ("web/sign.js", "const t = jwt.sign(payload, key, { algorithm: 'ES256' });", "ecdsa", "P-256"),
    ("web/verify.js", "jwt.verify(t, key, { algorithms: ['RS256'] });", "rsa", None),
    ("web/jose.ts", "const t = await new SignJWT(p).setProtectedHeader({ alg: 'ES384' }).sign(k);",
     "ecdsa", "P-384"),
    ("web/ed.ts", 'const t = await new SignJWT(p).setProtectedHeader({ alg: "EdDSA" }).sign(k);',
     "eddsa", "ignore"),
], ids=["jsonwebtoken-sign", "jsonwebtoken-verify", "jose-es384", "jose-eddsa"])
def test_jwt_algorithm_option_in_node(
    neutral_dir: Path, rel: str, code: str, family: str, param: str | None,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, rel, "//", code)
    _check_jwt(_inventory(root), rel, family, param)


def test_hmac_jwt_names_produce_nothing(neutral_dir: Path) -> None:
    """HS* are MACs, out of scope; the ES256 control line in the same file is found."""
    root = _root(neutral_dir)
    _write(root, {
        "auth/jwt.go": 'package auth\nvar a = "HS256"\nvar b = "HS384"\nvar c = "HS512"\n'
                       'var d = "ES256"\n',
        "app/auth.py": "x = jwt.decode(t, k, algorithms=['HS256'])\n"
                       "y = jwt.decode(t, k, algorithms=['ES256'])\n",
    })
    inv = _inventory(root)
    assert not [i for i in inv.items if i.path == "auth/jwt.go" and i.line < 5], _show(inv)
    assert not _at(inv, "app/auth.py", 1), _show(inv)
    _assert_item(inv, "auth/jwt.go", 5, "ecdsa", "signature", "P-256")
    _assert_item(inv, "app/auth.py", 2, "ecdsa", "signature", "P-256")


def test_jwt_name_inside_a_longer_token_is_not_a_match(neutral_dir: Path) -> None:
    # [V] the literal is the whole quoted string; `algES256` (identifier) and "XES256" are not.
    root = _root(neutral_dir)
    _write(root, {"auth/jwt.go": (
        "package auth\n"
        "var a = algES256\n"
        'var b = "XES2560"\n'
        'var c = "ES256"\n'
    )})
    inv = _inventory(root)
    assert not [i for i in inv.items if i.line in (2, 3)], _show(inv)
    _assert_item(inv, "auth/jwt.go", 4, "ecdsa", "signature", "P-256")


# --------------------------------------------------------------------------- Python cryptography

PY_USES = [
    ("app/ecsign.py", "sig = key.sign(data, ec.ECDSA(hashes.SHA256()))", "ecdsa", "signature"),
    ("app/pss.py",
     "sig = key.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), "
     "salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())", "rsa", "signature"),
    ("app/v15.py", "sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())", "rsa", "signature"),
    ("app/ecdh.py", "shared = priv.exchange(ec.ECDH(), peer_public)", "ecdh", "key_establishment"),
]


@pytest.mark.parametrize(("rel", "code", "family", "function"), PY_USES,
                         ids=[r[0] for r in PY_USES])
def test_python_signature_and_exchange_use_is_detected(
    neutral_dir: Path, rel: str, code: str, family: str, function: str,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, rel, "#", code)
    _assert_item(_inventory(root), rel, 3, family, function, None)


def test_python_ed25519_generate_through_its_module(neutral_dir: Path) -> None:
    """Guard (passes today through `py-eddsa-generate`): the module-qualified spelling."""
    root = _root(neutral_dir)
    _one_line_file(root, "app/ed.py", "#", "key = ed25519.Ed25519PrivateKey.generate()")
    inv = _inventory(root)
    assert any(_norm(i.family) == "eddsa" and i.function == "signature"
               for i in _at(inv, "app/ed.py", 3)), _show(inv)


def test_python_sign_without_a_padding_on_the_line_is_not_rsa(neutral_dir: Path) -> None:
    """A bare `.sign(` decides nothing; the PSS control line in the same file is found."""
    root = _root(neutral_dir)
    _write(root, {"app/sign.py": (
        "sig = signer.sign(msg)\n"
        "sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())\n"
    )})
    inv = _inventory(root)
    assert not _at(inv, "app/sign.py", 1), _show(inv)
    _assert_item(inv, "app/sign.py", 2, "rsa", "signature", None)


# --------------------------------------------------------------------------- Node

NODE_USES = [
    ("web/sign.js", "const s = crypto.createSign('RSA-SHA256');", "rsa", "signature"),
    ("web/verify.js", "const v = crypto.createVerify('RSA-SHA256');", "rsa", "signature"),
    ("web/ed.js", "const { publicKey, privateKey } = generateKeyPairSync('ed25519');",
     "eddsa", "signature"),
    ("web/ed_async.ts", "generateKeyPair('ed25519', (err, pub, priv) => done(pub, priv));",
     "eddsa", "signature"),
]


@pytest.mark.parametrize(("rel", "code", "family", "function"), NODE_USES,
                         ids=[r[0] for r in NODE_USES])
def test_node_signature_use_is_detected(
    neutral_dir: Path, rel: str, code: str, family: str, function: str,
) -> None:
    root = _root(neutral_dir)
    _one_line_file(root, rel, "//", code)
    inv = _inventory(root)
    assert any(_norm(i.family) == family and _norm(i.function) == _norm(function)
               for i in _at(inv, rel, 3)), _show(inv)


def test_node_ec_key_pair_is_an_elliptic_curve_item(neutral_dir: Path) -> None:
    # [V] a Node 'ec' key serves ECDSA and ECDH: either family is accepted.
    root = _root(neutral_dir)
    _one_line_file(root, "web/ec.js", "//",
                   "const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });")
    inv = _inventory(root)
    assert {_norm(i.family) for i in _at(inv, "web/ec.js", 3)} & {"ecdsa", "ecdh"}, _show(inv)


def test_node_sign_with_only_a_digest_name_guesses_no_family(neutral_dir: Path) -> None:
    """Guard: `crypto.sign('sha256', ...)` does not show the key type, so no public-key
    family is invented for it."""
    root = _root(neutral_dir)
    _one_line_file(root, "web/sig.js", "//", "const s = crypto.sign('sha256', data, privateKey);")
    inv = _inventory(root)
    assert not {_norm(i.family) for i in _at(inv, "web/sig.js", 3)} & {"rsa", "ecdsa", "eddsa"}


# --------------------------------------------------------------------------- one asset, many uses


def test_es256_sign_and_verify_share_one_p256_asset(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"auth/jwt.go": (
        "package auth\n"
        "\n"
        'func mint(c Claims) *jwt.Token { return jwt.NewWithClaims(jwt.GetSigningMethod("ES256"), c) }\n'
        "\n"
        'func check(raw string) { jwt.Parse(raw, keyFunc, jwt.WithValidMethods([]string{"ES256"})) }\n'
    )})
    out = _assembled(root)
    found = _ecdsa_p256_assets(out.document)
    assert len(found) == 1, [a["bom-ref"] for a in _assets(out.document)]
    assert _occurrences(found[0]) == [("auth/jwt.go", 3), ("auth/jwt.go", 5)]
    ref = "cbom:" + found[0]["bom-ref"]
    citing = [f for f in out.findings if ref in f.get("references", [])]
    # Findings stay one per (check_id, category, file, line) (§5.9.9): one per use line,
    # each citing the one asset.
    assert sorted(f["line_start"] for f in citing) == [3, 5]
    assert {f["check_id"] for f in citing} == {"cbom.signature.ecdsa"}


def test_two_rows_on_one_line_give_one_finding(neutral_dir: Path) -> None:
    """`ecdsa.SignASN1` and `elliptic.P256()` on one line: one asset, one finding."""
    root = _root(neutral_dir)
    _write(root, {"cmd/sign.go": (
        "package cmd\n"
        "sig, _ := ecdsa.SignASN1(rand.Reader, mustKey(elliptic.P256()), digest[:])\n"
    )})
    out = _assembled(root)
    found = _ecdsa_p256_assets(out.document)
    assert len(found) == 1, [a["bom-ref"] for a in _assets(out.document)]
    assert {loc for loc, _ in _occurrences(found[0])} == {"cmd/sign.go"}
    ref = "cbom:" + found[0]["bom-ref"]
    citing = [f for f in out.findings if ref in f.get("references", [])]
    assert [f["line_start"] for f in citing] == [2]


# --------------------------------------------------------------------------- the broker's shape

# Lines copied from backend/internal/broker/token/es256.go and constructors.go (0064 §6).
ES256_GO = """\
// ES256 mint/verify plumbing (feature 0064 §6), stdlib crypto only.
package token

import (
\t"crypto/ecdsa"
\t"crypto/rand"
\t"crypto/sha256"
\t"errors"
\t"fmt"
\t"math/big"
)

const (
\talgES256 = "ES256"
\tp256SigHalf = 32
)

// signES256 signs input with the P-256 key, returning JWS r||s bytes.
func signES256(key *ecdsa.PrivateKey, input string) ([]byte, error) {
\tdigest := sha256.Sum256([]byte(input))
\tr, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
\tif err != nil {
\t\treturn nil, fmt.Errorf("ecdsa sign: %w", err)
\t}
\tout := make([]byte, 2*p256SigHalf)
\tr.FillBytes(out[:p256SigHalf])
\ts.FillBytes(out[p256SigHalf:])
\treturn out, nil
}

// verifyES256 checks a JWS r||s signature over input against key.
func verifyES256(key *ecdsa.PublicKey, input string, sig []byte) error {
\tdigest := sha256.Sum256([]byte(input))
\tr := new(big.Int).SetBytes(sig[:p256SigHalf])
\ts := new(big.Int).SetBytes(sig[p256SigHalf:])
\tif !ecdsa.Verify(key, digest[:], r, s) {
\t\treturn errors.New("signature mismatch")
\t}
\treturn nil
}
"""

CONSTRUCTORS_GO = """\
// GREEN implementation: real ES256 (P-256) mint/verify using only Go stdlib
package token

import (
\t"crypto/ecdsa"
\t"crypto/elliptic"
\t"crypto/x509"
\t"encoding/pem"
\t"fmt"
)

// parseECPrivateKey decodes a PKCS#8 PEM EC private key.
func parseECPrivateKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
\tblock, _ := pem.Decode(pemBytes)
\tparsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
\tif err != nil {
\t\treturn nil, fmt.Errorf("parse pkcs8: %w", err)
\t}
\tkey, ok := parsed.(*ecdsa.PrivateKey)
\tif !ok {
\t\treturn nil, fmt.Errorf("not an EC private key")
\t}
\tif key.Curve != elliptic.P256() {
\t\treturn nil, fmt.Errorf("not a P-256 (ES256) key: %v", key.Curve.Params().Name)
\t}
\treturn key, nil
}
"""


def _line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def test_broker_es256_shape_is_a_p256_ecdsa_signature(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/broker/token/es256.go": ES256_GO,
                  "internal/broker/token/constructors.go": CONSTRUCTORS_GO})
    inv = _inventory(root)
    es, ctor = "internal/broker/token/es256.go", "internal/broker/token/constructors.go"
    _assert_item(inv, es, _line_of(ES256_GO, 'algES256 = "ES256"'), "ecdsa", "signature", "P-256")
    _assert_item(inv, es, _line_of(ES256_GO, "ecdsa.Sign("), "ecdsa", "signature", None)
    _assert_item(inv, es, _line_of(ES256_GO, "ecdsa.Verify("), "ecdsa", "signature", None)
    _assert_item(inv, ctor, _line_of(CONSTRUCTORS_GO, "elliptic.P256()"),
                 "ecdsa", "signature", "P-256")
    # "(ES256)" inside an error message is not a quoted algorithm name; comments are skipped.
    assert not _at(inv, ctor, _line_of(CONSTRUCTORS_GO, "not a P-256 (ES256) key")), _show(inv)
    assert not _at(inv, es, 1) and not _at(inv, ctor, 1)

    doc = assemble(inv, load_policy(), scope="full", status="complete").document
    found = _ecdsa_p256_assets(doc)
    assert len(found) == 1, [a["bom-ref"] for a in _assets(doc)]
    assert {loc for loc, _ in _occurrences(found[0])} == {es, ctor}


# --------------------------------------------------------------------------- not matched


@pytest.mark.parametrize(("rel", "comment", "live"), [
    ("cmd/sign.go", "// sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])",
     "sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])"),
    ("auth/jwt.go", '// alg = "ES256"', 'alg = "ES256"'),
    ("app/pss.py", "# sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())",
     "sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())"),
    ("web/sign.js", "// const s = crypto.createSign('RSA-SHA256');",
     "const s = crypto.createSign('RSA-SHA256');"),
], ids=["go-sign", "jwt", "py-pss", "node-sign"])
def test_comment_line_is_skipped_live_line_is_kept(
    neutral_dir: Path, rel: str, comment: str, live: str,
) -> None:
    root = _root(neutral_dir)
    _write(root, {rel: comment + "\n" + live + "\n"})
    inv = _inventory(root)
    lines = {i.line for i in inv.items if i.path == rel}
    assert lines == {2}, _show(inv)


def test_test_files_are_not_inventoried(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    sign = "sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])\n"
    _write(root, {
        "cmd/sign_test.go": sign,
        "tests/sign.go": sign,
        "web/sign.spec.js": "const s = crypto.createSign('RSA-SHA256');\n",
        "app/test_auth.py": "x = jwt.decode(t, k, algorithms=['ES256'])\n",
        "cmd/sign.go": sign,
    })
    inv = _inventory(root)
    assert {i.path for i in inv.items} == {"cmd/sign.go"}, _show(inv)


def _padded(code: str, length: int) -> str:
    pad = length - len(code) - len("  // ")
    assert pad > 0
    return f"{code}  // {'x' * pad}"


def test_lines_over_the_cap_are_not_matched(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    sign = "sig, _ := ecdsa.SignASN1(rand.Reader, mustKey(elliptic.P384()), digest[:])"
    jwt = 'alg := "ES512"'
    over_sign, over_jwt = _padded(sign, LINE_CAP + 1), _padded(jwt, LINE_CAP + 50)
    assert (len(over_sign), len(over_jwt)) == (401, 450)
    _write(root, {"cmd/sign.go": "\n".join([over_sign, over_jwt, sign, jwt]) + "\n"})
    inv = _inventory(root)
    assert {i.line for i in inv.items if i.path == "cmd/sign.go"} == {3, 4}, _show(inv)
    assert inv.long_lines_skipped == 2
