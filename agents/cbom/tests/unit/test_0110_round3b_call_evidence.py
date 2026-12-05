"""0110 round 3b, B (RED): a call outranks a label when a key's use is inferred (D34).

Found by scanning catalyst: five RSA keys took their use from a bare quoted algorithm name,
not from the call that signs:
- `internal/auth/tenantkeystore/store.go:376` `Algo: "RS256"` (a struct field);
- `internal/auth/oauth2provider/keystore_pg.go:177` `VALUES (..., 'RS256')` (SQL text), cited
  by `keystore_pg.go:209` (same file) and by `keystore.go:50` (same directory), although
  `oauth_jwt.go:53` in that directory signs: `jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, ...)`.

Pinned on the ASSEMBLED output:
- Evidence of a use is a CALL (a sign / verify / encrypt call or a JWT library constant:
  `SigningMethodRS256`, `rsa.SignPKCS1v15`, `jwt.sign(..., { algorithm: 'RS256' })`,
  `openssl_sign(..., 'sha256WithRSAEncryption')`, `rsa.EncryptOAEP`) or a LABEL (a bare quoted
  algorithm name on a line that calls nothing: `Algo: "RS256"`, `'RS256'` in SQL text,
  `const ALG = 'RS256'`).
- A label counts only where no call is in reach. When a call is in reach of the inference
  (same file, else the files naming a key file, else the same directory), the call is cited,
  never the label.
- Unchanged: a label-only file or directory still decides and is cited (frozen round 3); the
  reach is never widened (a subdirectory is out of reach); mixed calls stay mixed; the curve
  slot is not affected (a label still gives the curve).

[V] Not pinned: the data model (a row marker, a line rule); whether `jwt.encode(...)`,
`JWT.encode(...)`, `jwt.verify(...)` and other quoted-name call lines count as calls (only
`jwt.sign(` is pinned); the `how` when a file holds only a label and its directory a call
(`inferred_file` or `inferred_dir` are both accepted; the cited place is pinned); a file
whose label says signature in a directory whose call says key establishment.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _round3b import (
    KE,
    SIG,
    assert_default,
    assert_signature_from,
    asset_at,
    go,
    line_of,
    scan,
    seen,
    show,
)

FILE, DIR = "inferred_file", "inferred_dir"

# --------------------------------------------------------------------------- the same file

# (id, file, label line, key line, call line). The label sorts first (an earlier line), so
# "the first place that saw the use" alone would cite it.
SAME_FILE = [
    ("go-jwt-constant", "internal/auth/runtime.go",
     '\trec := KeyRecord{Kid: kid, Algo: "RS256"}',
     "\tpriv, err := rsa.GenerateKey(rand.Reader, 2048)",
     "\ttok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)"),
    ("go-sign-call", "internal/auth/runtime.go",
     '\tconst alg = "RS256"',
     "\tpriv, err := rsa.GenerateKey(rand.Reader, 2048)",
     "\tsig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])"),
    ("js-jwt-sign", "web/token.js",
     "const ALG = 'RS256';",
     "const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });",
     "const t = jwt.sign(payload, privateKey, { algorithm: 'RS256' });"),
    ("php-openssl-sign", "src/Token.php",
     "$alg = 'RS256';",
     "$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);",
     "$ok = openssl_sign($data, $sig, $res, 'sha256WithRSAEncryption');"),
]


def _file(rel: str, *lines: str) -> str:
    if rel.endswith(".go"):
        return "package auth\n\nfunc f() {\n" + "".join(f"{x}\n" for x in lines) + "}\n"
    head = "<?php\n" if rel.endswith(".php") else ""
    return head + "".join(f"{x}\n" for x in lines)


@pytest.mark.parametrize(("rel", "label", "key", "call"), [c[1:] for c in SAME_FILE],
                         ids=[c[0] for c in SAME_FILE])
def test_a_call_in_the_file_is_cited_not_the_label(
    neutral_dir: Path, rel: str, label: str, key: str, call: str,
) -> None:
    text = _file(rel, label, key, call)
    inv, out = scan(neutral_dir, {rel: text})
    at = {n: line_of(text, s.strip()) for n, s in (("label", label), ("key", key), ("call", call))}
    seen(inv, rel, at["label"], SIG)  # control: the label is detected
    seen(inv, rel, at["call"], SIG)  # control: the call is detected
    assert_signature_from(inv, out, rel, at["key"], (rel, at["call"]), {FILE})


@pytest.mark.parametrize(("rel", "label", "key", "call"), [c[1:] for c in SAME_FILE],
                         ids=[c[0] for c in SAME_FILE])
def test_guard_a_call_above_the_label_is_cited(
    neutral_dir: Path, rel: str, label: str, key: str, call: str,
) -> None:
    """Guard (mirrored order): the call sorts first."""
    text = _file(rel, call, key, label)
    inv, out = scan(neutral_dir, {rel: text})
    assert_signature_from(inv, out, rel, line_of(text, key.strip()),
                          (rel, line_of(text, call.strip())), {FILE})


# --------------------------------------------------------------------------- a key file named by path

JWT_PUB = "encryptionkeys/jwt.pub"
AUTH_TS = "lib/auth.ts"
AUTH_TS_TEXT = ("const ALG = 'RS256';\n"
                "const pub = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8');\n"
                "const t = jwt.sign(payload, privateKey, { algorithm: 'RS256' });\n")


@pytest.fixture(scope="module")
def public_pem() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def test_a_key_file_cites_the_call_of_the_file_naming_it(neutral_dir: Path,
                                                         public_pem: bytes) -> None:
    inv, out = scan(neutral_dir, {AUTH_TS: AUTH_TS_TEXT, JWT_PUB: public_pem})
    seen(inv, AUTH_TS, 1, SIG)  # control: the label is detected
    assert_signature_from(inv, out, JWT_PUB, 1, (AUTH_TS, 3), {"inferred_ref"})


# --------------------------------------------------------------------------- the directory (catalyst)

PKG = "internal/auth/oauth2provider"
KEYSTORE = f"{PKG}/keystore.go"
KEYSTORE_PG = f"{PKG}/keystore_pg.go"
OAUTH_JWT = f"{PKG}/oauth_jwt.go"

KEYSTORE_GO = go("priv, err := rsa.GenerateKey(rand.Reader, 2048)", package="oauth2provider")
# Synthetic, the shape of catalyst keystore_pg.go: the algorithm name only in SQL text, and a
# PKCS#8 key parsed and checked as RSA.
KEYSTORE_PG_GO = """\
package oauth2provider

const insertKey = `INSERT INTO oauth_signing_keys (key_name, kid, private_der, public_der, alg)
\t\tVALUES ($1, $2, $3, $4, 'RS256') ON CONFLICT (key_name) DO NOTHING`

func decode(der []byte) (*rsa.PrivateKey, error) {
\tk, err := x509.ParsePKCS8PrivateKey(der)
\tif err != nil {
\t\treturn nil, err
\t}
\tpriv, ok := k.(*rsa.PrivateKey)
\tif !ok {
\t\treturn nil, errNotRSA
\t}
\treturn priv, nil
}
"""
OAUTH_JWT_GO = """\
package oauth2provider

func (s *Service) mint(claims jwtlib.MapClaims, key *rsa.PrivateKey) (string, error) {
\ttok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)
\treturn tok.SignedString(key)
}
"""
SQL_LABEL = line_of(KEYSTORE_PG_GO, "'RS256'")
PARSE = line_of(KEYSTORE_PG_GO, "ParsePKCS8PrivateKey")
CALL = line_of(OAUTH_JWT_GO, "SigningMethodRS256")


def test_a_key_alone_in_its_file_cites_the_directorys_call(neutral_dir: Path) -> None:
    """catalyst keystore.go:50 cites oauth_jwt.go:53, not keystore_pg.go:177."""
    inv, out = scan(neutral_dir, {KEYSTORE: KEYSTORE_GO, KEYSTORE_PG: KEYSTORE_PG_GO,
                                  OAUTH_JWT: OAUTH_JWT_GO})
    seen(inv, KEYSTORE_PG, SQL_LABEL, SIG)  # control: the SQL label is detected
    assert KEYSTORE_PG < OAUTH_JWT  # the label sorts first
    assert_signature_from(inv, out, KEYSTORE, 4, (OAUTH_JWT, CALL), {DIR})


def test_a_label_in_the_file_yields_to_a_call_in_the_directory(neutral_dir: Path) -> None:
    """catalyst keystore_pg.go:209: its own file holds only the SQL label; a call is in
    reach (the directory), so the call is cited. [V] the `how` is not pinned."""
    inv, out = scan(neutral_dir, {KEYSTORE_PG: KEYSTORE_PG_GO, OAUTH_JWT: OAUTH_JWT_GO})
    seen(inv, KEYSTORE_PG, SQL_LABEL, SIG)
    assert_signature_from(inv, out, KEYSTORE_PG, PARSE, (OAUTH_JWT, CALL), {FILE, DIR})


# --------------------------------------------------------------------------- guards: labels still count

# Synthetic, the shape of catalyst tenantkeystore/store.go: no call anywhere in reach.
STORE = "internal/auth/tenantkeystore/store.go"
STORE_GO = go('row := LoaderRow{Kid: kid, Algo: "RS256"}',
              "priv, err := rsa.GenerateKey(rand.Reader, 2048)", package="tenantkeystore")


def test_guard_a_label_with_no_call_in_reach_still_decides(neutral_dir: Path) -> None:
    inv, out = scan(neutral_dir, {STORE: STORE_GO})
    assert_signature_from(inv, out, STORE, 5, (STORE, 4), {FILE})


def test_guard_a_label_in_the_directory_with_no_call_still_decides(neutral_dir: Path) -> None:
    inv, out = scan(neutral_dir, {KEYSTORE: KEYSTORE_GO, KEYSTORE_PG: KEYSTORE_PG_GO})
    assert_signature_from(inv, out, KEYSTORE, 4, (KEYSTORE_PG, SQL_LABEL), {DIR})


def test_guard_a_call_in_a_subdirectory_is_out_of_reach(neutral_dir: Path) -> None:
    """The reach is never widened: the label beside the key decides."""
    inv, out = scan(neutral_dir, {
        "internal/auth/keys.go": go("priv, err := rsa.GenerateKey(rand.Reader, 2048)"),
        "internal/auth/token.go": go('rec := KeyRecord{Algo: "RS256"}'),
        "internal/auth/jwt/sign.go": go("tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, c)"),
    })
    seen(inv, "internal/auth/jwt/sign.go", 4, SIG)  # control: the far call is detected
    assert_signature_from(inv, out, "internal/auth/keys.go", 4, ("internal/auth/token.go", 4),
                          {DIR})


def test_guard_mixed_calls_stay_mixed_beside_a_label(neutral_dir: Path) -> None:
    rel = "internal/auth/keys.go"
    inv, out = scan(neutral_dir, {rel: go(
        'const alg = "RS256"',
        "priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
        "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])",
        "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, m, nil)")})
    seen(inv, rel, 6, SIG)
    seen(inv, rel, 7, KE)
    assert_default(out, rel, 5)


def test_guard_a_label_still_gives_the_curve(neutral_dir: Path) -> None:
    """Call over label is about a key's use only: the curve slot is unchanged."""
    rel = "broker/token/es256.go"
    inv, out = scan(neutral_dir, {rel: go('alg := "ES256"',
                                          "r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])")})
    asset = asset_at(out.document, rel, 5, "ecdsa")
    assert asset["bom-ref"].startswith("crypto/ecdsa/P-256/"), (asset["bom-ref"], show(inv))
