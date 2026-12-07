"""0110 round 3, R4 / D34 (RED): the use of a key whose use is not visible is inferred (§5.5).

Found by scanning real repositories: every RSA key that is only made or loaded became key
establishment (high), although the same file signs with it:
- catalyst `internal/auth/runtime_adapter.go`: `rsa.GenerateKey` beside
  `jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, ...)` in the same file;
- catalyst `internal/auth/tenantkeystore/store.go`: a generated key beside `Algo: "RS256"`
  (the name sits earlier in the file than the key);
- juice-shop `lib/insecurity.ts`: an inline RSA PEM private key beside
  `jwt.sign(..., { algorithm: 'RS256' })`, and the key file `encryptionkeys/jwt.pub` read by
  `fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')` in that file.

Pinned on the ASSEMBLED output (the inventory keeps what each line shows; frozen
`test_detection_code.py` pins a generated RSA key as key establishment at inventory level):
- Rows that only make or load a key (`py-rsa-generate`, `py-rsa-pycryptodome`,
  `go-rsa-generate`, `go-x509-rsa-key`, the #9 parse rows, `js-rsa-keypair`, `js-forge-rsa`,
  `java-rsa-keypair`, `cs-rsa-create`, `rb-rsa-new`, `php-openssl-pkey-rsa`) and key material
  (key files, PEM keys in source) are "use not seen". Such an item takes the function of the
  SEEN uses of its family in the same file, else in the same directory (the parent only),
  when they all agree; none or mixed keeps the policy default (key establishment). Rows that
  show a use (`go-rsa-encrypt`, `java-rsa-cipher`, `php-openssl-envelope`, the sign rows, the
  JWT names) never change, and an inferred use is never evidence for another item.
- A key file named by a string path literal in a source file (the literal equals the key's
  root-relative path once `./` is stripped, or the key's path ends with `/` + literal when the
  literal holds a `/`) takes the use of that source file (`inferred_ref`). Several
  referencing files that disagree keep the default; a referencing file with no use of the
  family gives nothing.
- The asset records `vulture:function_source` = `inferred_file|inferred_dir|inferred_ref
  <path>:<line>`, where the place is the inferred item's own (as `vulture:parameter_source`
  does for curves in round 2) or the evidence's: either is accepted. The finding's
  description says "use inferred from <evidence path>:<line>";
  its title stays what the line shows; severity follows the inferred function, while
  `check_id` and category stay those of the line's own item (D36: an inferred fact never
  moves a finding's identity), both looked up in the policy here, never hard-coded. RSA
  sizes are never inferred.
- New rows: golang-jwt `SigningMethod(RS|PS)(256|384|512)` -> RSA signature,
  `SigningMethodES256/384/512` -> ECDSA P-256 / P-384 / P-521, `SigningMethodEdDSA` -> EdDSA;
  go-jose / lestrrat `(jose|jwa).(RS|PS|ES)(256|384|512)` and `(jose|jwa).EdDSA`, identifier
  form, word-bounded. No HS* row (MACs). These rows name no provider: never linked.

[V] Not pinned: the row field's name; whether the title names the function; which line an
`inferred_ref` cites (the path literal's or the use's: either is accepted); which place
`function_source` names (the item's or the evidence's); whether a
certificate counts as evidence; dir-vs-ref order when both exist; a mixed file inside an
agreeing directory (as for curves in round 2).

KNOWN CONFLICT (reported, not resolved here): frozen
`test_0110_round2_curve.py::test_rsa_size_is_never_inferred` holds `rsa.GenerateKey(..., 3072)`
and `rsa.SignPKCS1v15(` in one file and asserts "inferred" appears nowhere in the document;
under D34 that key's asset carries `vulture:function_source = inferred_file ...`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

SOURCE = "vulture:function_source"
KE, SIG = "key_establishment", "signature"

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path, name: str = "repo") -> Path:
    root = neutral_dir.resolve() / name
    root.mkdir()
    return root


def _write(root: Path, files: Mapping[str, str | bytes]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def _repo(neutral_dir: Path, files: Mapping[str, str | bytes], name: str = "repo") -> tuple[Any, Any]:
    return _scan(_write(_root(neutral_dir, name), files))


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def _line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def _go(*body: str) -> str:
    return "package auth\n\nfunc f() {\n" + "".join(f"\t{line}\n" for line in body) + "}\n"


def _assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def _asset_at(doc: dict, rel: str, line: int, family: str = "rsa") -> dict:
    """The one asset of `family` with an occurrence at `rel:line`."""
    found = [a for a in _assets(doc) if a["bom-ref"].startswith(f"crypto/{family}/")
             and any((o["location"], o.get("line", 0)) == (rel, line)
                     for o in (a.get("evidence") or {}).get("occurrences", []))]
    assert len(found) == 1, ([a["bom-ref"] for a in _assets(doc)], rel, line)
    return found[0]


def _sources(asset: dict) -> list[str]:
    return [str(p.get("value", "")).replace("'", "").replace('"', "").strip()
            for p in asset.get("properties", []) or [] if p.get("name") == SOURCE]


def _all_sources(doc: dict) -> list[str]:
    return [v for a in _assets(doc) for v in _sources(a)]


def _item(inv: Any, rel: str, line: int, family: str = "rsa") -> Any:
    found = [i for i in inv.items if i.path == rel and i.line == line and i.family == family]
    assert found, _show(inv)
    return found[0]


def _seen(inv: Any, rel: str, line: int, function: str, family: str = "rsa") -> None:
    """Live control of a negative test: a use of `family` with `function` is detected at
    `rel:line` (it passes today, so the negative cannot pass by finding nothing)."""
    assert any(i.function == function for i in inv.items
               if i.path == rel and i.line == line and i.family == family), _show(inv)


def _findings_at(out: Any, rel: str, line: int, family: str = "rsa") -> list[dict]:
    return [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line
            and f["check_id"].endswith("." + family)]


def _assessment(item: Any, function: str) -> Any:
    return load_policy().assess(replace(item, function=function))


def _assert_function(inv: Any, out: Any, rel: str, line: int, function: str) -> dict:
    """The item at `rel:line` is assessed as `function`: its asset, its finding's check_id,
    severity and category follow the policy for that function. Returns the asset."""
    expected = _assessment(_item(inv, rel, line), function)
    asset = _asset_at(out.document, rel, line)
    assert asset["bom-ref"].endswith("/" + function), asset["bom-ref"]
    found = _findings_at(out, rel, line)
    assert len(found) == 1, out.findings
    own = load_policy().assess(_item(inv, rel, line))
    assert found[0]["check_id"] == f"cbom.{own.function}.rsa", (found[0], own)
    assert found[0]["severity"] == expected.verdict.severity, (found[0], expected.verdict)
    assert found[0]["category"] == own.category, (found[0], own)
    return asset


def _assert_inferred(inv: Any, out: Any, rel: str, line: int, how: str,
                     evidence: set[tuple[str, int]]) -> None:
    """Signature, inferred as `how` from one of `evidence` (path, line): recorded on the
    asset (at the item's place or the evidence's) and said, with the evidence, in the
    finding's description; the title stays what the line shows."""
    asset = _assert_function(inv, out, rel, line, SIG)
    wanted = {f"{how} {path}:{n}" for path, n in {*evidence, (rel, line)}}
    assert set(_sources(asset)) & wanted, (_sources(asset), wanted)
    (finding,) = _findings_at(out, rel, line)
    said = {f"use inferred from {path}:{n}".lower() for path, n in evidence}
    assert any(s in finding["description"].lower() for s in said), finding["description"]
    item = _item(inv, rel, line)
    shown = "RSA-" + item.parameter if item.parameter else "RSA"
    assert shown in finding["title"], finding["title"]
    assert "inferred" not in finding["title"].lower(), finding["title"]
    assert not any(path in finding["title"] for path, _ in evidence), finding["title"]


def _assert_default(inv: Any, out: Any, rel: str, line: int) -> None:
    """Key establishment, nothing inferred for it."""
    asset = _assert_function(inv, out, rel, line, KE)
    assert _sources(asset) == [], asset


def _sig_line(language: str) -> str:
    """A seen RSA signature use: the quoted JWT name, read in every language today."""
    return {
        "go": 'alg := "RS256"',
        "python": 'token = jwt.encode(claims, key, algorithm="RS256")',
        "javascript": "const t = jwt.sign(p, privateKey, { algorithm: 'RS256' });",
        "java": 'String alg = "RS256";',
        "csharp": 'var alg = "RS256";',
        "ruby": "token = JWT.encode(payload, key, 'RS256')",
        "php": "$jwt = JWT::encode($payload, $key, 'RS256');",
    }[language]


@pytest.fixture(scope="module")
def keys() -> dict[str, bytes]:
    """RSA-2048 key material made at test time: a PEM private key, its PEM public key,
    and the PEM public key of a second, unrelated key pair."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ser = serialization
    spki = (ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
    return {
        "private": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL,
                                     ser.NoEncryption()),
        "public": key.public_key().public_bytes(*spki),
        "other": other.public_key().public_bytes(*spki),
    }


def test_policy_tells_the_two_functions_apart_for_rsa_2048() -> None:
    """Precondition of the severity checks below (computed, not hard-coded)."""
    from cbom_agent.core.model import CryptoItem

    item = CryptoItem("rsa", "2048", "pke", KE, "code", "a.go", 1)
    assert _assessment(item, SIG).verdict.severity != _assessment(item, KE).verdict.severity


# --------------------------------------------------------------------------- JWT library constants

GOLANG_JWT = [
    ("tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)", "rsa", None),
    ("m := jwt.SigningMethodRS384", "rsa", None),
    ("m := jwt.SigningMethodRS512", "rsa", None),
    ("m := jwt.SigningMethodPS256", "rsa", None),
    ("m := jwt.SigningMethodPS384", "rsa", None),
    ("m := jwt.SigningMethodPS512", "rsa", None),
    ("tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)", "ecdsa", "P-256"),
    ("m := jwt.SigningMethodES384", "ecdsa", "P-384"),
    ("m := jwt.SigningMethodES512", "ecdsa", "P-521"),
    ("tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)", "eddsa", "any"),
]
JOSE = [
    ("alg := jose.RS256", "rsa", None),
    ("alg := jose.PS512", "rsa", None),
    ("signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, nil)",
     "ecdsa", "P-256"),
    ("alg := jose.ES384", "ecdsa", "P-384"),
    ("alg := jose.EdDSA", "eddsa", "any"),
    ("signed, _ := jws.Sign(payload, jws.WithKey(jwa.RS256, key))", "rsa", None),
    ("alg := jwa.PS384", "rsa", None),
    ("alg := jwa.ES512", "ecdsa", "P-521"),
    ("alg := jwa.EdDSA", "eddsa", "any"),
]


def _constant_item(inv: Any, rel: str, line: int, family: str, param: str | None) -> None:
    found = [i for i in inv.items if i.path == rel and i.line == line
             and i.family == family and i.function == SIG]
    assert found, _show(inv)
    if param != "any":
        assert {_norm(i.parameter) for i in found} == {_norm(param)}, _show(inv)


@pytest.mark.parametrize(("code", "family", "param"), GOLANG_JWT + JOSE,
                         ids=[re.search(r"(?:SigningMethod|jose\.|jwa\.)\w+", c[0]).group(0)
                              for c in GOLANG_JWT + JOSE])
def test_go_jwt_library_constant_is_a_signature(
    neutral_dir: Path, code: str, family: str, param: str | None,
) -> None:
    rel = "internal/auth/token.go"
    inv, _ = _repo(neutral_dir, {rel: _go(code)})
    _constant_item(inv, rel, 4, family, param)


def test_hmac_constants_give_nothing(neutral_dir: Path) -> None:
    rel = "internal/auth/token.go"
    text = _go("a := jwt.SigningMethodHS256", "b := jwtlib.SigningMethodHS384",
               "c := jose.HS256", "d := jwa.HS512", "e := jwt.SigningMethodES256")
    inv, _ = _repo(neutral_dir, {rel: text})
    _constant_item(inv, rel, 8, "ecdsa", "P-256")  # control
    assert not [i for i in inv.items if i.path == rel and i.line < 8], _show(inv)


def test_constants_are_word_bounded(neutral_dir: Path) -> None:
    rel = "internal/auth/token.go"
    text = _go("a := myjose.RS256", "b := jose.RS2560", "c := jwt.SigningMethodRS256Custom",
               "d := jwa.ES256K", "e := jwa.RS256")
    inv, _ = _repo(neutral_dir, {rel: text})
    _constant_item(inv, rel, 8, "rsa", None)  # control
    assert not [i for i in inv.items if i.path == rel and i.line in (4, 5, 6)], _show(inv)
    # ES256K is secp256k1, not P-256
    assert not [i for i in inv.items if i.line == 7 and _norm(i.parameter) == "p256"], _show(inv)


def test_constant_on_a_comment_line_is_skipped(neutral_dir: Path) -> None:
    rel = "internal/auth/token.go"
    text = _go("// tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)",
               "tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)")
    inv, _ = _repo(neutral_dir, {rel: text})
    _constant_item(inv, rel, 5, "rsa", None)
    assert not [i for i in inv.items if i.line == 4], _show(inv)


GO_MOD = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.21.0\n"


def test_jwt_constants_are_never_linked(neutral_dir: Path) -> None:
    """golang.org/x/crypto provides EdDSA, yet a JWT name says nothing about the library."""
    rel = "internal/auth/token.go"
    inv, out = _repo(neutral_dir, {"go.mod": GO_MOD,
                                   rel: _go("tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)",
                                            "alg := jose.EdDSA")})
    assert any(lib.purl.startswith("pkg:golang/golang.org/x/crypto") for lib in inv.libraries)
    found = [i for i in inv.items if i.path == rel and i.family == "eddsa"]
    assert {i.line for i in found} == {4, 5}, _show(inv)
    assert {i.library for i in found} == {None}, _show(inv)
    provided = {p for d in out.document.get("dependencies", []) for p in d.get("provides", [])}
    assert not [a for a in _assets(out.document)
                if a["bom-ref"].startswith("crypto/eddsa/") and a["bom-ref"] in provided]


# --------------------------------------------------------------------------- the catalyst shapes

RUNTIME_ADAPTER = """\
package auth

import (
\t"crypto/rand"
\t"crypto/rsa"

\tjwtlib "github.com/golang-jwt/jwt/v5"
)

// newRuntimeKey makes the adapter's signing key at start-up.
func newRuntimeKey() (*rsa.PrivateKey, error) {
\treturn rsa.GenerateKey(rand.Reader, 2048)
}

func (a *RuntimeAdapter) mint(claims jwtlib.MapClaims) (string, error) {
\ttok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)
\treturn tok.SignedString(a.key)
}
"""
ADAPTER = "internal/auth/runtime_adapter.go"


def test_generated_key_takes_the_jwt_signing_method_of_its_file(neutral_dir: Path) -> None:
    inv, out = _repo(neutral_dir, {ADAPTER: RUNTIME_ADAPTER})
    key, use = _line_of(RUNTIME_ADAPTER, "rsa.GenerateKey("), _line_of(RUNTIME_ADAPTER, "SigningMethodRS256")
    _assert_inferred(inv, out, ADAPTER, key, "inferred_file", {(ADAPTER, use)})
    assert out.pqc_readiness["shor_vulnerable_key_establishment"] == 0


def test_without_the_signing_method_the_key_stays_key_establishment(neutral_dir: Path) -> None:
    """Guard: the same file without its use."""
    text = RUNTIME_ADAPTER.split("func (a *RuntimeAdapter)")[0]
    inv, out = _repo(neutral_dir, {ADAPTER: text})
    _assert_default(inv, out, ADAPTER, _line_of(text, "rsa.GenerateKey("))
    assert out.pqc_readiness["shor_vulnerable_key_establishment"] == 1


STORE = """\
package tenantkeystore

type KeyRecord struct {
\tKid  string
\tAlgo string
}

func (s *Store) record(kid string) KeyRecord {
\treturn KeyRecord{Kid: kid, Algo: "RS256"}
}

func (s *Store) rotate() (*rsa.PrivateKey, error) {
\tpriv, err := rsa.GenerateKey(rand.Reader, 2048)
\tif err != nil {
\t\treturn nil, err
\t}
\treturn priv, nil
}
"""


def test_evidence_above_the_key_counts(neutral_dir: Path) -> None:
    rel = "internal/auth/tenantkeystore/store.go"
    inv, out = _repo(neutral_dir, {rel: STORE})
    key, use = _line_of(STORE, "rsa.GenerateKey("), _line_of(STORE, '"RS256"')
    assert use < key
    _assert_inferred(inv, out, rel, key, "inferred_file", {(rel, use)})


# --------------------------------------------------------------------------- every key row

# (row id, file, language, key lines; the item is on line 1)
KEY_ROWS = [
    ("py-rsa-generate", "app/keys.py", "python",
     ["key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"]),
    ("py-rsa-pycryptodome", "app/keys.py", "python", ["key = RSA.generate(2048)"]),
    ("go-rsa-generate", "cmd/keys.go", "go", ["priv, _ := rsa.GenerateKey(rand.Reader, 2048)"]),
    ("go-x509-rsa-key", "cmd/keys.go", "go",
     ["priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)"]),
    ("go-x509-parse-key", "cmd/keys.go", "go",
     ["parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
      "key, ok := parsed.(*rsa.PrivateKey)"]),
    ("js-rsa-keypair", "web/keys.js", "javascript",
     ["const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });"]),
    ("js-forge-rsa", "web/keys.js", "javascript",
     ["const kp = forge.pki.rsa.generateKeyPair(2048);"]),
    ("java-rsa-keypair", "src/main/java/app/Keys.java", "java",
     ['KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");']),
    ("cs-rsa-create", "src/Keys.cs", "csharp", ["using var key = RSA.Create(2048);"]),
    ("rb-rsa-new", "lib/keys.rb", "ruby", ["key = OpenSSL::PKey::RSA.new(2048)"]),
    ("php-openssl-pkey-rsa", "src/Keys.php", "php",
     ["$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, "
      "'private_key_bits' => 2048]);"]),
]


@pytest.mark.parametrize(("rel", "language", "lines"), [r[1:] for r in KEY_ROWS],
                         ids=[r[0] for r in KEY_ROWS])
def test_every_key_row_takes_the_use_seen_in_its_file(
    neutral_dir: Path, rel: str, language: str, lines: list[str],
) -> None:
    twin_inv, twin = _repo(neutral_dir, {rel: "\n".join(lines) + "\n"}, "twin")
    _assert_default(twin_inv, twin, rel, 1)  # control: no use seen, the safe default
    use = len(lines) + 1
    inv, out = _repo(neutral_dir, {rel: "\n".join([*lines, _sig_line(language)]) + "\n"})
    _assert_inferred(inv, out, rel, 1, "inferred_file", {(rel, use)})


def test_pem_private_key_in_source_takes_the_use_of_its_file(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    rel = "app/tokens.py"
    pem = keys["private"].decode()
    text = (f'PRIVATE_KEY = """{pem}"""\n\n\n'
            'def mint(claims):\n    return jwt.encode(claims, PRIVATE_KEY, algorithm="RS256")\n')
    inv, out = _repo(neutral_dir, {rel: text})
    _assert_inferred(inv, out, rel, 1, "inferred_file", {(rel, _line_of(text, '"RS256"'))})


# --------------------------------------------------------------------------- the directory


def test_key_takes_the_use_seen_in_its_directory(neutral_dir: Path) -> None:
    keys_go = _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)")
    token_go = _go('rec := KeyRecord{Algo: "RS256"}')
    inv, out = _repo(neutral_dir, {"internal/auth/keys.go": keys_go,
                                   "internal/auth/token.go": token_go})
    _assert_inferred(inv, out, "internal/auth/keys.go", 4, "inferred_dir",
                     {("internal/auth/token.go", 4)})


def test_the_file_decides_before_the_directory(neutral_dir: Path) -> None:
    """The key's own file encrypts with RSA: a signing neighbour does not count."""
    keys_go = _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
                  "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, m, nil)")
    inv, out = _repo(neutral_dir, {"internal/auth/keys.go": keys_go,
                                   "internal/auth/token.go": _go('alg := "RS256"')})
    _seen(inv, "internal/auth/token.go", 4, SIG)  # control: the neighbour's signature is seen
    _seen(inv, "internal/auth/keys.go", 5, KE)  # control: the file's own use is seen
    _assert_function(inv, out, "internal/auth/keys.go", 4, KE)


# (where, files, the seen uses: (path, line, function))
MIXED = [
    ("file", {"internal/auth/keys.go": _go(
        "priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
        "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])",
        "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, m, nil)")},
     {("internal/auth/keys.go", 5, SIG), ("internal/auth/keys.go", 6, KE)}),
    ("directory", {"internal/auth/keys.go": _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)"),
                   "internal/auth/token.go": _go('alg := "RS256"'),
                   "internal/auth/wrap.go": _go(
                       "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)")},
     {("internal/auth/token.go", 4, SIG), ("internal/auth/wrap.go", 4, KE)}),
]


@pytest.mark.parametrize(("files", "seen"), [m[1:] for m in MIXED], ids=[m[0] for m in MIXED])
def test_mixed_evidence_keeps_key_establishment(
    neutral_dir: Path, files: dict[str, str], seen: set[tuple[str, int, str]],
) -> None:
    inv, out = _repo(neutral_dir, files)
    for rel, line, function in seen:
        _seen(inv, rel, line, function)  # control: both uses are seen
    _assert_default(inv, out, "internal/auth/keys.go", 4)
    assert out.pqc_readiness["shor_vulnerable_key_establishment"] >= 1


# (label, files, the evidence placed where it does not count: (path, line, family))
NO_AGREEING = [
    ("no-use", {"internal/auth/keys.go": _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)")},
     set()),
    ("other-family", {"internal/auth/keys.go": _go(
        "priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
        "r, s, _ := ecdsa.Sign(rand.Reader, ecKey, digest[:])",
        'alg := "ES256"')},
     {("internal/auth/keys.go", 5, "ecdsa"), ("internal/auth/keys.go", 6, "ecdsa")}),
    ("hmac-only", {"internal/auth/keys.go": _go(
        "priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
        "tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)",
        'alg := "HS256"')},
     set()),
    ("other-directory", {"internal/auth/keys.go": _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)"),
                         "internal/billing/token.go": _go('alg := "RS256"')},
     {("internal/billing/token.go", 4, "rsa")}),
    ("subdirectory", {"internal/auth/keys.go": _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)"),
                      "internal/auth/jwt/token.go": _go('alg := "RS256"')},
     {("internal/auth/jwt/token.go", 4, "rsa")}),
]


@pytest.mark.parametrize(("files", "elsewhere"), [c[1:] for c in NO_AGREEING],
                         ids=[c[0] for c in NO_AGREEING])
def test_no_agreeing_evidence_keeps_key_establishment(
    neutral_dir: Path, files: dict[str, str], elsewhere: set[tuple[str, int, str]],
) -> None:
    """Guard: nothing of the family seen where it counts, so the safe default stays. Live
    control: the evidence placed where it does not count is itself detected (HS* has no
    row, so `hmac-only` has none)."""
    inv, out = _repo(neutral_dir, files)
    for rel, line, family in elsewhere:
        _seen(inv, rel, line, SIG, family)
    _assert_default(inv, out, "internal/auth/keys.go", 4)
    assert _all_sources(out.document) == []


# --------------------------------------------------------------------------- seen uses never change

SEEN_KE = [
    ("go", "cmd/wrap.go", "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)"),
    ("php", "src/Wrap.php", "$ok = openssl_public_encrypt($data, $crypted, $pub);"),
    ("java", "src/main/java/app/Wrap.java",
     'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'),
]


@pytest.mark.parametrize(("language", "rel", "code"), SEEN_KE, ids=[r[0] for r in SEEN_KE])
def test_a_seen_key_establishment_use_never_changes(
    neutral_dir: Path, language: str, rel: str, code: str,
) -> None:
    """Guard: the line shows encryption; a signature beside it changes nothing."""
    inv, out = _repo(neutral_dir, {rel: code + "\n" + _sig_line(language) + "\n"})
    _assert_default(inv, out, rel, 1)
    _asset_at(out.document, rel, 2)  # control: the signature is seen too


def test_a_seen_signature_never_changes(neutral_dir: Path) -> None:
    """Guard: the signature line beside an encryption keeps its own function."""
    rel = "cmd/sign.go"
    inv, out = _repo(neutral_dir, {rel: _go(
        "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])",
        "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)")})
    assert _asset_at(out.document, rel, 4)["bom-ref"].endswith("/signature")
    _assert_default(inv, out, rel, 5)


def test_rsa_size_is_never_inferred(neutral_dir: Path) -> None:
    """The key's use is inferred; the JWT name's RSA size is not."""
    rel = "internal/auth/keys.go"
    inv, out = _repo(neutral_dir, {rel: _go("priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
                                            'alg := "RS256"')})
    assert _asset_at(out.document, rel, 5)["bom-ref"].startswith("crypto/rsa/none/")
    assert _asset_at(out.document, rel, 4)["bom-ref"].startswith("crypto/rsa/2048/")
    _assert_inferred(inv, out, rel, 4, "inferred_file", {(rel, 5)})


# --------------------------------------------------------------------------- key files

# Synthetic, written for this test: only the shape of juice-shop lib/insecurity.ts (a public key
# file read by path, an inline private key, an RS256 JWT signer in the same file).
def _insecurity(private_pem: str, ref: str = "encryptionkeys/jwt.pub") -> str:
    return (
        "import { readFileSync } from 'node:fs'\n"
        "import * as tokens from 'jsonwebtoken'\n"
        "\n"
        f"const verifyingKey = readFileSync('{ref}', 'utf8')\n"
        f"const signingKey = `{private_pem}`\n"
        "\n"
        "export function issue(claims: object): string {\n"
        "  return tokens.sign(claims, signingKey, { algorithm: 'RS256' })\n"
        "}\n"
        "export const check = (t: string) => tokens.verify(t, verifyingKey)\n"
    )


INSECURITY = "lib/insecurity.ts"
JWT_PUB = "encryptionkeys/jwt.pub"


def test_juice_shop_keys_take_the_use_of_the_file_that_signs(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    text = _insecurity(keys["private"].decode())
    inv, out = _repo(neutral_dir, {INSECURITY: text, JWT_PUB: keys["public"]})
    use, ref = _line_of(text, "'RS256'"), _line_of(text, "readFileSync(")
    # the inline private key: the file's own use
    _assert_inferred(inv, out, INSECURITY, _line_of(text, "BEGIN"), "inferred_file",
                     {(INSECURITY, use)})
    # the key file: the use of the file that names it
    _assert_inferred(inv, out, JWT_PUB, 1, "inferred_ref", {(INSECURITY, use), (INSECURITY, ref)})


def test_a_key_file_nobody_names_keeps_key_establishment(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    """Guard: the same tree without the path literal."""
    text = _insecurity(keys["private"].decode(), ref="placeholder-path")
    inv, out = _repo(neutral_dir, {INSECURITY: text, JWT_PUB: keys["public"]})
    _seen(inv, INSECURITY, _line_of(text, "'RS256'"), SIG)  # control: the signer is seen
    _assert_default(inv, out, JWT_PUB, 1)


# (id, key path, referencing file, its lines)
REF_SPELLINGS = [
    ("dot-slash", JWT_PUB, "lib/auth.ts",
     ["const pub = fs.readFileSync('./encryptionkeys/jwt.pub', 'utf8');",
      _sig_line("javascript")]),
    ("go-double-quotes", JWT_PUB, "cmd/auth/main.go",
     ['pem, _ := os.ReadFile("encryptionkeys/jwt.pub")', _sig_line("go")]),
    ("python", "keys/jwt.pub", "app/auth.py",
     ["PUBLIC = open('keys/jwt.pub').read()", _sig_line("python")]),
    ("suffix", "config/keys/jwt.pub", "lib/auth.ts",
     ["const pub = fs.readFileSync(path.join(base, 'keys/jwt.pub'));", _sig_line("javascript")]),
    ("root-file", "jwt.pub", "lib/auth.ts",
     ["const pub = fs.readFileSync('jwt.pub');", _sig_line("javascript")]),
]


@pytest.mark.parametrize(("key", "rel", "lines"), [r[1:] for r in REF_SPELLINGS],
                         ids=[r[0] for r in REF_SPELLINGS])
def test_a_path_literal_names_the_key_file(
    neutral_dir: Path, keys: dict[str, bytes], key: str, rel: str, lines: list[str],
) -> None:
    inv, out = _repo(neutral_dir, {key: keys["public"], rel: "\n".join(lines) + "\n"})
    _assert_inferred(inv, out, key, 1, "inferred_ref", {(rel, 1), (rel, 2)})


def test_a_literal_that_does_not_name_the_key_file_is_no_reference(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    """`'jwt.pub'` (no `/`, not the root-relative path) and `'keys/jwt.pub'` (not on a
    segment boundary of `encryptionkeys/jwt.pub`) name another file. The control key in the
    same directory is named in full; its inferred use is not evidence for its neighbour."""
    text = "\n".join([
        "const a = fs.readFileSync('jwt.pub');",
        "const b = fs.readFileSync('keys/jwt.pub');",
        "const c = fs.readFileSync('encryptionkeys/other.pub');",
        _sig_line("javascript"),
    ]) + "\n"
    inv, out = _repo(neutral_dir, {JWT_PUB: keys["public"], "encryptionkeys/other.pub": keys["other"],
                                   "lib/auth.ts": text})
    _assert_inferred(inv, out, "encryptionkeys/other.pub", 1, "inferred_ref",
                     {("lib/auth.ts", 3), ("lib/auth.ts", 4)})
    jwt_asset = _asset_at(out.document, JWT_PUB, 1)
    assert jwt_asset["bom-ref"].endswith("/" + KE), jwt_asset["bom-ref"]
    (finding,) = _findings_at(out, JWT_PUB, 1)
    assert finding["check_id"] == f"cbom.{KE}.rsa"


def test_a_reference_from_a_file_with_no_use_gives_nothing(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    text = ("const pub = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8');\n"
            "const id = crypto.createHash('sha256').update(pub).digest('hex');\n")
    inv, out = _repo(neutral_dir, {JWT_PUB: keys["public"], "lib/load.ts": text})
    assert any(_norm(i.family) == "sha256" for i in inv.items if i.path == "lib/load.ts")
    _assert_default(inv, out, JWT_PUB, 1)


def _reader(*body: str) -> str:
    return _go('pem, _ := os.ReadFile("encryptionkeys/jwt.pub")', *body)


def test_referencing_files_that_disagree_keep_the_default(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    inv, out = _repo(neutral_dir, {
        JWT_PUB: keys["public"],
        "cmd/sign/main.go": _reader('alg := "RS256"'),
        "cmd/wrap/main.go": _reader("ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)"),
    })
    _seen(inv, "cmd/sign/main.go", 5, SIG)  # control: both referencing files show a use
    _seen(inv, "cmd/wrap/main.go", 5, KE)
    _assert_default(inv, out, JWT_PUB, 1)


def test_referencing_files_that_agree_give_their_use(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    inv, out = _repo(neutral_dir, {
        JWT_PUB: keys["public"],
        "cmd/sign/main.go": _reader('alg := "RS256"'),
        "cmd/verify/main.go": _reader("err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)"),
    })
    _assert_inferred(inv, out, JWT_PUB, 1, "inferred_ref",
                     {(p, n) for p in ("cmd/sign/main.go", "cmd/verify/main.go") for n in (4, 5)})


def test_a_key_file_takes_the_use_seen_in_its_directory(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    inv, out = _repo(neutral_dir, {"keys/signing.pem": keys["private"],
                                   "keys/signer.go": _go('alg := "RS256"')})
    _assert_inferred(inv, out, "keys/signing.pem", 1, "inferred_dir", {("keys/signer.go", 4)})


# --------------------------------------------------------------------------- determinism


def test_inference_is_deterministic(neutral_dir: Path, keys: dict[str, bytes]) -> None:
    root = _write(_root(neutral_dir), {
        INSECURITY: _insecurity(keys["private"].decode()), JWT_PUB: keys["public"],
        ADAPTER: RUNTIME_ADAPTER, "internal/auth/keys.go": _go(
            "priv, _ := rsa.GenerateKey(rand.Reader, 3072)"),
    })
    first, second = _scan(root)[1], _scan(root)[1]
    assert first.findings == second.findings
    assert first.document["components"] == second.document["components"]
    assert json.dumps(first.pqc_readiness, sort_keys=True) == json.dumps(second.pqc_readiness,
                                                                         sort_keys=True)
    assert _all_sources(first.document), "nothing was inferred"
