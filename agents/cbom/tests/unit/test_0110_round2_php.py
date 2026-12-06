"""0110 round 2, #3 / D31 (RED): PHP cryptography is inventoried (§5.5).

Found by scanning WordPress: its update signature check (`sodium_crypto_sign_verify_detached`,
with the `ParagonIE_Sodium_Compat::crypto_*` fallback) left no trace, because the PHP table
held only `md5(` / `sha1(`.

Pinned here, per call family:
- libsodium `sodium_crypto_*` and `ParagonIE_Sodium_Compat::crypto_*`:
  sign / verify / keypair -> EdDSA (Ed25519) signature; box / kx / scalarmult -> X25519 key
  establishment; aead_aes256gcm -> AES-256; aead_(x)chacha20poly1305 -> ChaCha20-Poly1305;
  aead_aegis* -> AEGIS (symmetric, no invented class); secretbox / stream -> XSalsa20 or
  XChaCha20 (symmetric); generichash -> BLAKE2b hash; pwhash -> Argon2 or scrypt (kdf);
  kdf_derive_from_key -> kdf.
- `openssl_sign` / `openssl_verify` -> a signature whose key family is not on the line, so no
  public-key family is invented; `openssl_seal` / `openssl_open` / `openssl_public_encrypt` /
  `openssl_private_decrypt` -> RSA key establishment; `openssl_pkey_new` only with a visible
  `private_key_type`, its `private_key_bits` and `curve_name` read from the same line.
- Providers: `sodium_*` / `openssl_*` are built-ins (never linked); `ParagonIE_*` links to the
  `paragonie/sodium_compat` catalog entry, never to another `paragonie/*` library.
- Comment lines (`//`, `#`, `/*`, `*`), test files and a name inside a string are not matched.

Every fixture file also holds `md5($x)` (a row that matches today), so a failure here means a
missing row, not an unscanned file. Family spellings are compared normalised, by prefix.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

DATA = Path(__file__).resolve().parents[2] / "cbom_agent" / "data"
CONTROL = "$h = md5($x);"
PK_FAMILIES = {"rsa", "ecdsa", "ecdh", "eddsa", "dsa", "dh", "x25519", "x448"}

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


def _php(*lines: str) -> str:
    """`<?php`, a comment header, the lines from line 3 on, then the md5 control line."""
    return "\n".join(["<?php", "// synthetic sample", *lines, CONTROL]) + "\n"


def _inventory(root: Path) -> Any:
    clear_caches()
    return analyze(sorted(tree_files(str(root))), root, CbomConfig())


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _unknown(param: Any) -> bool:
    return _norm(param) in ("", "unknown")


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def _control_seen(inv: Any, rel: str, line: int) -> None:
    assert any(i.family == "md5" for i in _at(inv, rel, line)), _show(inv)


def _one(root: Path, code: str) -> tuple[Any, str]:
    rel = "src/Crypto.php"
    _write(root, {rel: _php(code)})
    inv = _inventory(root)
    _control_seen(inv, rel, 4)
    return inv, rel


def _matching(items: list[Any], prefixes: tuple[str, ...] | None, function: str) -> list[Any]:
    return [i for i in items if _norm(i.function) == _norm(function)
            and (prefixes is None or _norm(i.family).startswith(prefixes))]


def _cls(item: Any) -> str:
    return load_policy().assess(item).verdict.cls


# --------------------------------------------------------------------------- libsodium

# (code, family prefixes or None, function, parameter check, classes or None)
SODIUM = [
    ("$sig = sodium_crypto_sign_detached($msg, $sk);", ("eddsa",), "signature", "ed25519",
     {"not_approved"}),
    ("$ok = sodium_crypto_sign_verify_detached($sig, $msg, $pk);", ("eddsa",), "signature",
     "ed25519", {"not_approved"}),
    ("$kp = sodium_crypto_sign_keypair();", ("eddsa",), "signature", "ed25519", None),
    ("$signed = sodium_crypto_sign($msg, $sk);", ("eddsa",), "signature", "ed25519", None),
    ("$msg = sodium_crypto_sign_open($signed, $pk);", ("eddsa",), "signature", "ed25519", None),
    ("$ok = ParagonIE_Sodium_Compat::crypto_sign_verify_detached($sig, $msg, $pk);", ("eddsa",),
     "signature", "ed25519", None),
    ("$ct = sodium_crypto_box($msg, $nonce, $kp);", ("x25519",), "key_establishment", None,
     {"not_approved"}),
    ("$ct = sodium_crypto_box_seal($msg, $pk);", ("x25519",), "key_establishment", None, None),
    ("$kp = sodium_crypto_box_keypair();", ("x25519",), "key_establishment", None, None),
    ("[$rx, $tx] = sodium_crypto_kx_client_session_keys($ckp, $spk);", ("x25519",),
     "key_establishment", None, None),
    ("$q = sodium_crypto_scalarmult($n, $p);", ("x25519",), "key_establishment", None, None),
    ("$ct = ParagonIE_Sodium_Compat::crypto_box_seal($msg, $pk);", ("x25519",),
     "key_establishment", None, None),
    ("$ct = sodium_crypto_aead_aes256gcm_encrypt($m, $ad, $n, $k);", ("aes",), "symmetric",
     "256", {"cnsa2"}),
    ("$ct = sodium_crypto_aead_chacha20poly1305_ietf_encrypt($m, $ad, $n, $k);",
     ("chacha20poly1305",), "symmetric", None, {"not_approved"}),
    ("$pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($c, $ad, $n, $k);",
     ("chacha20poly1305", "xchacha20poly1305"), "symmetric", None, {"not_approved"}),
    ("$ct = sodium_crypto_aead_aegis256_encrypt($m, $ad, $n, $k);", ("aegis",), "symmetric",
     None, {"unknown", "not_approved"}),
    ("$ct = sodium_crypto_secretbox($m, $n, $k);", ("xsalsa20",), "symmetric", None,
     {"unknown", "not_approved"}),
    ("$ks = sodium_crypto_stream(32, $n, $k);", ("xsalsa20",), "symmetric", None,
     {"unknown", "not_approved"}),
    ("$ks = sodium_crypto_stream_xchacha20(32, $n, $k);", ("xchacha20",), "symmetric", None,
     {"not_approved"}),
    ("$h = sodium_crypto_generichash($msg);", ("blake2b",), "hash", None, {"not_approved"}),
    ("$h = ParagonIE_Sodium_Compat::crypto_generichash($msg);", ("blake2b",), "hash", None,
     None),
    ("$h = sodium_crypto_pwhash_str($pw, SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, $mem);",
     ("argon2",), "kdf", None, {"not_covered"}),
    ("$k = sodium_crypto_pwhash(32, $pw, $salt, $ops, $mem);", ("argon2",), "kdf", None, None),
    ("$k = sodium_crypto_pwhash_scryptsalsa208sha256(32, $pw, $salt, $ops, $mem);",
     ("scrypt",), "kdf", None, {"not_covered"}),
    ("$sub = sodium_crypto_kdf_derive_from_key(32, 1, 'context', $master);", None, "kdf", None,
     None),
]


@pytest.mark.parametrize(("code", "prefixes", "function", "param", "classes"), SODIUM,
                         ids=[re.search(r"(?:sodium_crypto|crypto)_\w+", r[0]).group(0)
                              + ("-compat" if "ParagonIE" in r[0] else "") for r in SODIUM])
def test_libsodium_call_is_inventoried(
    neutral_dir: Path, code: str, prefixes: tuple[str, ...] | None, function: str,
    param: str | None, classes: set[str] | None,
) -> None:
    inv, rel = _one(_root(neutral_dir), code)
    found = _matching(_at(inv, rel, 3), prefixes, function)
    assert found, _show(inv)
    if param is not None:
        allowed = {param, "aes" + param} if prefixes == ("aes",) else {param}
        assert {_norm(i.parameter) for i in found} <= allowed, _show(inv)
    if classes is not None:
        assert {_cls(i) for i in found} <= classes, [(i.family, _cls(i)) for i in found]


def test_sodium_aegis_and_xsalsa_invent_no_approved_class(neutral_dir: Path) -> None:
    """[V] AEGIS and XSalsa20 are not policy rows today: whatever row GREEN adds, neither may
    come out approved (cnsa2 / cnsa1_interim / hybrid_approved)."""
    root = _root(neutral_dir)
    _write(root, {"src/Box.php": _php("$a = sodium_crypto_aead_aegis128l_encrypt($m, $ad, $n, $k);",
                                      "$b = sodium_crypto_secretbox_open($c, $n, $k);")})
    inv = _inventory(root)
    _control_seen(inv, "src/Box.php", 5)
    found = [i for i in inv.items if i.path == "src/Box.php" and i.line in (3, 4)]
    assert {i.line for i in found} == {3, 4}, _show(inv)
    assert all(i.function == "symmetric" for i in found), _show(inv)
    assert not {_cls(i) for i in found} & {"cnsa2", "cnsa1_interim", "hybrid_approved"}


# --------------------------------------------------------------------------- openssl_*


@pytest.mark.parametrize("code", [
    "$ok = openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA256);",
    "$ok = openssl_verify($data, $signature, $publicKey, OPENSSL_ALGO_SHA1);",
    "$ok = openssl_sign($data, $signature, $pkey);",
], ids=["sign-sha256", "verify-sha1", "sign-no-algo"])
def test_openssl_sign_is_a_signature_of_no_invented_family(neutral_dir: Path, code: str) -> None:
    """The key's family is not on the line: the signature is `unknown` (the policy's unknown
    handling), and no public-key family is guessed from the digest constant."""
    inv, rel = _one(_root(neutral_dir), code)
    items = _at(inv, rel, 3)
    sigs = [i for i in items if i.function == "signature"]
    assert sigs, _show(inv)
    assert all(_norm(i.family) == "unknown" for i in sigs), _show(inv)
    assert {_cls(i) for i in sigs} == {"unknown"}
    assert not {_norm(i.family) for i in items} & PK_FAMILIES, _show(inv)


@pytest.mark.parametrize("code", [
    "$ok = openssl_seal($data, $sealed, $ekeys, [$pub], 'aes-256-cbc', $iv);",
    "$ok = openssl_open($sealed, $data, $ekey, $priv, 'aes-256-cbc', $iv);",
    "$ok = openssl_public_encrypt($data, $crypted, $pub, OPENSSL_PKCS1_OAEP_PADDING);",
    "$ok = openssl_private_decrypt($crypted, $data, $priv);",
], ids=["seal", "open", "public_encrypt", "private_decrypt"])
def test_openssl_envelope_is_rsa_key_establishment(neutral_dir: Path, code: str) -> None:
    inv, rel = _one(_root(neutral_dir), code)
    found = _matching(_at(inv, rel, 3), ("rsa",), "key_establishment")
    assert found, _show(inv)
    assert all(_unknown(i.parameter) for i in found), _show(inv)


# (code, family set, parameter or None)
PKEY_NEW = [
    ("$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, "
     "'private_key_bits' => 3072]);", {"rsa"}, "3072"),
    ("$res = openssl_pkey_new(['private_key_bits' => 2048, "
     "'private_key_type' => OPENSSL_KEYTYPE_RSA]);", {"rsa"}, "2048"),
    ("$res = openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_RSA));", {"rsa"}, None),
    ('$res = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, '
     '"curve_name" => "prime256v1"]);', {"ecdsa", "ecdh"}, "p256"),
    ("$res = openssl_pkey_new(['curve_name' => 'secp384r1', "
     "'private_key_type' => OPENSSL_KEYTYPE_EC]);", {"ecdsa", "ecdh"}, "p384"),
    ("$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA]);", {"dsa"}, None),
]


@pytest.mark.parametrize(("code", "families", "param"), PKEY_NEW,
                         ids=["rsa-3072", "rsa-bits-first", "rsa-no-bits", "ec-p256", "ec-p384",
                              "dsa"])
def test_openssl_pkey_new_with_a_visible_type(
    neutral_dir: Path, code: str, families: set[str], param: str | None,
) -> None:
    # [V] the function of a generated key (signature or key establishment) is the builder's
    # call; for an EC key either elliptic-curve family is accepted, as for Node 'ec'.
    inv, rel = _one(_root(neutral_dir), code)
    found = [i for i in _at(inv, rel, 3) if _norm(i.family) in families]
    assert found, _show(inv)
    params = {_norm(i.parameter) for i in found}
    if param is None:
        assert all(_unknown(p) for p in params), params
    else:
        assert params == {param}, params


def test_openssl_pkey_new_without_a_type_on_the_line_gives_nothing(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"src/Keys.php": _php(
        "$res = openssl_pkey_new($config);",
        "$res = openssl_pkey_new([",
        "    'private_key_type' => OPENSSL_KEYTYPE_RSA,",
        "    'private_key_bits' => 4096,",
        "]);",
    )})
    inv = _inventory(root)
    _control_seen(inv, "src/Keys.php", 8)
    assert [i.line for i in inv.items if i.path == "src/Keys.php"] == [8], _show(inv)


# --------------------------------------------------------------------------- providers

COMPOSER_LOCK = json.dumps({
    "packages": [
        {"name": "paragonie/random_compat", "version": "v9.99.100"},
        {"name": "paragonie/sodium_compat", "version": "v1.21.1"},
    ],
    "packages-dev": [],
})
SODIUM_COMPAT = "pkg:composer/paragonie/sodium_compat@v1.21.1"


def test_paragonie_call_links_to_sodium_compat_and_builtins_never_link(neutral_dir: Path) -> None:
    """`paragonie/random_compat` sorts first: a `paragonie/*` prefix link would pick it."""
    root = _root(neutral_dir)
    _write(root, {
        "composer.lock": COMPOSER_LOCK,
        "src/Sign.php": _php(
            "$ok = ParagonIE_Sodium_Compat::crypto_sign_verify_detached($sig, $msg, $pk);",
            "$ok = sodium_crypto_sign_verify_detached($sig, $msg, $pk);",
            "$ok = openssl_public_encrypt($data, $crypted, $pub);",
        ),
    })
    inv = _inventory(root)
    _control_seen(inv, "src/Sign.php", 6)
    assert SODIUM_COMPAT in {lib.purl for lib in inv.libraries}
    compat = [i for i in _at(inv, "src/Sign.php", 3) if _norm(i.family) == "eddsa"]
    assert compat and {i.library for i in compat} == {SODIUM_COMPAT}, _show(inv)
    builtins = [i for i in inv.items if i.path == "src/Sign.php" and i.line in (4, 5)]
    assert {i.line for i in builtins} == {4, 5}, _show(inv)
    assert {i.library for i in builtins} == {None}, [(i.line, i.library) for i in builtins]


def _composer_entries(name: str) -> list[dict]:
    rows = json.loads((DATA / "crypto_libraries.json").read_text(encoding="utf-8"))["libraries"]
    return [e for e in rows if e["ecosystem"] == "composer" and e["name"].lower() == name]


def test_sodium_compat_has_its_own_catalog_entry() -> None:
    assert len(_composer_entries("phpseclib/phpseclib")) == 1  # control: the lookup works
    found = _composer_entries("paragonie/sodium_compat")
    assert len(found) == 1, "no exact paragonie/sodium_compat entry"
    entry = found[0]
    assert not entry.get("prefix")
    assert str(entry.get("source", "")).strip()
    assert {"eddsa", "x25519"} <= set(entry["provides"])


# --------------------------------------------------------------------------- the WordPress shape

# Synthetic, written for this test: an update-package signature check with a fallback.
WP_FILE = """\
<?php
/**
 * Checks a downloaded package against its detached signature.
 *
 * Uses sodium_crypto_sign_verify_detached() when the extension is present.
 */
function check_package_signature( $path, $signatures, $keys ) {
\tif ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
\t\treturn false;
\t}
\t$digest = hash_file( 'sha384', $path, true );
\tforeach ( $keys as $key ) {
\t\tforeach ( $signatures as $signature ) {
\t\t\tif ( sodium_crypto_sign_verify_detached( $signature, $digest, $key ) ) {
\t\t\t\treturn true;
\t\t\t}
\t\t}
\t}
\t$legacy = md5( $path );
\treturn false;
}
"""
COMPAT_FILE = """\
<?php
class Package_Verifier {
\t# Fallback for hosts without ext-sodium.
\tpublic static function verify( $sig, $msg, $pk ) {
\t\treturn ParagonIE_Sodium_Compat::crypto_sign_verify_detached( $sig, $msg, $pk );
\t}
}
$check = md5( $x );
"""


def _line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def test_wordpress_shaped_signature_check(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    main, compat = "site/admin/includes/package.php", "site/includes/compat/verifier.php"
    _write(root, {main: WP_FILE, compat: COMPAT_FILE})
    inv = _inventory(root)
    _control_seen(inv, main, _line_of(WP_FILE, "md5("))
    _control_seen(inv, compat, _line_of(COMPAT_FILE, "md5("))
    verify = _line_of(WP_FILE, "if ( sodium_crypto_sign_verify_detached(")
    fallback = _line_of(COMPAT_FILE, "ParagonIE_Sodium_Compat::")
    for rel, line in ((main, verify), (compat, fallback)):
        found = _matching(_at(inv, rel, line), ("eddsa",), "signature")
        assert found, _show(inv)
    sign_lines = {i.line for i in inv.items if i.path == main and _norm(i.family) == "eddsa"}
    assert sign_lines == {verify}, _show(inv)  # not the docblock, not the function_exists string

    out = assemble(inv, load_policy(), scope="full", status="complete")
    at_verify = [f for f in out.findings if f["file_path"] == main and f["line_start"] == verify]
    assert [f["check_id"] for f in at_verify] == ["cbom.signature.eddsa"], out.findings


# --------------------------------------------------------------------------- not matched


@pytest.mark.parametrize("comment", [
    "// $sig = sodium_crypto_sign_detached($msg, $sk);",
    "# $ct = sodium_crypto_box_seal($msg, $pk);",
    "/* $ok = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256); */",
    " * @see ParagonIE_Sodium_Compat::crypto_sign_verify_detached()",
    "    * $res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);",
], ids=["slashes", "hash", "block", "docblock", "docblock-indented"])
def test_comment_line_is_skipped(neutral_dir: Path, comment: str) -> None:
    root = _root(neutral_dir)
    rel = "src/Crypto.php"
    _write(root, {rel: _php(comment, "$ct = sodium_crypto_box_seal($msg, $pk);")})
    inv = _inventory(root)
    _control_seen(inv, rel, 5)
    assert {i.line for i in inv.items if i.path == rel} == {4, 5}, _show(inv)


def test_test_files_are_not_inventoried(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    body = _php("$ok = sodium_crypto_sign_verify_detached($sig, $msg, $pk);")
    _write(root, {"tests/SignatureCase.php": body, "src/sign_test.php": body,
                  "src/Sign.php": body})
    inv = _inventory(root)
    assert {i.path for i in inv.items} == {"src/Sign.php"}, _show(inv)
    assert {i.line for i in inv.items} == {3, 4}, _show(inv)


def test_a_function_name_in_a_string_is_not_a_call(neutral_dir: Path) -> None:
    """[V] `function_exists('sodium_crypto_box')` names the function, it does not call it."""
    root = _root(neutral_dir)
    rel = "src/Probe.php"
    _write(root, {rel: _php(
        "if (function_exists('sodium_crypto_sign_verify_detached')) { $ok = true; }",
        "$fn = 'openssl_public_encrypt';",
        "$ct = sodium_crypto_box_seal($msg, $pk);",
    )})
    inv = _inventory(root)
    _control_seen(inv, rel, 6)
    assert {i.line for i in inv.items if i.path == rel} == {5, 6}, _show(inv)
