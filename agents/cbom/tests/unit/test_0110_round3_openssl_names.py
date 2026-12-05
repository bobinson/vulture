"""0110 round 3, R3 / D35 (RED): OpenSSL signature algorithm names are read (§5.5).

Found by scanning WordPress: `wp-includes/PHPMailer/PHPMailer.php:5230`
`openssl_sign($signHeader, $signature, $privKey, 'sha256WithRSAEncryption')` stayed an unknown
signature, because only the `OPENSSL_ALGO_*` constants were read. Node's `createSign` row took
only the `RSA-` prefix.

Pinned here: the algorithm string on the call line of `openssl_sign` / `openssl_verify` (PHP)
and `createSign` / `createVerify` / `crypto.sign` (Node):
- `<hash>WithRSAEncryption` (any case; md5, sha1, sha224, sha256, sha384, sha512) and
  `RSA-<hash>` -> an RSA signature and that hash;
- `ecdsa-with-<hash>` -> an ECDSA signature and that hash;
- a bare hash name (`sha256`, `SHA256`) -> the hash only; the signature's family stays
  unknown (PHP keeps its unknown signature; Node invents no public-key family).
A recognised name leaves no unknown signature on its line. Each name is a row of the policy's
alias table with a cited source (OpenSSL objects / RFC 4055 / RFC 5758).

[V] The hash is its own item on the call line (function `hash`), as `OPENSSL_ALGO_*` gives
today. The ECDSA curve is not on the line, so it is not pinned. How an alias row spells the
signature and the hash is the builder's call; only its presence and source are pinned.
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
PK_FAMILIES = {"rsa", "ecdsa", "ecdh", "eddsa", "dsa", "dh", "x25519", "x448"}
PHP_CONTROL = "$h = md5($x);"
JS_CONTROL = "const h = crypto.createHash('md5');"

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _inventory(root: Path, rel: str, text: str) -> Any:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    clear_caches()
    return analyze(sorted(tree_files(str(root))), root, CbomConfig())


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _show(inv: Any) -> list[tuple[int, str, Any, Any]]:
    return [(i.line, i.family, i.parameter, i.function) for i in inv.items]


def _php(code: str) -> tuple[str, str]:
    return "src/Sign.php", "\n".join(["<?php", "// synthetic sample", code, PHP_CONTROL]) + "\n"


def _js(code: str) -> tuple[str, str]:
    return "web/sign.js", "\n".join(["// synthetic sample", "// second line", code,
                                     JS_CONTROL]) + "\n"


def _scan_line(neutral_dir: Path, rel_text: tuple[str, str]) -> tuple[Any, list[Any]]:
    """The inventory and the items on line 3; the md5 control on line 4 must be found."""
    rel, text = rel_text
    inv = _inventory(_root(neutral_dir), rel, text)
    assert any(i.family == "md5" for i in _at(inv, rel, 4)), _show(inv)
    return inv, _at(inv, rel, 3)


def _signature_families(items: list[Any]) -> set[str]:
    return {_norm(i.family) for i in items if i.function == "signature"}


def _hashes(items: list[Any]) -> set[str]:
    return {_norm(i.family) for i in items if i.function == "hash"}


# --------------------------------------------------------------------------- the names

# (algorithm string, signature family or None, hash family normalised)
NAMES = [
    ("sha256WithRSAEncryption", "rsa", "sha256"),
    ("SHA256WithRSAEncryption", "rsa", "sha256"),
    ("sha512withrsaencryption", "rsa", "sha512"),
    ("sha1WithRSAEncryption", "rsa", "sha1"),
    ("md5WithRSAEncryption", "rsa", "md5"),
    ("sha224WithRSAEncryption", "rsa", "sha224"),
    ("sha384WithRSAEncryption", "rsa", "sha384"),
    ("RSA-SHA256", "rsa", "sha256"),
    ("RSA-SHA1", "rsa", "sha1"),
    ("RSA-SHA224", "rsa", "sha224"),
    ("RSA-SHA384", "rsa", "sha384"),
    ("RSA-SHA512", "rsa", "sha512"),
    ("ecdsa-with-SHA256", "ecdsa", "sha256"),
    ("ecdsa-with-SHA384", "ecdsa", "sha384"),
    ("ecdsa-with-SHA512", "ecdsa", "sha512"),
    ("ecdsa-with-SHA1", "ecdsa", "sha1"),
    ("sha256", None, "sha256"),
    ("SHA256", None, "sha256"),
    ("sha512", None, "sha512"),
]
NAME_IDS = [n[0] for n in NAMES]


def _check(items: list[Any], inv: Any, family: str | None, digest: str) -> None:
    assert digest in _hashes(items), _show(inv)
    families = {_norm(i.family) for i in items}
    if family is None:
        assert not families & PK_FAMILIES, _show(inv)
    else:
        assert _signature_families(items) == {family}, _show(inv)  # no unknown signature left
        assert families & PK_FAMILIES == {family}, _show(inv)


@pytest.mark.parametrize(("name", "family", "digest"), NAMES, ids=NAME_IDS)
def test_php_openssl_sign_reads_the_algorithm_name(
    neutral_dir: Path, name: str, family: str | None, digest: str,
) -> None:
    inv, items = _scan_line(neutral_dir, _php(
        f"$ok = openssl_sign($signHeader, $signature, $privKey, '{name}');"))
    _check(items, inv, family, digest)
    if family is None:  # the PHP call is still a signature of a family not visible
        assert _signature_families(items) == {"unknown"}, _show(inv)


@pytest.mark.parametrize(("name", "family", "digest"), NAMES[::3], ids=NAME_IDS[::3])
def test_php_openssl_verify_reads_the_algorithm_name(
    neutral_dir: Path, name: str, family: str | None, digest: str,
) -> None:
    inv, items = _scan_line(neutral_dir, _php(
        f'$ok = openssl_verify($data, $signature, $publicKey, "{name}");'))
    _check(items, inv, family, digest)


NODE_CALLS = [
    "const s = crypto.createSign('{name}');",
    'const v = crypto.createVerify("{name}");',
    "const sig = crypto.sign('{name}', data, privateKey);",
]


@pytest.mark.parametrize(("name", "family", "digest"), NAMES, ids=NAME_IDS)
@pytest.mark.parametrize("call", NODE_CALLS, ids=["createSign", "createVerify", "crypto.sign"])
def test_node_sign_calls_read_the_algorithm_name(
    neutral_dir: Path, call: str, name: str, family: str | None, digest: str,
) -> None:
    inv, items = _scan_line(neutral_dir, _js(call.format(name=name)))
    _check(items, inv, family, digest)


# --------------------------------------------------------------------------- guards


@pytest.mark.parametrize("code", [
    "$ok = openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);",
    "$ok = openssl_sign($data, $signature, $key);",
], ids=["constant", "no-algorithm"])
def test_php_without_a_name_keeps_an_unknown_signature(neutral_dir: Path, code: str) -> None:
    """Guard (frozen round 2): no name on the line, no family invented."""
    inv, items = _scan_line(neutral_dir, _php(code))
    assert _signature_families(items) == {"unknown"}, _show(inv)
    assert not {_norm(i.family) for i in items} & PK_FAMILIES, _show(inv)


def test_node_rsa_prefix_still_gives_an_rsa_signature(neutral_dir: Path) -> None:
    """Guard (frozen round 1): `RSA-SHA256` stays an RSA signature."""
    inv, items = _scan_line(neutral_dir, _js("const s = crypto.createSign('RSA-SHA256');"))
    assert "rsa" in _signature_families(items), _show(inv)


# --------------------------------------------------------------------------- the PHPMailer shape

# Synthetic, the shape of a DKIM signer (written for this test).
MAILER = """\
<?php
class Mailer
{
    public function DKIM_Sign($signHeader)
    {
        $privKey = openssl_pkey_get_private($this->DKIM_private);
        if (openssl_sign($signHeader, $signature, $privKey, 'sha256WithRSAEncryption')) {
            return base64_encode($signature);
        }
        return '';
    }
}
"""


def test_mailer_dkim_signature_is_rsa_with_sha256(neutral_dir: Path) -> None:
    rel = "src/PHPMailer/PHPMailer.php"
    inv = _inventory(_root(neutral_dir), rel, MAILER)
    line = next(n for n, t in enumerate(MAILER.splitlines(), 1) if "openssl_sign(" in t)
    items = _at(inv, rel, line)
    assert _signature_families(items) == {"rsa"}, _show(inv)
    assert "sha256" in _hashes(items), _show(inv)
    out = assemble(inv, load_policy(), scope="full", status="complete")
    at_line = [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line]
    assert {f["check_id"] for f in at_line} == {"cbom.signature.rsa"}, out.findings


# --------------------------------------------------------------------------- the alias table

CITED = ("openssl", "rfc4055", "rfc5758")


def _aliases() -> dict[str, dict]:
    doc = json.loads((DATA / "pqc_policy.json").read_text(encoding="utf-8"))
    return {name.lower(): entry for name, entry in doc["aliases"].items()}


def test_alias_table_lookup_works() -> None:
    """Control: the table is where the curve names are (round 1)."""
    assert "secp384r1" in _aliases()


SIGNATURE_NAMES = (
    [f"{h}WithRSAEncryption" for h in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")]
    + [f"RSA-{h}" for h in ("SHA1", "SHA224", "SHA256", "SHA384", "SHA512")]
    + [f"ecdsa-with-{h}" for h in ("SHA1", "SHA256", "SHA384", "SHA512")]
)


@pytest.mark.parametrize("name", SIGNATURE_NAMES, ids=SIGNATURE_NAMES)
def test_each_signature_name_is_an_alias_with_a_cited_source(name: str) -> None:
    entry = _aliases().get(name.lower())
    assert entry is not None, f"{name} is not in the policy alias table"
    source = re.sub(r"\s", "", str(entry.get("source", ""))).lower()
    assert any(word in source for word in CITED), entry
