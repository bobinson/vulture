"""0110 round 3, R2 / D33 (c) (RED): a name inside a string literal is not a use (§5.5).

Found by scanning WordPress: `wp-includes/PHPMailer/PHPMailer.php:2388`
`if (defined('OPENSSL_ALGO_SHA256'))` gave a SHA-256 hash item (row `php-openssl-algo`). The
line only asks whether the constant exists; the signing call that uses it is elsewhere.

Pinned in PHP: `defined('X')`, `constant('X')`, `function_exists('sodium_x')`,
`is_callable('sodium_x')` and any other string literal (an error message naming a function)
name a function or constant, they do not use it; single and double quotes alike. The same
name outside a string still counts (`openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256)`), also
on a line that holds both forms (one item). A quote inside the other kind of string, or an
escaped quote, does not hide a later use on the line. A quoted JWT algorithm name stays a use:
the literal itself is what that row reads (round 1).

[V] Only PHP is pinned; other languages' string literals are the builder's call.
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

CONTROL = "$h = md5($x);"
REL = "src/Mailer.php"

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _php(*lines: str) -> str:
    """`<?php`, a comment header, the lines from line 3 on, then the md5 control line."""
    return "\n".join(["<?php", "// synthetic sample", *lines, CONTROL]) + "\n"


def _inventory(root: Path, text: str) -> Any:
    path = root / REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    clear_caches()
    return analyze(sorted(tree_files(str(root))), root, CbomConfig())


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _at(inv: Any, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == REL and i.line == line]


def _show(inv: Any) -> list[tuple[int, str, Any, Any]]:
    return [(i.line, i.family, i.parameter, i.function) for i in inv.items]


def _control_seen(inv: Any, line: int) -> None:
    assert any(i.family == "md5" for i in _at(inv, line)), _show(inv)


# --------------------------------------------------------------------------- not a use

QUOTED = [
    "if (defined('OPENSSL_ALGO_SHA256')) {",
    'if (defined("OPENSSL_ALGO_SHA512")) {',
    "$algo = constant('OPENSSL_ALGO_SHA1');",
    "if (!defined('OPENSSL_ALGO_SHA384')) { define('OPENSSL_ALGO_SHA384', 9); }",
    "throw new Exception('openssl_sign() failed');",
    '$this->edebug("openssl_verify() returned " . $ok);',
]
QUOTED_IDS = ["defined", "defined-double-quotes", "constant", "define", "message-single",
              "message-double"]


@pytest.mark.parametrize("line", QUOTED, ids=QUOTED_IDS)
def test_a_name_inside_a_string_literal_is_not_a_use(neutral_dir: Path, line: str) -> None:
    inv = _inventory(_root(neutral_dir), _php(line))
    _control_seen(inv, 4)
    assert not _at(inv, 3), _show(inv)


@pytest.mark.parametrize("line", [
    "if (!function_exists('sodium_crypto_box')) { return; }",
    "if (is_callable('sodium_crypto_sign_detached')) { $ok = true; }",
    "$fn = 'openssl_public_encrypt';",
], ids=["function_exists", "is_callable", "assigned-name"])
def test_a_function_name_in_a_string_stays_no_use(neutral_dir: Path, line: str) -> None:
    """Guard (passes today: these rows need `(` after the name)."""
    inv = _inventory(_root(neutral_dir), _php(line))
    _control_seen(inv, 4)
    assert not _at(inv, 3), _show(inv)


# --------------------------------------------------------------------------- still a use


def test_the_constant_as_an_argument_still_counts(neutral_dir: Path) -> None:
    """Guard: `openssl_sign(..., OPENSSL_ALGO_SHA256)` uses SHA-256."""
    inv = _inventory(_root(neutral_dir),
                     _php("$ok = openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);"))
    _control_seen(inv, 4)
    assert "sha256" in {_norm(i.family) for i in _at(inv, 3)}, _show(inv)


def test_quoted_and_unquoted_on_one_line_give_one_item(neutral_dir: Path) -> None:
    inv = _inventory(_root(neutral_dir), _php(
        "if (defined('OPENSSL_ALGO_SHA256')) { $ok = openssl_verify($d, $s, $k, "
        "OPENSSL_ALGO_SHA256); }"))
    _control_seen(inv, 4)
    hashes = [i for i in _at(inv, 3) if _norm(i.family) == "sha256"]
    assert len(hashes) == 1, _show(inv)


@pytest.mark.parametrize(("line", "family"), [
    ('$a = "it\'s"; $h = md5($x);', "md5"),
    ("echo \"don't\"; $o = OPENSSL_ALGO_SHA1;", "sha1"),
    ("$m = 'it\\'s'; $h = sha1($x);", "sha1"),
    ("$s = 'a' . \"b\"; $o = OPENSSL_ALGO_SHA512;", "sha512"),
], ids=["apostrophe-in-double", "apostrophe-before-constant", "escaped-quote", "two-strings"])
def test_a_use_after_a_string_on_the_line_still_counts(
    neutral_dir: Path, line: str, family: str,
) -> None:
    """Guard: the string ends where PHP ends it; what follows is code."""
    inv = _inventory(_root(neutral_dir), _php(line))
    _control_seen(inv, 4)
    assert family in {_norm(i.family) for i in _at(inv, 3)}, _show(inv)


def test_a_quoted_jwt_name_is_still_a_use(neutral_dir: Path) -> None:
    """The JWT rows read the quoted literal itself (round 1), also beside a probe."""
    inv = _inventory(_root(neutral_dir), _php(
        "$jwt = JWT::encode($payload, $key, 'ES256');",
        "if (defined('OPENSSL_ALGO_SHA256')) { $alg = \"RS256\"; }",
    ))
    _control_seen(inv, 5)
    assert {(_norm(i.family), _norm(i.parameter)) for i in _at(inv, 3)} == {("ecdsa", "p256")}
    assert {_norm(i.family) for i in _at(inv, 4)} == {"rsa"}, _show(inv)


# --------------------------------------------------------------------------- the PHPMailer shape

# Synthetic, the shape of a DKIM signer (written for this test).
MAILER = """\
<?php
class Mailer
{
    public function DKIM_Sign($signHeader)
    {
        if (!defined('PKCS7_TEXT')) {
            return '';
        }
        $privKey = openssl_pkey_get_private($this->DKIM_private);
        if (defined('OPENSSL_ALGO_SHA256')) {
            $ok = openssl_sign($signHeader, $signature, $privKey, OPENSSL_ALGO_SHA256);
        }
        return base64_encode($signature);
    }
}
"""


def test_mailer_shape_counts_the_call_not_the_probe(neutral_dir: Path) -> None:
    inv = _inventory(_root(neutral_dir), MAILER)
    probe = next(n for n, t in enumerate(MAILER.splitlines(), 1) if "defined('OPENSSL" in t)
    sign = next(n for n, t in enumerate(MAILER.splitlines(), 1) if "openssl_sign(" in t)
    assert "sha256" in {_norm(i.family) for i in _at(inv, sign)}, _show(inv)
    assert not _at(inv, probe), _show(inv)
    out = assemble(inv, load_policy(), scope="full", status="complete")
    assert not [f for f in out.findings if f["line_start"] == probe], out.findings
