"""0110 round 3d, item 2 (RED): a certificate signed by a call whose arguments span lines.

Round 3b read `x509.CreateCertificate(` only when the whole call sat on one line, and took
the signer as the last `, name)` of that LINE (a greedy regex), so:
- a call written over several lines (gofmt's layout for long argument lists) was not read,
  and its key stayed key establishment (the §5.5 default);
- a second call on the same line could be taken for it: in
  `must(x509.CreateCertificate(..., &key.PublicKey, ca), key)` the signer read was `key`.

Pinned on the ASSEMBLED output: the signer is the LAST ARGUMENT of the call itself, found by
reading forward from `x509.CreateCertificate(` to the parenthesis that closes it, across
lines; a `)` inside a string or on a comment line does not close it. The key the signer
names becomes a signature, its use inferred from the line where the call starts, which the
finding cites. Both multi-line layouts: one argument per line (trailing comma), and the
signer on the closing line.

Pinned too (passes today, since no multi-line call is read; it keeps the new read
bounded): a call that closes 199 lines after its start is not read.

Guards (pass today, must keep passing): a call whose last argument is not the key leaves the
key at the default, even when the key is named after the call's closing parenthesis (on the
next line or later on the same line); a call that never closes gives nothing and raises
nothing; a commented-out multi-line call gives nothing; a last argument that is not a bare
name (`ca.key`, `signerFor(key)`) gives nothing; two real calls on one line, the second
signed by the key, still make the key a signature; the round 3b one-line forms are
unchanged.

[V] Pinned: the cited place is the line where `x509.CreateCertificate(` starts (the line of
the hit). Not pinned: the exact bound on how many lines are read forward (a call that
closes within six lines must resolve, one that closes 199 lines on must not); a `)` in a
comment that ends a code line (`rand.Reader, // :)`), since comment lines are the only
comments the line pass knows; whether the call's own item is kept (round 3d item 1 decides
that, see test_0110_round3d_one_key_one_finding.py).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _round3b import assert_default, assert_signature_from, go, line_of, scan

FILE = "inferred_file"
REL = "internal/pki/issue.go"
KEY = "key, err := rsa.GenerateKey(rand.Reader, 2048)"
CALL = "x509.CreateCertificate("

# Each layout: the lines after the key's line (line 4 of `go(...)`).
LAYOUTS = [
    ("one-per-line", (
        "der, err := x509.CreateCertificate(",
        "\trand.Reader,",
        "\ttmpl,",
        "\ttmpl,",
        "\t&key.PublicKey,",
        "\tkey,",
        ")",
    )),
    ("signer-on-closing-line", (
        "der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl,",
        "\t&key.PublicKey, key)",
    )),
    ("returned", (
        "return x509.CreateCertificate(",
        "\trand.Reader, &template, &template,",
        "\t&key.PublicKey, key,",
        ")",
    )),
    ("comment-with-paren", (
        "der, err := x509.CreateCertificate(",
        "\t// the entropy source :)",
        "\trand.Reader,",
        "\ttmpl, tmpl,",
        "\t&key.PublicKey, key)",
    )),
    ("string-with-paren", (
        "der, err := x509.CreateCertificate(",
        "\trand.Reader,",
        "\ttemplateFor(\")\"), templateFor(\"ca)\"),",
        "\t&key.PublicKey, key)",
    )),
]


def _text(lines: tuple[str, ...]) -> str:
    return go(KEY, *lines, package="pki")


@pytest.mark.parametrize("lines", [c[1] for c in LAYOUTS], ids=[c[0] for c in LAYOUTS])
def test_a_multi_line_call_signs_with_its_last_argument(
    neutral_dir: Path, lines: tuple[str, ...],
) -> None:
    text = _text(lines)
    inv, out = scan(neutral_dir, {REL: text})
    assert_signature_from(inv, out, REL, 4, (REL, line_of(text, CALL)), {FILE})


def test_the_signer_of_a_call_nested_on_the_line_is_its_own_last_argument(
    neutral_dir: Path,
) -> None:
    """`must(x509.CreateCertificate(..., &key.PublicKey, ca), key)`: the call is signed by
    `ca` (not a key of this file); `key` is an argument of the enclosing call. The RSA key
    is only the certified public key: it keeps the default."""
    _, out = scan(neutral_dir, {REL: _text((
        "der, err := must(x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, ca), key)",
    ))})
    assert_default(out, REL, 4)


def test_a_second_call_after_it_on_the_line_is_not_read(neutral_dir: Path) -> None:
    """`x509.CreateCertificate(..., ca); log.Println(err, key)`: the text after the call's
    closing parenthesis is not part of the call."""
    _, out = scan(neutral_dir, {REL: _text((
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, ca); "
        "log.Println(err, key)",
    ))})
    assert_default(out, REL, 4)


# --------------------------------------------------------------------------- guards


NOT_THE_KEY = [
    ("named-on-next-line", (
        "der, err := x509.CreateCertificate(",
        "\trand.Reader, tmpl, ca,",
        "\t&key.PublicKey, caKey)",
        "keep(der, key)",
    )),
    ("named-after-close", (
        "der, err := x509.CreateCertificate(rand.Reader, tmpl, ca,",
        "\t&key.PublicKey, caKey); keep(der, key)",
    )),
]


@pytest.mark.parametrize("lines", [c[1] for c in NOT_THE_KEY], ids=[c[0] for c in NOT_THE_KEY])
def test_guard_a_call_signed_by_another_name_keeps_the_default(
    neutral_dir: Path, lines: tuple[str, ...],
) -> None:
    _, out = scan(neutral_dir, {REL: _text(lines)})
    assert_default(out, REL, 4)


def test_guard_a_call_that_never_closes_gives_nothing(neutral_dir: Path) -> None:
    text = "package pki\n\nfunc f() {\n\t" + KEY + "\n\tder, err := x509.CreateCertificate(\n" + \
        "".join(f"\targ{n},\n" for n in range(40)) + "\tkey,\n"
    inv, out = scan(neutral_dir, {REL: text})
    assert_default(out, REL, 4)
    assert [i.line for i in inv.items if i.path == REL] == [4], inv.items


def test_a_call_closing_past_the_bound_is_not_read(neutral_dir: Path) -> None:
    """The read forward is bounded: a call whose closing parenthesis is 200 lines after its
    start is not read, even though its last argument is the key. Any bound under 200 passes."""
    text = "package pki\n\nfunc f() {\n\t" + KEY + "\n\tder, err := x509.CreateCertificate(\n" + \
        "".join(f"\targ{n},\n" for n in range(198)) + "\tkey)\n}\n"
    assert line_of(text, "\tkey)") - line_of(text, CALL) == 199  # control
    _, out = scan(neutral_dir, {REL: text})
    assert_default(out, REL, 4)


def test_guard_a_commented_out_multi_line_call_gives_nothing(neutral_dir: Path) -> None:
    _, out = scan(neutral_dir, {REL: _text((
        "// der, err := x509.CreateCertificate(",
        "// \trand.Reader, tmpl, tmpl,",
        "// \t&key.PublicKey, key)",
    ))})
    assert_default(out, REL, 4)


# The round 3b one-line forms (test_0110_round3b_create_certificate.py), here on line 5.
ONE_LINE = [
    ("public-key-field",
     "der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)"),
    ("public-method", "der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)"),
    ("returned",
     "return x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)"),
]


@pytest.mark.parametrize("call", [c[1] for c in ONE_LINE], ids=[c[0] for c in ONE_LINE])
def test_guard_the_one_line_forms_are_unchanged(neutral_dir: Path, call: str) -> None:
    inv, out = scan(neutral_dir, {REL: _text((call,))})
    assert_signature_from(inv, out, REL, 4, (REL, 5), {FILE})


NOT_A_NAME = [
    ("field", "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, ca.key)"),
    ("call", "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, signerFor(key))"),
    ("multi-line-call", "der, err := x509.CreateCertificate(rand.Reader, t, t,\n"
     "\t&key.PublicKey, signerFor(key))"),
]


@pytest.mark.parametrize("call", [c[1] for c in NOT_A_NAME], ids=[c[0] for c in NOT_A_NAME])
def test_guard_a_last_argument_that_is_not_a_bare_name_gives_nothing(
    neutral_dir: Path, call: str,
) -> None:
    """The signer must be a bare name bound to the key: `ca.key` and `signerFor(key)` are
    not the local `key`, even though `key` is written inside them."""
    _, out = scan(neutral_dir, {REL: _text(tuple(call.split("\n")))})
    assert_default(out, REL, 4)


def test_guard_two_calls_on_a_line_the_second_signed_by_the_key(neutral_dir: Path) -> None:
    text = _text((
        "a, _ := x509.CreateCertificate(rand.Reader, t, t, pub, ca); "
        "b, _ := x509.CreateCertificate(rand.Reader, t, t, pub, key)",
    ))
    inv, out = scan(neutral_dir, {REL: text})
    assert_signature_from(inv, out, REL, 4, (REL, 5), {FILE})
