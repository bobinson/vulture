"""0110 round 2, #8 and #9 (RED): one curve per file or directory, and Go key parsing (§5.5).

#8. Found by scanning this repository: `ecdsa.Sign` / `ecdsa.Verify` lines in
`broker/token/es256.go` carry no curve, so they formed a second, unknown ECDSA asset beside
the P-256 one of the same file. Pinned here, on the ASSEMBLED output: after detection, a
curveless item of a family that takes a curve (ECDSA, ECDH) takes the curve when every curve
seen for that family in the same file, else in the same directory (the file's parent only),
is one and the same; otherwise it stays unknown. The inference is recorded ("inferred" with
"file" or "dir" in the document), so it is never presented as seen on the line. RSA sizes
are never inferred; another family's curve never counts.

[V] The inventory item itself keeps the parameter seen on its line (None): the frozen
`test_0110_use_detection.py` pins `analyze()` output for a curveless line beside a curve
line, so the inference lives after `analyze()` (asset building), never in
`CryptoItem.parameter`. The property name and where it sits (component property or occurrence
context) are the builder's call; a mixed-curve file inside a one-curve directory is not
pinned.

#9. `x509.ParsePKCS8PrivateKey` / `x509.ParsePKIXPublicKey` count only when a type assertion
`.(*ecdsa.PrivateKey)` / `.(*ecdsa.PublicKey)` / `.(*rsa.PrivateKey)` / `.(*rsa.PublicKey)` /
`.(ed25519.PrivateKey)` / `.(ed25519.PublicKey)` follows within 8 lines in the same file: the
family comes from that check, the item sits at the parse line. Otherwise no item. Pinned at
inventory level, family and line only ([V] the function of a parsed key is the builder's
call). A check on a comment line does not count; a check above the parse does not follow it.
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


def _assembled(root: Path) -> tuple[Any, Any]:
    inv = _inventory(root)
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def _refs(doc: dict) -> list[str]:
    return [a["bom-ref"] for a in _assets(doc)]


def _with_prefix(doc: dict, prefix: str) -> list[dict]:
    return [a for a in _assets(doc) if a["bom-ref"].startswith(prefix)]


def _places(asset: dict) -> set[tuple[str, int]]:
    occ = (asset.get("evidence") or {}).get("occurrences") or []
    return {(o["location"], o.get("line", 0)) for o in occ}


def _line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def _go(*body: str) -> str:
    return "package token\n\nfunc f() {\n" + "".join(f"\t{line}\n" for line in body) + "}\n"


SIGN = 'r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])'
VERIFY = "ok := ecdsa.Verify(pub, digest[:], r, s)"
NONE_ECDSA = "crypto/ecdsa/none/"


def _assert_inferred(doc: dict, prefix: str, places: set[tuple[str, int]], how: str) -> dict:
    """Exactly one asset under `prefix`; it holds `places`; no curveless asset of the family
    remains; the document records the inference as `how` (`file` / `dir`)."""
    found = _with_prefix(doc, prefix)
    assert len(found) == 1, _refs(doc)
    assert places <= _places(found[0]), (_places(found[0]), places)
    family = prefix.split("/")[1]
    assert not _with_prefix(doc, f"crypto/{family}/none/"), _refs(doc)
    text = json.dumps(found[0]).lower()
    assert "inferred" in text and how in text, found[0]
    return found[0]


def _assert_not_inferred(doc: dict, family: str, places: set[tuple[str, int]]) -> None:
    unknown = _with_prefix(doc, f"crypto/{family}/none/")
    assert unknown, _refs(doc)
    assert places <= set().union(*(_places(a) for a in unknown)), places
    assert "inferred" not in json.dumps(doc).lower()


# --------------------------------------------------------------------------- #8: one curve in the file


def test_curveless_sign_and_verify_take_the_file_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "broker/token/es256.go"
    text = _go('alg := "ES256"', SIGN, VERIFY)
    _write(root, {rel: text})
    inv, out = _assembled(root)
    sign, verify = _line_of(text, "ecdsa.Sign("), _line_of(text, "ecdsa.Verify(")
    # [V] the inventory keeps what was seen on the line (frozen test_0110_use_detection).
    assert all(i.parameter is None for i in _at(inv, rel, sign) + _at(inv, rel, verify))
    asset = _assert_inferred(out.document, "crypto/ecdsa/P-256/", {(rel, sign), (rel, verify)},
                             "file")
    ref = "cbom:" + asset["bom-ref"]
    citing = {f["line_start"] for f in out.findings if ref in f["references"]}
    assert {sign, verify} <= citing, out.findings
    assert out.pqc_readiness["counts"]["unknown"] == 0


def test_inferred_finding_says_so(neutral_dir: Path) -> None:
    """[V] the finding at an inferred line does not present the curve as seen there."""
    root = _root(neutral_dir)
    text = _go('alg := "ES256"', SIGN)
    _write(root, {"broker/token/es256.go": text})
    _, out = _assembled(root)
    sign = _line_of(text, "ecdsa.Sign(")
    at_sign = [f for f in out.findings if f["line_start"] == sign]
    assert at_sign, out.findings
    assert all("inferred" in (f["title"] + f["description"]).lower() for f in at_sign), at_sign


def test_python_ecdh_takes_the_file_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "app/kex.py"
    text = ("priv = ec.generate_private_key(ec.SECP384R1())\n"
            "shared = priv.exchange(ec.ECDH(), peer_public)\n")
    _write(root, {rel: text})
    _, out = _assembled(root)
    _assert_inferred(out.document, "crypto/ecdh/P-384/", {(rel, 2)}, "file")


def test_file_curve_wins_over_the_directory(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = _go("if key.Curve != elliptic.P384() {", SIGN)
    _write(root, {"auth/alg.go": _go('alg := "ES256"'), "auth/sign.go": text})
    _, out = _assembled(root)
    _assert_inferred(out.document, "crypto/ecdsa/P-384/",
                     {("auth/sign.go", _line_of(text, "ecdsa.Sign("))}, "file")


# --------------------------------------------------------------------------- #8: one curve in the directory


def test_curveless_use_takes_the_directory_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = _go(SIGN, VERIFY)
    _write(root, {"auth/alg.go": _go('alg := "ES256"'), "auth/sign.go": text})
    _, out = _assembled(root)
    places = {("auth/sign.go", _line_of(text, "ecdsa.Sign(")),
              ("auth/sign.go", _line_of(text, "ecdsa.Verify("))}
    _assert_inferred(out.document, "crypto/ecdsa/P-256/", places, "dir")


# --------------------------------------------------------------------------- #8: stays unknown


def test_two_curves_in_the_file_stay_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = _go('a := "ES256"', 'b := "ES384"', SIGN)
    _write(root, {"auth/jwt.go": text})
    _, out = _assembled(root)
    _assert_not_inferred(out.document, "ecdsa", {("auth/jwt.go", _line_of(text, "ecdsa.Sign("))})


def test_two_curves_in_the_directory_stay_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = _go(SIGN)
    _write(root, {"auth/a.go": _go('a := "ES256"'), "auth/c.go": _go('c := "ES384"'),
                  "auth/sign.go": text})
    _, out = _assembled(root)
    _assert_not_inferred(out.document, "ecdsa", {("auth/sign.go", _line_of(text, "ecdsa.Sign("))})


def test_another_directory_gives_no_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = _go(SIGN)
    _write(root, {"auth/alg.go": _go('alg := "ES256"'), "billing/sign.go": text})
    _, out = _assembled(root)
    _assert_not_inferred(out.document, "ecdsa",
                         {("billing/sign.go", _line_of(text, "ecdsa.Sign("))})


def test_a_subdirectory_is_not_the_same_directory(neutral_dir: Path) -> None:
    """[V] "the same directory" is the file's parent only."""
    root = _root(neutral_dir)
    text = _go(SIGN)
    _write(root, {"auth/alg.go": _go('alg := "ES256"'), "auth/inner/sign.go": text})
    _, out = _assembled(root)
    _assert_not_inferred(out.document, "ecdsa",
                         {("auth/inner/sign.go", _line_of(text, "ecdsa.Sign("))})


def test_another_familys_curve_does_not_count(neutral_dir: Path) -> None:
    """An ECDH P-384 key in the file says nothing about the curve of an ECDSA signature."""
    root = _root(neutral_dir)
    rel = "app/sign.py"
    text = ("priv = ec.generate_private_key(ec.SECP384R1())\n"
            "sig = key.sign(data, ec.ECDSA(hashes.SHA256()))\n")
    _write(root, {rel: text})
    _, out = _assembled(root)
    _assert_not_inferred(out.document, "ecdsa", {(rel, 2)})


def test_rsa_size_is_never_inferred(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "cmd/rsa.go"
    text = _go("priv, _ := rsa.GenerateKey(rand.Reader, 3072)",
               "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])")
    _write(root, {rel: text})
    _, out = _assembled(root)
    # Re-frozen (round 3b, user-approved): D34 may infer the key's FUNCTION
    # (`vulture:function_source`); its SIZE is never inferred (no `vulture:parameter_source`).
    unknown = _with_prefix(out.document, "crypto/rsa/none/")
    assert unknown, _refs(out.document)
    assert {(rel, _line_of(text, "SignPKCS1v15"))} <= set().union(*(_places(a) for a in unknown))
    rsa = _with_prefix(out.document, "crypto/rsa/")
    names = {p["name"] for a in rsa for p in a.get("properties", [])}
    assert "vulture:parameter_source" not in names, rsa


def test_inference_is_deterministic(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"auth/alg.go": _go('alg := "ES256"'), "auth/sign.go": _go(SIGN, VERIFY),
                  "auth/more.go": _go(VERIFY)})
    first = _assembled(root)[1]
    second = _assembled(root)[1]
    assert first.document["components"] == second.document["components"]
    assert first.findings == second.findings


# --------------------------------------------------------------------------- #9: parsed keys

# (parse call, type check, family)
PARSES = [
    ("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)", "key, ok := parsed.(*ecdsa.PrivateKey)",
     "ecdsa"),
    ("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)", "key, ok := parsed.(*rsa.PrivateKey)",
     "rsa"),
    ("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)", "key, ok := parsed.(ed25519.PrivateKey)",
     "eddsa"),
    ("pub, err := x509.ParsePKIXPublicKey(block.Bytes)", "key, ok := pub.(*ecdsa.PublicKey)",
     "ecdsa"),
    ("pub, err := x509.ParsePKIXPublicKey(block.Bytes)", "key, ok := pub.(*rsa.PublicKey)", "rsa"),
    ("pub, err := x509.ParsePKIXPublicKey(block.Bytes)", "key, ok := pub.(ed25519.PublicKey)",
     "eddsa"),
]
PARSE_IDS = ["pkcs8-ecdsa", "pkcs8-rsa", "pkcs8-ed25519", "pkix-ecdsa", "pkix-rsa", "pkix-ed25519"]
FILLER = 'log.Printf("loading key")'


def _parse_file(parse: str, check: str, gap: int) -> str:
    """The parse on line 4, `gap - 1` filler lines, then the check on line 4 + gap."""
    return _go(parse, *([FILLER] * (gap - 1)), check, "_ = key", "_ = ok")


@pytest.mark.parametrize(("parse", "check", "family"), PARSES, ids=PARSE_IDS)
def test_parse_with_a_type_check_is_a_key_of_that_family(
    neutral_dir: Path, parse: str, check: str, family: str,
) -> None:
    root = _root(neutral_dir)
    rel = "internal/keys/load.go"
    _write(root, {rel: _parse_file(parse, check, 4)})
    inv = _inventory(root)
    assert family in {_norm(i.family) for i in _at(inv, rel, 4)}, _show(inv)
    assert {i.line for i in inv.items if i.path == rel} == {4}, _show(inv)


@pytest.mark.parametrize(("gap", "found"), [(1, True), (8, True), (9, False), (12, False)],
                         ids=["next-line", "eight-lines", "nine-lines", "twelve-lines"])
def test_type_check_window_is_eight_lines(neutral_dir: Path, gap: int, found: bool) -> None:
    root = _root(neutral_dir)
    rel = "internal/keys/load.go"
    parse, check, _ = PARSES[0]
    _write(root, {rel: _parse_file(parse, check, gap)})
    inv = _inventory(root)
    lines = {i.line for i in inv.items if i.path == rel and _norm(i.family) == "ecdsa"}
    assert lines == ({4} if found else set()), _show(inv)
    assert not [i for i in inv.items if i.path == rel and i.line != 4], _show(inv)


def test_parse_without_a_type_check_gives_nothing(neutral_dir: Path) -> None:
    """Guard: the key type is not visible."""
    root = _root(neutral_dir)
    _write(root, {"internal/keys/load.go": _go(
        "parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
        "return parsed, err",
    )})
    assert _inventory(root).items == []


def test_type_check_on_a_comment_line_does_not_count(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/keys/load.go": _go(
        "parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
        "// key, ok := parsed.(*ecdsa.PrivateKey)",
        "return parsed, err",
    )})
    assert _inventory(root).items == []


def test_type_check_above_the_parse_does_not_follow_it(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/keys/load.go": _go(
        "if _, ok := old.(*ecdsa.PrivateKey); ok { return nil }",
        "parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
        "return parsed, err",
    )})
    assert _inventory(root).items == []


def test_type_check_in_another_file_does_not_count(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {
        "internal/keys/load.go": _go("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)"),
        "internal/keys/check.go": _go("key, ok := parsed.(*ecdsa.PrivateKey)"),
    })
    assert _inventory(root).items == []


def test_parse_in_a_test_file_is_not_inventoried(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    parse, check, _ = PARSES[0]
    _write(root, {"internal/keys/load_test.go": _parse_file(parse, check, 2)})
    assert _inventory(root).items == []


# --------------------------------------------------------------------------- #8 + #9: the broker shape

# Synthetic, the shape of backend/internal/broker/token/constructors.go (0064 §6).
CONSTRUCTORS = """\
package token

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
\t\treturn nil, fmt.Errorf("not a P-256 key")
\t}
\treturn key, nil
}
"""


def test_broker_key_parse_joins_the_p256_asset(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "internal/broker/token/constructors.go"
    _write(root, {rel: CONSTRUCTORS})
    inv, out = _assembled(root)
    parse = _line_of(CONSTRUCTORS, "ParsePKCS8PrivateKey")
    assert "ecdsa" in {_norm(i.family) for i in _at(inv, rel, parse)}, _show(inv)
    _assert_inferred(out.document, "crypto/ecdsa/P-256/", {(rel, parse)}, "file")
