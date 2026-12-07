"""0110 round 3, R5 / D34 (RED): EdDSA joins the curve inference (§5.5, dogfood #8).

Found by scanning catalyst: `internal/.../vc.go:29` `const jwtVCAlg = "EdDSA"` made an
`eddsa/none` asset beside the `eddsa/Ed25519` one of the same package. The JWT name says EdDSA
but not which curve, so it stayed unknown although the package only ever makes Ed25519 keys.

Pinned on the ASSEMBLED output, with the round-2 rule for ECDSA / ECDH unchanged: a curveless
EdDSA item takes the curve (Ed25519 or Ed448) when every EdDSA curve seen in the same file,
else in the same directory (the file's parent only), is one and the same; otherwise it stays
unknown. The inference is recorded as for curves in round 2 (`vulture:parameter_source`
`inferred_file|inferred_dir <path>:<line>`) and the finding at the inferred line says so. An X25519 key is another family and says nothing about
EdDSA. The inventory keeps what was seen on each line (frozen `test_0110_use_detection.py`).

Checked first, as the task asked: no frozen round-2 curve test pins EdDSA as never inferred
(`test_0110_round2_curve.py` names only ECDSA, ECDH and RSA; its #9 EdDSA parse cases are
inventory-level).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

ED25519, ED448, NONE = "crypto/eddsa/Ed25519/", "crypto/eddsa/Ed448/", "crypto/eddsa/none/"
PARAMETER_SOURCE = "vulture:parameter_source"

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


def _assembled(root: Path) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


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
    return "package vc\n\nfunc f() {\n" + "".join(f"\t{line}\n" for line in body) + "}\n"


def _curve_sources(asset: dict) -> list[str]:
    return [str(p.get("value", "")) for p in asset.get("properties", []) or []
            if p.get("name") == PARAMETER_SOURCE]


def _assert_inferred(out: Any, prefix: str, places: set[tuple[str, int]], how: str) -> None:
    """One asset under `prefix` holds `places`; no curveless EdDSA asset is left; the asset
    records the curve inference (`vulture:parameter_source`, `inferred_file` / `inferred_dir`
    as `how` says); the findings at those places say it was inferred."""
    found = _with_prefix(out.document, prefix)
    assert len(found) == 1, _refs(out.document)
    assert places <= _places(found[0]), (_places(found[0]), places)
    assert not _with_prefix(out.document, NONE), _refs(out.document)
    sources = _curve_sources(found[0])
    assert any("inferred" in v and how in v for v in sources), found[0]
    ref = "cbom:" + found[0]["bom-ref"]
    for rel, line in places:
        here = [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line]
        assert here and all(ref in f["references"] for f in here), out.findings
        assert all("inferred" in (f["title"] + f["description"]).lower() for f in here), here


def _assert_not_inferred(out: Any, places: set[tuple[str, int]]) -> None:
    """The places stay in a curveless EdDSA asset and no curve is inferred anywhere. Only the
    curve claim is checked: whether a key's USE is recorded as inferred (D34, R4) is not."""
    unknown = _with_prefix(out.document, NONE)
    assert unknown, _refs(out.document)
    assert places <= set().union(*(_places(a) for a in unknown)), places
    assert PARAMETER_SOURCE not in json.dumps(out.document)
    assert "inferred" not in json.dumps(unknown).lower(), unknown
    for rel, line in places:
        here = [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line]
        assert here and not any("inferred" in (f["title"] + f["description"]).lower()
                                for f in here), here


EDDSA_GO = 'const jwtVCAlg = "EdDSA"'
GEN_GO = "pub, priv, _ := ed25519.GenerateKey(rand.Reader)"

# --------------------------------------------------------------------------- one curve in the file


def test_go_jwt_eddsa_takes_the_file_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "internal/identity/vc/vc.go"
    text = _go(GEN_GO, EDDSA_GO)
    _write(root, {rel: text})
    inv, out = _assembled(root)
    alg = _line_of(text, "EdDSA")
    assert [i.parameter for i in inv.items if i.line == alg] == [None]  # as seen on its line
    _assert_inferred(out, ED25519, {(rel, alg)}, "file")


def test_python_eddsa_takes_ed448_from_the_file(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "app/tokens.py"
    text = ("key = Ed448PrivateKey.generate()\n"
            "token = jwt.encode(claims, key, algorithm='EdDSA')\n")
    _write(root, {rel: text})
    _, out = _assembled(root)
    _assert_inferred(out, ED448, {(rel, 2)}, "file")


def test_node_eddsa_takes_ed25519_from_the_file(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "web/token.ts"
    text = ("const { privateKey } = generateKeyPairSync('ed25519');\n"
            "const t = await new SignJWT(p).setProtectedHeader({ alg: 'EdDSA' }).sign(privateKey);\n")
    _write(root, {rel: text})
    _, out = _assembled(root)
    _assert_inferred(out, ED25519, {(rel, 2)}, "file")


def test_go_parsed_ed25519_key_takes_the_file_curve(neutral_dir: Path) -> None:
    """A PKCS#8 parse confirmed as `ed25519.PrivateKey` (round 2 #9) names no curve."""
    root = _root(neutral_dir)
    rel = "internal/keys/load.go"
    text = _go("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
               "key, ok := parsed.(ed25519.PrivateKey)", GEN_GO)
    _write(root, {rel: text})
    _, out = _assembled(root)
    _assert_inferred(out, ED25519, {(rel, _line_of(text, "ParsePKCS8PrivateKey"))}, "file")


def test_file_curve_wins_over_the_directory(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    text = "key = Ed448PrivateKey.generate()\ntoken = jwt.encode(c, key, algorithm='EdDSA')\n"
    _write(root, {"app/tokens.py": text, "app/keys.py": "k = Ed25519PrivateKey.generate()\n"})
    _, out = _assembled(root)
    found = _with_prefix(out.document, ED448)
    assert len(found) == 1 and ("app/tokens.py", 2) in _places(found[0]), _refs(out.document)
    assert any("file" in v for v in _curve_sources(found[0])), found[0]


# --------------------------------------------------------------------------- one curve in the directory

# The catalyst shape: the JWT name in one file, the key in another file of the package.
VC_GO = "package vc\n\n" + "".join(f"// line {n}\n" for n in range(3, 29)) + EDDSA_GO + "\n"
KEYS_GO = _go(GEN_GO)


def test_go_jwt_eddsa_takes_the_directory_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/identity/vc/vc.go": VC_GO, "internal/identity/vc/keys.go": KEYS_GO})
    _, out = _assembled(root)
    assert _line_of(VC_GO, "EdDSA") == 29
    _assert_inferred(out, ED25519, {("internal/identity/vc/vc.go", 29)}, "dir")


# --------------------------------------------------------------------------- stays unknown


def test_ed25519_and_ed448_in_the_file_stay_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "app/tokens.py"
    _write(root, {rel: ("a = Ed25519PrivateKey.generate()\n"
                        "b = Ed448PrivateKey.generate()\n"
                        "claims = jwt.decode(token, key, algorithms=['EdDSA'])\n")})
    _, out = _assembled(root)
    _assert_not_inferred(out, {(rel, 3)})
    assert _with_prefix(out.document, ED25519) and _with_prefix(out.document, ED448)


def test_ed25519_and_ed448_in_the_directory_stay_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"web/keys/a.js": "const a = generateKeyPairSync('ed25519');\n",
                  "web/keys/b.js": "const b = generateKeyPairSync('ed448');\n",
                  "web/keys/sign.js": "const t = jwt.sign(p, k, { algorithm: 'EdDSA' });\n"})
    _, out = _assembled(root)
    _assert_not_inferred(out, {("web/keys/sign.js", 1)})
    assert _with_prefix(out.document, ED25519) and _with_prefix(out.document, ED448)  # control


def test_another_directory_gives_no_curve(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/keys/keys.go": KEYS_GO, "internal/identity/vc/vc.go": VC_GO})
    _, out = _assembled(root)
    _assert_not_inferred(out, {("internal/identity/vc/vc.go", 29)})
    assert _with_prefix(out.document, ED25519)  # control: the key itself is seen


def test_a_subdirectory_is_not_the_same_directory(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/identity/keys.go": KEYS_GO, "internal/identity/vc/vc.go": VC_GO})
    _, out = _assembled(root)
    _assert_not_inferred(out, {("internal/identity/vc/vc.go", 29)})
    assert _with_prefix(out.document, ED25519)  # control: the key itself is seen


def test_an_x25519_key_says_nothing_about_eddsa(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "app/tokens.py"
    _write(root, {rel: ("kx = X25519PrivateKey.generate()\n"
                        "token = jwt.encode(c, key, algorithm='EdDSA')\n")})
    inv, out = _assembled(root)
    assert any(i.family == "x25519" for i in inv.items), inv.items  # control
    _assert_not_inferred(out, {(rel, 2)})


def test_inference_is_deterministic(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/identity/vc/vc.go": VC_GO, "internal/identity/vc/keys.go": KEYS_GO,
                  "internal/identity/vc/more.go": _go(GEN_GO, EDDSA_GO)})
    first = _assembled(root)[1]
    second = _assembled(root)[1]
    assert first.document["components"] == second.document["components"]
    assert first.findings == second.findings
    assert not _with_prefix(first.document, NONE), _refs(first.document)
