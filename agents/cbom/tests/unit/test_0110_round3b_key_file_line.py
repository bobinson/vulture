"""0110 round 3b, C (RED): a key file's inferred use records the line that names the file.

Found by scanning juice-shop: `encryptionkeys/jwt.pub` took the use of `lib/insecurity.ts`
(`inferred_ref`), and the output cited only the use (`lib/insecurity.ts:54`, `jwt.sign`), not
the line that ties the key file to that source file (`lib/insecurity.ts:20`,
`fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')`). A reader could not see why the key file
was linked to it.

Pinned on the ASSEMBLED output: for a key file whose use is inferred from a source file that
names it (`inferred_ref`), the place of the naming literal (`<path>:<line>`) is in the
finding's description AND in the key's CycloneDX asset, beside the use evidence, which is
still cited as "use inferred from <path>:<line>". A use inferred from the key's own file or
directory records no naming line.

[V] Not pinned: where on the asset the naming place sits (an extra property, or inside the
`vulture:function_source` value, whose frozen helpers accept an evidence place); the wording in the description; with several naming lines in the file of
the cited use, only the first is pinned (others may be listed too); which naming lines of
OTHER files that agree are listed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from _round3b import (
    SIG,
    asset_at,
    cited_from,
    cites,
    finding_at,
    go,
    line_of,
    scan,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

JWT_PUB = "encryptionkeys/jwt.pub"
INSECURITY = "lib/insecurity.ts"


@pytest.fixture(scope="module")
def keys() -> dict[str, bytes]:
    """Two unrelated RSA key pairs made at test time: the public key of an RSA-2048 pair (the
    key file) and the private key of an RSA-3072 pair (an inline key). The sizes differ so
    the two keys never share one CycloneDX asset."""
    ser = serialization
    first = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    second = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return {
        "public": first.public_key().public_bytes(ser.Encoding.PEM,
                                                  ser.PublicFormat.SubjectPublicKeyInfo),
        "private": second.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL,
                                        ser.NoEncryption()),
    }


def _insecurity(private_pem: str) -> str:
    """Synthetic, the shape of juice-shop lib/insecurity.ts (naming line, inline key, filler,
    then the signer far below, so the two line numbers differ in length)."""
    return (
        "import * as fs from 'fs'\n"
        "import * as jwt from 'jsonwebtoken'\n"
        "\n"
        "export const publicKey = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')\n"
        f"const privateKey = `{private_pem}`\n"
        + "".join(f"// note {n}\n" for n in range(40))
        + "export const authorize = (user = {}) =>\n"
        "  jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })\n"
    )


def _asset_text(asset: dict) -> str:
    return json.dumps(asset)


def _assert_names(out: object, key: str, naming: tuple[str, int], use: tuple[str, int]) -> None:
    asset = asset_at(out.document, key, 1)
    assert asset["bom-ref"].endswith("/" + SIG), asset["bom-ref"]
    finding = finding_at(out, key, 1)
    assert cited_from(finding) == {use}, finding["description"]  # the use is still cited
    assert cites(finding["description"], *naming), (finding["description"], naming)
    assert cites(_asset_text(asset), *naming), (asset.get("properties"), naming)


def test_juice_shop_key_file_records_the_line_that_names_it(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    text = _insecurity(keys["private"].decode())
    naming, use = line_of(text, "readFileSync("), line_of(text, "jwt.sign(")
    assert len(str(naming)) < len(str(use))
    _, out = scan(neutral_dir, {INSECURITY: text, JWT_PUB: keys["public"]})
    _assert_names(out, JWT_PUB, (INSECURITY, naming), (INSECURITY, use))


GO_READER = "cmd/auth/main.go"


def test_go_reader_records_the_line_that_names_it(neutral_dir: Path, keys: dict[str, bytes]) -> None:
    text = go('pem, err := os.ReadFile("encryptionkeys/jwt.pub")',
              *[f"_ = step{n}()" for n in range(8)],
              "tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)", package="main")
    naming, use = line_of(text, "os.ReadFile("), line_of(text, "SigningMethodRS256")
    _, out = scan(neutral_dir, {GO_READER: text, JWT_PUB: keys["public"]})
    _assert_names(out, JWT_PUB, (GO_READER, naming), (GO_READER, use))


def test_the_first_naming_line_is_recorded(neutral_dir: Path, keys: dict[str, bytes]) -> None:
    """[V] Two literals name the key in the file of the cited use: the first is recorded."""
    text = ("const a = fs.readFileSync('encryptionkeys/jwt.pub');\n"
            "const t = jwt.sign(p, k, { algorithm: 'RS256' });\n"
            "const b = fs.readFileSync('./encryptionkeys/jwt.pub');\n")
    _, out = scan(neutral_dir, {"lib/auth.ts": text, JWT_PUB: keys["public"]})
    _assert_names(out, JWT_PUB, ("lib/auth.ts", 1), ("lib/auth.ts", 2))


# --------------------------------------------------------------------------- guards


def _places(text: str) -> set[tuple[str, int]]:
    return {(p, int(n)) for p, n in re.findall(r"([\w./-]+\.\w+):(\d+)", text)}


def test_guard_an_inline_key_records_no_naming_line(neutral_dir: Path, keys: dict[str, bytes]) -> None:
    """The inline key's use comes from its own file (`inferred_file`): nothing names it."""
    text = _insecurity(keys["private"].decode())
    naming, use = line_of(text, "readFileSync("), line_of(text, "jwt.sign(")
    _, out = scan(neutral_dir, {INSECURITY: text, JWT_PUB: keys["public"]})
    key = line_of(text, "BEGIN")
    finding = finding_at(out, INSECURITY, key)
    assert cited_from(finding) == {(INSECURITY, use)}, finding["description"]
    assert not cites(finding["description"], INSECURITY, naming), finding["description"]
    asset = asset_at(out.document, INSECURITY, key)
    assert not cites(_asset_text(asset), INSECURITY, naming), asset.get("properties")


def test_guard_a_key_file_inferred_from_its_directory_records_no_naming_line(
    neutral_dir: Path, keys: dict[str, bytes],
) -> None:
    """Nothing names `keys/jwt.pub`; its directory signs (`inferred_dir`): the description
    cites the use and no other place of the signing file."""
    sign = go("tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)", package="keys")
    _, out = scan(neutral_dir, {"keys/jwt.pub": keys["public"], "keys/sign.go": sign})
    finding = finding_at(out, "keys/jwt.pub", 1)
    assert cited_from(finding) == {("keys/sign.go", 4)}, finding["description"]
    assert {p for p in _places(finding["description"]) if p[0] == "keys/sign.go"} == {
        ("keys/sign.go", 4)}, finding["description"]
