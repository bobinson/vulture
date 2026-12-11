"""0111 review fixes (RED): eight fixes the owner approved on 2026-12-11.

1. A curveless item of a `file_evidence` row takes a curve from its directory only from other
   `file_evidence` items there, never from an older row's item.
2. `js-siwe-verify`: `.verify(` counts only on a `SiweMessage` (a name assigned from
   `new SiweMessage(` earlier in the file, or the construction itself).
3. `js-secp256k1-label`: no item on a side-effect import, nor on a line naming `ECDH`.
4. `js-ethers-key` / `js-evm-verify` also open for `hardhat` and the ethers v5 packages
   (`@ethersproject/*`); the four v5 packages are catalog entries.
5. The import reader reads Deno `npm:` specifiers, and drops a version.
6. `js-polkadot-keyring`: the key type may sit up to 4 lines below `new Keyring(`.
7. `js-elliptic-ec`: the `require(...).ec` form and an alias of any name.
8. `detect._SPLITS` stays bounded when the rows are rebuilt.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _0111 import ROWS_0111, manifest, row_hits

from cbom_agent.core import detect
from cbom_agent.core.catalog import CATALOG, load_catalog
from cbom_agent.core.infer import DIR
from unit.test_0111_catalog_mark import CRYPTO_LIBRARY, _by_name, _props
from unit.test_0111_catalog_mark import _scan as scan_valid
from unit.test_0111_secp256k1_rows import (
    K1,
    ROW_25,
    SIWE,
    TSM,
    TSM_DEP,
    TSM_KEY,
    TSM_SIGN,
    _entry,
    _purl,
    _scan,
    _shown,
    _verdict,
)
from unit.test_0111_secp256k1_rows import (
    KEYRING as KEYRING_IMPORT,
)

TS = "typescript"
ETHERS_KEY = "js-ethers-key"
EVM_VERIFY = "js-evm-verify"
SIWE_VERIFY = "js-siwe-verify"
KEYRING = "js-polkadot-keyring"
ELLIPTIC = "js-elliptic-ec"
LABEL = "js-secp256k1-label"
ES256 = 'export const options = { algorithm: "ES256" };\n'


def hits(text: str, language: str = TS) -> list[tuple[str, int]]:
    """The 0111 row hits of the line pass, in order."""
    return [hit for hit in row_hits(text, language) if hit[0] in ROWS_0111]


# --------------------------------------------------------------------------- 1. curve by directory


def test_tsm_sign_takes_the_curve_of_a_new_key_in_its_directory(neutral_dir: Path) -> None:
    """The TSM key's secp256k1 decides, not the older `'ES256'` label beside it (P-256)."""
    files = {"svc/a.ts": TSM + TSM_SIGN, "svc/b.ts": TSM + TSM_KEY.format("SECP256K1"),
             "svc/c.ts": ES256}
    entry = _entry(_scan(neutral_dir, files, TSM_DEP), "svc/a.ts", 2)
    assert (entry.item.parameter, entry.inferred) == (K1, DIR)
    assert _verdict(entry) == ROW_25


# --------------------------------------------------------------------------- 2. siwe receiver

SIWE_BUILT = "const m = new SiweMessage(text);\n"
JWT_VERIFY = "const claims = jwt.verify(token, key);\n"
ARGON2_VERIFY = "const same = await argon2.verify(hash, password);\n"
OTHER_VERIFY = "const o = other.verify(sig);\n"


def test_siwe_verify_counts_only_on_a_siwe_message() -> None:
    text = (SIWE + SIWE_BUILT
            + "const ok = await m.verify({ signature });\n"
            + "const again = await new SiweMessage(text).verify({ signature });\n"
            + JWT_VERIFY + ARGON2_VERIFY + OTHER_VERIFY)
    assert hits(text) == [(SIWE_VERIFY, 3), (SIWE_VERIFY, 4)]


@pytest.mark.parametrize("body", [
    pytest.param(JWT_VERIFY, id="jwt"),
    pytest.param(ARGON2_VERIFY, id="argon2"),
    pytest.param(OTHER_VERIFY, id="other"),
    pytest.param(SIWE_BUILT + "const ok = await msg.verify({ signature });\n",
                 id="another-name"),
    pytest.param("const ok = await m.verify({ signature });\n" + SIWE_BUILT,
                 id="verify-before-construction"),
])
def test_verify_on_anything_else_is_no_siwe_item(body: str) -> None:
    assert hits(SIWE + body) == []


# --------------------------------------------------------------------------- 3. label lines


@pytest.mark.parametrize("line", [
    pytest.param("import 'secp256k1';", id="side-effect-import-single"),
    pytest.param('import "secp256k1";', id="side-effect-import-double"),
    pytest.param("const pub = crypto.ECDH.convertKey(k, 'secp256k1', 'hex');", id="ecdh-convert"),
    pytest.param('const ECDH_CURVE = "secp256k1";', id="ecdh-name"),
])
def test_label_is_not_read_on_an_import_or_an_ecdh_line(line: str) -> None:
    """The plain label on the next line still counts."""
    assert hits(line + '\nconst curve = "secp256k1";\n') == [(LABEL, 2)]


# --------------------------------------------------------------------------- 4. hardhat, ethers v5

V5 = dict.fromkeys(("@ethersproject/wallet", "@ethersproject/signing-key",
                    "@ethersproject/hdnode", "@ethersproject/transactions"), "5.7.0")
HARDHAT = 'import { ethers } from "hardhat";\n'


def _from(names: str, package: str) -> str:
    return f'import {{ {names} }} from "{package}";\n'


@pytest.mark.parametrize(("head", "body", "row"), [
    pytest.param(HARDHAT, "const w = new ethers.Wallet(key, ethers.provider);\n", ETHERS_KEY,
                 id="hardhat-wallet"),
    pytest.param(HARDHAT, "const who = ethers.verifyMessage(message, signature);\n", EVM_VERIFY,
                 id="hardhat-verify-message"),
    pytest.param('const { ethers } = require("hardhat");\n', "const w = new ethers.Wallet(k);\n",
                 ETHERS_KEY, id="hardhat-require"),
    pytest.param(_from("Wallet", "@ethersproject/wallet"), "const w = new Wallet(key);\n",
                 ETHERS_KEY, id="v5-wallet"),
    pytest.param(_from("verifyMessage", "@ethersproject/wallet"),
                 "const who = verifyMessage(message, signature);\n", EVM_VERIFY,
                 id="v5-verify-message"),
    pytest.param(_from("verifyTypedData", "@ethersproject/wallet"),
                 "const who = verifyTypedData(domain, types, value, signature);\n", EVM_VERIFY,
                 id="v5-verify-typed-data"),
    pytest.param(_from("SigningKey", "@ethersproject/signing-key"),
                 "const key = new SigningKey(privateKey);\n", ETHERS_KEY, id="v5-signing-key"),
    pytest.param(_from("HDNode", "@ethersproject/hdnode"),
                 "const node = HDNode.fromMnemonic(phrase);\n", ETHERS_KEY, id="v5-hdnode"),
    pytest.param(_from("recoverAddress", "@ethersproject/transactions"),
                 "const who = recoverAddress(digest, signature);\n", EVM_VERIFY,
                 id="v5-recover-address"),
])
def test_hardhat_and_ethers_v5_imports_open_the_ethers_rows(head: str, body: str,
                                                            row: str) -> None:
    assert hits(head + body) == [(row, 2)]


@pytest.mark.parametrize("name", sorted(V5))
def test_ethers_v5_package_is_one_exact_catalog_entry(name: str) -> None:
    entry = load_catalog().named("npm", name)
    assert entry is not None, name
    assert set(entry.provides) == {"ecdsa"}
    raws = [r for r in json.loads(CATALOG.read_text(encoding="utf-8"))["libraries"]
            if r["ecosystem"] == "npm" and r["name"] == name]
    assert len(raws) == 1 and not raws[0].get("prefix"), raws
    assert isinstance(raws[0].get("source"), str) and raws[0]["source"].strip(), raws


def test_ethers_v5_packages_are_marked_crypto_libraries(neutral_dir: Path) -> None:
    """`hardhat` only opens the gate: it is no catalog entry and carries no mark."""
    files = {"package.json": manifest({**V5, "hardhat": "2.22.0"}), "src/app.ts": "\n"}
    _, out = scan_valid(neutral_dir, files)
    found = _by_name(out.document)
    assert {name: _props(found[name]) for name in V5} == dict.fromkeys(
        V5, {CRYPTO_LIBRARY: "true"})
    assert "properties" not in found["hardhat"], found["hardhat"]


# --------------------------------------------------------------------------- 5. deno npm: imports


NPM_ETHERS = 'import { Wallet } from "npm:ethers@6";\n'
NPM_ETHERS_BARE = "import { Wallet } from 'npm:ethers';\n"
NPM_NOBLE = 'import { secp256k1 } from "npm:@noble/curves@1.4.0/secp256k1";\n'
NEW_WALLET = "const w = new Wallet(k);\n"


@pytest.mark.parametrize(("text", "names"), [
    pytest.param(NPM_ETHERS, {"ethers"}, id="npm-version"),
    pytest.param(NPM_NOBLE, {"@noble/curves"}, id="npm-scoped-version-subpath"),
    pytest.param(NPM_ETHERS_BARE, {"ethers"}, id="npm-bare"),
    pytest.param('import { Wallet } from "ethers@6";\n', {"ethers"}, id="plain-version"),
    pytest.param('import { secp256k1 } from "@noble/curves@1.4.0";\n', {"@noble/curves"},
                 id="scoped-version"),
])
def test_imported_reads_npm_specifiers_and_drops_a_version(text: str, names: set[str]) -> None:
    assert detect.imported(text) == names


@pytest.mark.parametrize(("text", "expected"), [
    pytest.param(NPM_ETHERS + NEW_WALLET, [(ETHERS_KEY, 2)], id="double-quote"),
    pytest.param(NPM_ETHERS_BARE + NEW_WALLET, [(ETHERS_KEY, 2)], id="single-quote"),
    pytest.param(NPM_NOBLE + "const sig = secp256k1.sign(msgHash, privKey);\n",
                 [("js-noble-secp256k1", 2)], id="scoped"),
])
def test_an_npm_specifier_opens_the_gate(text: str, expected: list[tuple[str, int]]) -> None:
    assert hits(text) == expected


# --------------------------------------------------------------------------- 6. multi-line keyring

@pytest.mark.parametrize("body", [
    pytest.param('const ring = new Keyring({\n  type: "ethereum",\n  ss58Format: 42\n});\n',
                 id="next-line"),
    pytest.param("const ring = new Keyring({\n  ss58Format: 42,\n  a: 1,\n  b: 2,\n"
                 "  type: 'ecdsa',\n});\n", id="four-lines-below"),
])
def test_keyring_type_on_a_later_line_is_one_item_on_the_keyring_line(body: str) -> None:
    assert hits(KEYRING_IMPORT + body) == [(KEYRING, 2)]


def test_keyring_type_too_far_below_or_sr25519_is_no_item() -> None:
    """sr25519 (lines 2-3) and a type 6 lines below its call (lines 5-11) give nothing; the
    multi-line ethereum keyring after them (line 13) is the one item."""
    text = (KEYRING_IMPORT
            + "const sr = new Keyring({\n  type: 'sr25519'\n});\n"
            + "const far = new Keyring({\n  a: 1,\n  b: 2,\n  c: 3,\n  d: 4,\n  e: 5,\n"
              '  type: "ethereum",\n});\n'
            + "const eth = new Keyring({\n  type: 'ethereum'\n});\n")
    assert hits(text) == [(KEYRING, 13)]


# --------------------------------------------------------------------------- 7. elliptic forms

ELLIPTIC_FORMS = [
    pytest.param('const ec = new (require("elliptic").ec)("secp256k1");\n', 1, K1,
                 id="require-inline"),
    pytest.param('const Ec = require("elliptic").ec;\nconst key = new Ec("secp256k1");\n', 2, K1,
                 id="require-alias"),
    pytest.param('import { ec as EllipticCurve } from "elliptic";\n'
                 'const key = new EllipticCurve("p256");\n', 2, "P-256", id="import-alias-p256"),
    pytest.param('import { ec as Curve } from "elliptic";\nconst key = new Curve("secp256k1");\n',
                 2, K1, id="import-alias-secp256k1"),
]


@pytest.mark.parametrize(("text", "line"), [
    pytest.param(*form.values[:2], id=form.id) for form in ELLIPTIC_FORMS])
def test_elliptic_form_is_matched_by_its_row_alone(text: str, line: int) -> None:
    assert hits(text) == [(ELLIPTIC, line)]


@pytest.mark.parametrize(("text", "line", "curve"), ELLIPTIC_FORMS)
def test_elliptic_form_is_one_item_with_its_curve(neutral_dir: Path, text: str, line: int,
                                                  curve: str) -> None:
    inv = _scan(neutral_dir, {"src/ecc.ts": text}, ("elliptic",))
    assert _shown(inv, "src/ecc.ts") == [
        ("ecdsa", curve, "signature", False, False, line, _purl("elliptic"))]


# --------------------------------------------------------------------------- 8. bounded splits


def test_split_cache_stays_bounded_when_the_rows_are_rebuilt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each rebuild of the rows makes new tuples; the split cache keeps one per language, and
    a scan after each rebuild still uses the fresh rows."""
    monkeypatch.setattr(detect, "_SPLITS", {})
    texts = {TS: 'import { Wallet } from "ethers";\nconst w = new Wallet(k);\n',
             "javascript": "const k = crypto.ECDH.convertKey(k, 'other', 'hex');\n"}
    for _ in range(3):
        detect.rows_by_language.cache_clear()
        assert hits(texts[TS]) == [(ETHERS_KEY, 2)]
        assert hits(texts["javascript"], "javascript") == []
    assert len(detect._SPLITS) <= len(texts)
