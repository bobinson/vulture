"""0111 T3 (RED): secp256k1 ECDSA through JS/TS blockchain and custody libraries.

Pins the 14 rows of plan §3.2 and the classification of §3.4:

- one positive per row and per anchor shape: exactly one item in the file, with its family,
  parameter, function, `use_seen`, `use_label`, line and `library` (the purl of the row's
  provider, named in the repo's `package.json`; none for a row without a provider), and the
  line pass names the row that matched;
- the row metadata the plan fixes (provider, imports, key rows, the label row, the fixed
  parameter), not the regexes, which are the builder's;
- negatives: each positive without its import, D33 definitions and strings, Q3 browser-wallet
  signing, the shapes §3.2 leaves out, and the lines a label must not read;
- classification through the policy (`assess_all`): row 25 for a secp256k1 signature, a
  curveless TSM sign, the D34 curve rule in a file and in a directory, and the accepted §3.4
  effect on an existing curveless Python ECDSA item.

Every repo is written to a neutral temp dir (D4: a `tests` path component makes a test file).
"""

from __future__ import annotations

from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path
from typing import Any

import pytest
from _0111 import ROWS_0111, manifest, row_hits
from _round3b import line_of, scan

from cbom_agent.core import detect
from cbom_agent.core.assemble import assess_all
from cbom_agent.core.infer import DIR, FILE
from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import load_policy

SIG = "signature"
K1 = "secp256k1"

VERSIONS = {
    "ethers": "6.13.4",
    "viem": "2.21.0",
    "siwe": "2.3.2",
    "@polkadot/api": "13.2.1",
    "@polkadot/keyring": "13.2.3",
    "@polkadot/util-crypto": "13.2.3",
    "@sepior/tsmsdkv2": "63.0.0",
    "@noble/curves": "1.6.0",
    "@noble/secp256k1": "2.1.0",
    "elliptic": "6.5.7",
    "secp256k1": "5.0.1",
    "wagmi": "2.12.0",
}


def _purl(name: str | None) -> str | None:
    """The purl of a package in VERSIONS (a scope's `@` spelled `%40`); None for no package."""
    if name is None:
        return None
    return f"pkg:npm/{name.replace('@', '%40')}@{VERSIONS[name]}"


def _scan(neutral_dir: Path, files: dict[str, str], deps: tuple[str, ...] = ()) -> Any:
    package_json = manifest({name: VERSIONS[name] for name in deps})
    inv, _ = scan(neutral_dir, {"package.json": package_json, **files})
    return inv


def _items(inv: Any, rel: str) -> list[CryptoItem]:
    return [item for item in inv.items if item.path == rel]


def _shown(inv: Any, rel: str) -> list[tuple[Any, ...]]:
    return [(i.family, i.parameter, i.function, i.use_seen, i.use_label, i.line, i.library)
            for i in _items(inv, rel)]


# --------------------------------------------------------------------------- sites


@dataclass(frozen=True)
class Site:
    """One matched site: `head` holds the import (dropped for the negative), `body` the code;
    the item is on the line holding `needle`."""

    id: str
    row: str
    rel: str
    head: str
    body: str
    needle: str
    parameter: str | None
    key: bool  # makes or loads a key: use_seen False (D34)
    deps: tuple[str, ...]
    library: str | None  # the package whose purl the item links to
    label: bool = False

    @property
    def text(self) -> str:
        return self.head + self.body

    @property
    def line(self) -> int:
        return line_of(self.text, self.needle)


ETHERS = 'import { ethers } from "ethers";\n'
ETHERS_MULTILINE = 'import {\n  JsonRpcProvider,\n  Wallet,\n} from "ethers";\n'
ETHERS_MJS = ('let ethers;\ntry {\n  ({ ethers } = require("ethers"));\n} catch {\n'
              '  ethers = null;\n}\n')
VIEM_ACCOUNTS = ('import {\n  privateKeyToAccount,\n  mnemonicToAccount,\n  hdKeyToAccount,\n'
                 '  generatePrivateKey,\n} from "viem/accounts";\n')
VIEM = 'import { verifyTypedData, recoverAddress } from "viem";\n'
VIEM_RECOVER = ('import { recoverMessageAddress, recoverTypedDataAddress } from "viem";\n')
VIEM_SIWE = 'import { verifySiweMessage } from "viem/actions";\n'
SIWE = 'import { SiweMessage } from "siwe";\n'
KEYRING = 'import { Keyring } from "@polkadot/keyring";\n'
KEYRING_API = 'import { Keyring } from "@polkadot/api";\n'
UTIL_CRYPTO = ('import { secp256k1Sign, secp256k1Verify, secp256k1PairFromSeed } '
               'from "@polkadot/util-crypto";\n')
TSM = 'import { TSMClient, curves } from "@sepior/tsmsdkv2";\n'
NOBLE_CURVES = 'import { secp256k1 } from "@noble/curves/secp256k1";\n'
NOBLE_SECP = 'import * as secp from "@noble/secp256k1";\n'
ELLIPTIC_REQUIRE = 'const EC = require("elliptic").ec;\n'
ELLIPTIC_IMPORT = 'import elliptic from "elliptic";\n'
SECP_NPM = "import secp256k1 from 'secp256k1';\n"
TSM_SIGN = "const sig = await client.ECDSA().sign(sessionId, keyId, chainPath, digest);\n"
TSM_KEY = "const keyId = await c.ECDSA().generateKey(cfg, threshold, curves.{}, label);\n"

EVM = ("ethers", "viem")
NOBLE_C = ("@noble/curves",)
NOBLE_S = ("@noble/secp256k1",)
TSM_DEP = ("@sepior/tsmsdkv2",)
UTIL = ("@polkadot/util-crypto",)

SITES = [
    # js-ethers-key
    Site("ethers-namespace-wallet", "js-ethers-key", "src/wallet.ts", ETHERS,
         "export const wallet = new ethers.Wallet(privateKey, provider);\n",
         "new ethers.Wallet(", K1, True, ("ethers",), "ethers"),
    Site("ethers-multiline-named-import", "js-ethers-key", "src/worker.ts", ETHERS_MULTILINE,
         "const signer = new Wallet(key, new JsonRpcProvider(url));\n",
         "new Wallet(", K1, True, ("ethers",), "ethers"),
    Site("ethers-create-random", "js-ethers-key", "src/fresh.ts", ETHERS,
         "const fresh = ethers.Wallet.createRandom();\n",
         "createRandom(", K1, True, ("ethers",), "ethers"),
    Site("ethers-hdnode-from-phrase", "js-ethers-key", "src/hd.ts",
         'import { HDNodeWallet } from "ethers";\n',
         "const hd = HDNodeWallet.fromPhrase(phrase);\n",
         "fromPhrase(", K1, True, ("ethers",), "ethers"),
    Site("ethers-from-encrypted-json", "js-ethers-key", "src/restore.ts",
         'import { Wallet } from "ethers";\n',
         "const restored = await Wallet.fromEncryptedJson(json, password);\n",
         "fromEncryptedJson(", K1, True, ("ethers",), "ethers"),
    Site("ethers-v5-signing-key", "js-ethers-key", "src/legacy.js", ETHERS,
         "const signingKey = new ethers.utils.SigningKey(privateKeyHex);\n",
         "SigningKey(", K1, True, ("ethers",), "ethers"),
    Site("ethers-mjs-require-in-try", "js-ethers-key", "scripts/rotate.mjs", ETHERS_MJS,
         "const wallet = new ethers.Wallet(process.env.KEY, provider);\n",
         "new ethers.Wallet(", K1, True, ("ethers",), "ethers"),
    # js-viem-key
    *(Site(f"viem-{name}", "js-viem-key", "src/account.ts", VIEM_ACCOUNTS,
           f"export const account = {name}({arg});\n",
           f"{name}(", K1, True, ("viem",), "viem")
      for name, arg in (("privateKeyToAccount", "privateKey"), ("mnemonicToAccount", "phrase"),
                        ("hdKeyToAccount", "hdKey"), ("generatePrivateKey", ""))),
    # js-evm-verify: no provider, never linked (two libraries share the names)
    Site("evm-verify-message", "js-evm-verify", "src/auth.ts",
         'import { verifyMessage } from "ethers";\n',
         "const signer = verifyMessage(message, signature);\n",
         "verifyMessage(", K1, False, EVM, None),
    Site("evm-verify-typed-data", "js-evm-verify", "src/auth.ts", VIEM,
         "const ok = await verifyTypedData({ address, domain, types, message, signature });\n",
         "verifyTypedData(", K1, False, EVM, None),
    Site("evm-recover-address", "js-evm-verify", "src/auth.ts", VIEM,
         "const who = await recoverAddress({ hash, signature });\n",
         "recoverAddress(", K1, False, EVM, None),
    Site("evm-recover-message-address", "js-evm-verify", "src/auth.ts", VIEM_RECOVER,
         "const who = await recoverMessageAddress({ message, signature });\n",
         "recoverMessageAddress(", K1, False, EVM, None),
    Site("evm-recover-typed-data-address", "js-evm-verify", "src/auth.ts", VIEM_RECOVER,
         "const who = await recoverTypedDataAddress({ domain, types, message, signature });\n",
         "recoverTypedDataAddress(", K1, False, EVM, None),
    Site("evm-verify-siwe-message", "js-evm-verify", "src/auth.ts", VIEM_SIWE,
         "const ok = await verifySiweMessage(client, { message, signature });\n",
         "verifySiweMessage(", K1, False, EVM, None),
    # js-siwe-verify: `new SiweMessage(` beside it is no item
    Site("siwe-verify", "js-siwe-verify", "src/login.ts", SIWE,
         "const siwe = new SiweMessage(text);\nconst result = await siwe.verify({ signature });\n",
         "siwe.verify(", K1, False, ("siwe",), "siwe"),
    # js-polkadot-keyring
    Site("polkadot-keyring-ethereum", "js-polkadot-keyring", "src/chain.ts", KEYRING,
         "const keyring = new Keyring({ type: 'ethereum' });\n",
         "new Keyring(", K1, True, ("@polkadot/keyring",), "@polkadot/keyring"),
    Site("polkadot-api-keyring-ecdsa", "js-polkadot-keyring", "src/chain.ts", KEYRING_API,
         'const keyring = new Keyring({ type: "ecdsa" });\n',
         "new Keyring(", K1, True, ("@polkadot/api", "@polkadot/keyring"), "@polkadot/keyring"),
    # js-polkadot-secp256k1 / -key
    Site("polkadot-secp256k1-sign", "js-polkadot-secp256k1", "src/sub.ts", UTIL_CRYPTO,
         "const sig = secp256k1Sign(message, pair);\n",
         "secp256k1Sign(", K1, False, UTIL, "@polkadot/util-crypto"),
    Site("polkadot-secp256k1-verify", "js-polkadot-secp256k1", "src/sub.ts", UTIL_CRYPTO,
         "const ok = secp256k1Verify(message, sig, address);\n",
         "secp256k1Verify(", K1, False, UTIL, "@polkadot/util-crypto"),
    Site("polkadot-secp256k1-pair-from-seed", "js-polkadot-secp256k1-key", "src/sub.ts",
         UTIL_CRYPTO, "const pair = secp256k1PairFromSeed(seed);\n",
         "secp256k1PairFromSeed(", K1, True, UTIL, "@polkadot/util-crypto"),
    # js-tsm-ecdsa-key: parameter only from the capture on its line
    Site("tsm-key-secp256k1", "js-tsm-ecdsa-key", "src/custody.ts", TSM,
         TSM_KEY.format("SECP256K1"),
         "generateKey(", K1, True, TSM_DEP, "@sepior/tsmsdkv2"),
    Site("tsm-key-p256", "js-tsm-ecdsa-key", "src/custody.ts", TSM,
         TSM_KEY.format("P256"),
         "generateKey(", "P-256", True, TSM_DEP, "@sepior/tsmsdkv2"),
    Site("tsm-key-no-curve", "js-tsm-ecdsa-key", "src/custody.ts", TSM,
         "const keyId = await c.ECDSA().generateKey(cfg, threshold);\n",
         "generateKey(", None, True, TSM_DEP, "@sepior/tsmsdkv2"),
    # js-tsm-ecdsa-sign: no parameter (§3.4)
    Site("tsm-sign", "js-tsm-ecdsa-sign", "src/custody.ts", TSM, TSM_SIGN,
         ".sign(", None, False, TSM_DEP, "@sepior/tsmsdkv2"),
    # js-noble-secp256k1 / -key: linked to the one @noble/* library present
    Site("noble-curves-sign", "js-noble-secp256k1", "src/noble.ts", NOBLE_CURVES,
         "const sig = secp256k1.sign(msgHash, privKey);\n",
         "secp256k1.sign(", K1, False, NOBLE_C, "@noble/curves"),
    Site("noble-curves-verify", "js-noble-secp256k1", "src/noble.ts", NOBLE_CURVES,
         "const ok = secp256k1.verify(sig, msgHash, pubKey);\n",
         "secp256k1.verify(", K1, False, NOBLE_C, "@noble/curves"),
    Site("noble-secp-sign-async", "js-noble-secp256k1", "src/noble.ts", NOBLE_SECP,
         "const sig = await secp.signAsync(msgHash, privKey);\n",
         "secp.signAsync(", K1, False, NOBLE_S, "@noble/secp256k1"),
    Site("noble-secp-keygen", "js-noble-secp256k1-key", "src/noble.ts", NOBLE_SECP,
         "const { secretKey, publicKey } = secp.keygen();\n",
         "secp.keygen(", K1, True, NOBLE_S, "@noble/secp256k1"),
    Site("noble-curves-random-secret-key", "js-noble-secp256k1-key", "src/noble.ts",
         NOBLE_CURVES, "const secretKey = secp256k1.utils.randomSecretKey();\n",
         "randomSecretKey(", K1, True, NOBLE_C, "@noble/curves"),
    # js-elliptic-ec: parameter from the capture; one item, not a label beside it
    Site("elliptic-ec-secp256k1", "js-elliptic-ec", "src/ecc.js", ELLIPTIC_REQUIRE,
         "const ec = new EC('secp256k1');\n",
         "new EC(", K1, True, ("elliptic",), "elliptic"),
    Site("elliptic-namespace-p256", "js-elliptic-ec", "src/ecc.ts", ELLIPTIC_IMPORT,
         "const curve = new elliptic.ec('p256');\n",
         "new elliptic.ec(", "P-256", True, ("elliptic",), "elliptic"),
    Site("elliptic-namespace-secp256k1", "js-elliptic-ec", "src/ecc.ts", ELLIPTIC_IMPORT,
         "const curve = new elliptic.ec('secp256k1');\n",
         "new elliptic.ec(", K1, True, ("elliptic",), "elliptic"),
    # js-secp256k1-npm: its import line is no label
    Site("secp256k1-npm-ecdsa-sign", "js-secp256k1-npm", "src/native.ts", SECP_NPM,
         "const { signature } = secp256k1.ecdsaSign(msgHash, privKey);\n",
         "ecdsaSign(", K1, False, ("secp256k1",), "secp256k1"),
    Site("secp256k1-npm-ecdsa-verify", "js-secp256k1-npm", "src/native.ts", SECP_NPM,
         "const ok = secp256k1.ecdsaVerify(signature, msgHash, pubKey);\n",
         "ecdsaVerify(", K1, False, ("secp256k1",), "secp256k1"),
    # js-secp256k1-label (Q4, D34): no import gate, no provider
    Site("secp256k1-label", "js-secp256k1-label", "src/keys.ts", "",
         "export const signer = { algo: 'secp256k1', keyId };\n",
         "algo:", K1, False, ("ethers",), None, label=True),
]
WITH_HEAD = [s for s in SITES if s.head]
SITE_ID = attrgetter("id")


@pytest.mark.parametrize("site", SITES, ids=SITE_ID)
def test_site_is_one_item(neutral_dir: Path, site: Site) -> None:
    inv = _scan(neutral_dir, {site.rel: site.text}, site.deps)
    wanted = ("ecdsa", site.parameter, SIG, not site.key, site.label, site.line,
              _purl(site.library))
    assert _shown(inv, site.rel) == [wanted]


@pytest.mark.parametrize("site", SITES, ids=SITE_ID)
def test_site_is_matched_by_its_row(site: Site) -> None:
    assert row_hits(site.text, detect.language_of(site.rel)) == [(site.row, site.line)]


@pytest.mark.parametrize("site", WITH_HEAD, ids=SITE_ID)
def test_site_without_its_import_is_nothing(neutral_dir: Path, site: Site) -> None:
    """Guard at RED (no row yet): the import gate keeps the short anchors precise."""
    inv = _scan(neutral_dir, {site.rel: site.body}, site.deps)
    assert _shown(inv, site.rel) == []


# --------------------------------------------------------------------------- row metadata

# id -> (provider, imports, key row, fixed parameter); every row: family ecdsa, function
# signature, languages javascript + typescript.
ROW_META = {
    "js-ethers-key": ("ethers", {"ethers", "hardhat", "@ethersproject/wallet",
                                 "@ethersproject/signing-key", "@ethersproject/hdnode"}, True, K1),
    "js-viem-key": ("viem", {"viem"}, True, K1),
    "js-evm-verify": (None, {"ethers", "viem", "hardhat", "@ethersproject/wallet",
                             "@ethersproject/transactions"}, False, K1),
    "js-siwe-verify": ("siwe", {"siwe"}, False, K1),
    "js-polkadot-keyring": ("@polkadot/keyring", {"@polkadot/keyring", "@polkadot/api"},
                            True, K1),
    "js-polkadot-secp256k1": ("@polkadot/util-crypto", {"@polkadot/util-crypto"}, False, K1),
    "js-polkadot-secp256k1-key": ("@polkadot/util-crypto", {"@polkadot/util-crypto"},
                                  True, K1),
    "js-tsm-ecdsa-key": ("@sepior/tsmsdkv2", {"@sepior/tsmsdkv2"}, True, None),
    "js-tsm-ecdsa-sign": ("@sepior/tsmsdkv2", {"@sepior/tsmsdkv2"}, False, None),
    "js-noble-secp256k1": ("@noble/*", {"@noble/curves", "@noble/secp256k1"}, False, K1),
    "js-noble-secp256k1-key": ("@noble/*", {"@noble/curves", "@noble/secp256k1"}, True, K1),
    "js-elliptic-ec": ("elliptic", {"elliptic"}, True, None),
    "js-secp256k1-npm": ("secp256k1", {"secp256k1"}, False, K1),
    "js-secp256k1-label": (None, None, False, K1),
}


def test_every_0111_row_has_a_positive_site() -> None:
    """Self-check of the tables: every row of plan §3.2 has its metadata and is exercised
    (data is invisible to line coverage)."""
    assert set(ROW_META) == ROWS_0111
    assert {site.row for site in SITES} == ROWS_0111


def _table_rows() -> dict[str, detect.Row]:
    return {row.id: row for row in detect.rows_by_language().get("typescript", ())}


def _languages(row_id: str) -> set[str]:
    return {language for language, rows in detect.rows_by_language().items()
            if any(row.id == row_id for row in rows)}


@pytest.mark.parametrize("row_id", sorted(ROW_META))
def test_row_metadata(row_id: str) -> None:
    row = _table_rows().get(row_id)
    assert row is not None, f"no row {row_id}"
    provider, imports, key, parameter = ROW_META[row_id]
    imported = row.extra.get("imports")
    assert (row.family, row.function, _languages(row_id)) == (
        "ecdsa", SIG, {"javascript", "typescript"})
    assert (row.provider, None if imported is None else set(imported)) == (provider, imports)
    assert (row.use_seen, row.extra.get("parameter")) == (not key, parameter)
    assert bool(row.extra.get("label")) == (row_id == "js-secp256k1-label")


# --------------------------------------------------------------------------- negatives
# All are guards at RED (no row exists yet); they pin what GREEN must not match.

NEGATIVES = [
    pytest.param("src/util.ts", ETHERS
                 + "export function verifyMessage(message: string, signature: string): boolean {\n"
                   "  return message.length > 0 && signature.length > 0;\n}\n", ("ethers",),
                 id="defined-verify-message"),
    pytest.param("src/help.ts",
                 ETHERS + 'const usage = "call verifyMessage(message, signature) first";\n',
                 ("ethers",), id="name-inside-string"),
    pytest.param("src/browser.ts",
                 ETHERS + "const sig = await wallet.signMessage(message);\n"
                          "const raw = await signer.signTransaction(tx);\n", ("ethers",),
                 id="browser-wallet-signing"),
    pytest.param("src/siwe.ts",
                 SIWE + 'const message = new SiweMessage({ domain, address, uri, version: "1" });\n',
                 ("siwe",), id="siwe-message-built"),
    pytest.param("src/chain.ts",
                 KEYRING + "const plain = new Keyring();\n"
                           "const sr = new Keyring({ type: 'sr25519' });\n",
                 ("@polkadot/keyring",), id="keyring-default-and-sr25519"),
    pytest.param("src/ecc.js", ELLIPTIC_REQUIRE + "const ec = new EC('curve25519');\n",
                 ("elliptic",), id="elliptic-curve25519"),
    pytest.param("src/native.ts", SECP_NPM, ("secp256k1",), id="label-import-from"),
    pytest.param("src/native.js", "const secp256k1 = require('secp256k1');\n", ("secp256k1",),
                 id="label-require"),
    pytest.param("src/lazy.ts", "const secp256k1 = await import('secp256k1');\n",
                 ("secp256k1",), id="label-dynamic-import"),
    pytest.param("src/ecdh.ts",
                 "import crypto from 'node:crypto';\nconst ecdh = crypto.createECDH('secp256k1');\n",
                 (), id="label-create-ecdh"),
    pytest.param("src/hooks.ts",
                 'import { useSignMessage } from "wagmi";\n'
                 "const { signMessageAsync } = useSignMessage();\n", ("wagmi",),
                 id="wagmi-use-sign-message"),
    pytest.param("src/mixed.ts", ETHERS + "const sig = secp.sign(msgHash, privKey);\n",
                 ("ethers",), id="noble-call-with-ethers-import"),
]


@pytest.mark.parametrize(("rel", "text", "deps"), NEGATIVES)
def test_negative_is_nothing(neutral_dir: Path, rel: str, text: str,
                             deps: tuple[str, ...]) -> None:
    inv = _scan(neutral_dir, {rel: text}, deps)
    assert _shown(inv, rel) == []


def test_ec_keypair_named_secp256k1_is_the_ecdh_item_alone(neutral_dir: Path) -> None:
    """Guard at RED: the existing `js-ec-keypair` item, and no label beside it."""
    rel = "src/kex.ts"
    text = ('import { generateKeyPairSync } from "node:crypto";\n'
            "const pair = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });\n")
    items = _items(_scan(neutral_dir, {rel: text}), rel)
    assert [(i.family, i.parameter, i.function, i.line, i.use_label) for i in items] == [
        ("ecdh", K1, "key_establishment", 2, False)]


# --------------------------------------------------------------------------- classification

ROW_25 = ("not_approved", "shor_vulnerable", "medium", (25,))
CURVELESS = ("unknown", "shor_vulnerable", "low", ())


def _verdict(entry: Any) -> tuple[Any, ...]:
    v = entry.assessment.verdict
    return v.cls, v.quantum, v.severity, v.row_ids


def _entry(inv: Any, rel: str, line: int, family: str = "ecdsa") -> Any:
    """The one assessed entry read at `rel:line` for `family`."""
    entries = assess_all(inv.items, load_policy(), inv.key_refs)
    found = [e for e in entries
             if (e.own_item.path, e.own_item.line, e.own_item.family) == (rel, line, family)]
    assert len(found) == 1, [(e.own_item.path, e.own_item.line, e.own_item.family)
                             for e in entries]
    return found[0]


def test_guard_policy_classes_a_secp256k1_signature_as_row_25() -> None:
    """Guard at RED (§2.4): the policy already classes the item; no policy change."""
    item = CryptoItem("ecdsa", K1, SIG, SIG, "code", "src/a.ts", 1)
    assessment = load_policy().assess(item)
    v = assessment.verdict
    assert (v.cls, v.quantum, v.severity, v.row_ids, assessment.function) == (*ROW_25, SIG)


# The first secp256k1 site of each row.
FIRST_K1: dict[str, Site] = {}
for _site in SITES:
    if _site.parameter == K1:
        FIRST_K1.setdefault(_site.row, _site)


@pytest.mark.parametrize("site", list(FIRST_K1.values()), ids=list(FIRST_K1))
def test_secp256k1_site_classes_as_row_25(neutral_dir: Path, site: Site) -> None:
    inv = _scan(neutral_dir, {site.rel: site.text}, site.deps)
    entry = _entry(inv, site.rel, site.line)
    assert (entry.item.parameter, entry.assessment.function) == (K1, SIG)
    assert _verdict(entry) == ROW_25


def test_curveless_tsm_sign_alone_is_unknown_low(neutral_dir: Path) -> None:
    rel, text = "src/custody.ts", TSM + TSM_SIGN
    entry = _entry(_scan(neutral_dir, {rel: text}, TSM_DEP), rel, 2)
    assert (entry.item.parameter, entry.inferred) == (None, None)
    assert _verdict(entry) == CURVELESS


def test_tsm_sign_takes_the_curve_of_the_key_in_its_file(neutral_dir: Path) -> None:
    rel, text = "src/custody.ts", TSM + TSM_KEY.format("SECP256K1") + TSM_SIGN
    entry = _entry(_scan(neutral_dir, {rel: text}, TSM_DEP), rel, 3)
    assert (entry.own_item.parameter, entry.item.parameter, entry.inferred) == (None, K1, FILE)
    assert _verdict(entry) == ROW_25


def test_tsm_sign_beside_mixed_curves_stays_curveless(neutral_dir: Path) -> None:
    rel = "src/custody.ts"
    text = TSM + TSM_KEY.format("SECP256K1") + TSM_KEY.format("P256") + TSM_SIGN
    entry = _entry(_scan(neutral_dir, {rel: text}, TSM_DEP), rel, 4)
    assert (entry.item.parameter, entry.inferred) == (None, None)
    assert _verdict(entry) == CURVELESS


def test_tsm_sign_beside_an_es256_file_stays_curveless(neutral_dir: Path) -> None:
    """Review fix 1 (owner, 2026-12-11): a `file_evidence` item takes a directory curve only
    from other `file_evidence` items, so an older row's P-256 label gives it nothing."""
    rel = "svc/custody.ts"
    files = {
        rel: TSM + TSM_SIGN,
        "svc/token.ts": "import jwt from 'jsonwebtoken';\n"
                        "export const t = jwt.sign(payload, key, { algorithm: 'ES256' });\n",
    }
    entry = _entry(_scan(neutral_dir, files, TSM_DEP), rel, 2)
    assert (entry.item.parameter, entry.inferred) == (None, None)


PY_SIGNER = ("from cryptography.hazmat.primitives import hashes\n"
             "from cryptography.hazmat.primitives.asymmetric import ec\n\n\n"
             "def sign(key, data):\n"
             "    return key.sign(data, ec.ECDSA(hashes.SHA256()))\n")


def test_guard_python_ecdsa_sign_alone_is_curveless(neutral_dir: Path) -> None:
    """Guard at RED: the existing `py-ecdsa-sign` item before 0111's rows reach it."""
    entry = _entry(_scan(neutral_dir, {"svc/signer.py": PY_SIGNER}), "svc/signer.py", 6)
    assert (entry.item.parameter, entry.inferred) == (None, None)
    assert _verdict(entry) == CURVELESS


WALLET_TS = 'import { Wallet } from "ethers";\nexport const w = new Wallet(key);\n'


def test_python_ecdsa_sign_beside_a_ts_key_is_unchanged(neutral_dir: Path) -> None:
    """Owner, 2026-12-11 (`file_evidence`): a new item gives its curve only within its own
    file, so an existing curveless ECDSA item in the same directory stays as it was."""
    files = {"svc/signer.py": PY_SIGNER, "svc/wallet.ts": WALLET_TS}
    entry = _entry(_scan(neutral_dir, files, ("ethers",)), "svc/signer.py", 6)
    assert (entry.item.parameter, entry.inferred) == (None, None)
    assert _verdict(entry) == CURVELESS


def test_an_inferred_curve_is_not_lowered_by_a_new_item(neutral_dir: Path) -> None:
    """Owner, 2026-12-11: before 0111 the curveless item takes P-256 from the directory's
    `'ES256'` label (medium); a new secp256k1 key beside them must not make the directory
    mixed and drop it to low."""
    files = {"svc/signer.py": PY_SIGNER, "svc/wallet.ts": WALLET_TS,
             "svc/jwt.ts": 'export const options = { algorithm: "ES256" };\n'}
    entry = _entry(_scan(neutral_dir, files, ("ethers",)), "svc/signer.py", 6)
    assert (entry.item.parameter, entry.inferred) == ("P-256", DIR)
    assert _verdict(entry)[2] == "medium"
