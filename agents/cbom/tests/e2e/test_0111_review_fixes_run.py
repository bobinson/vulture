"""0111 review fixes end to end (RED): the `evm_review` fixture through the whole agent.

The fixture is generic code, one case per file:

- `custody/`: a curveless TSM sign, a TSM key on `curves.SECP256K1` and a JWT `"ES256"` label
  (an older row, P-256). The sign takes secp256k1 from the key (fix 1).
- `remote/`: the same TSM sign beside only the `"ES256"` label: it stays curveless (fix 1).
- `deno/wallet.ts`: ethers and `@noble/curves` through Deno `npm:` specifiers (fix 5).
- `scripts/deploy.ts`: ethers through `hardhat` (fix 4).
- `src/v5/`: the ethers v5 packages `@ethersproject/*` (fix 4).
- `src/keyring.ts`: a multi-line ethereum keyring and a multi-line sr25519 one (fix 6).
- `src/elliptic_forms.js`, `src/elliptic_alias.ts`: `new (require("elliptic").ec)(...)` and
  aliases of any name; `src/not_elliptic.js` the same shape from a local module (fix 7).
- `src/labels.ts`: a side-effect import and an ECDH line give no label; a plain one does (fix 3).
- `src/login.ts`: a SIWE message verified (assigned and chained) beside `jwt.verify` (fix 2).

`package.json` names the libraries, the four `@ethersproject/*` packages among them, and
`hardhat` as a dev dependency (no catalog entry: it carries no mark).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _agent_events import libraries, props, triples

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assess_all
from cbom_agent.core.policy import load_policy
from e2e.test_0111_evm_signing_run import CHECK, CRYPTO_LIBRARY, _hits
from e2e.test_0111_evm_signing_run import CURVE as K1
from e2e.test_cbom_business import scan
from e2e.test_check_engine import (  # noqa: F401  (`_offline_env` is autouse: no network)
    _check,
    _document,
    _offline_env,
)
from shared.tools.file_scanner import clear_caches, tree_files

FIXTURE = "evm_review"
P256 = "P-256"

# (file, line, row, the item's curve after inference, finding severity); every item is ECDSA.
SITES = (
    ("custody/keys.ts", 4, "js-tsm-ecdsa-key", K1, "medium"),
    ("custody/sign.ts", 4, "js-tsm-ecdsa-sign", K1, "medium"),
    ("custody/token.ts", 1, "jwt-es256", P256, "medium"),
    ("deno/wallet.ts", 4, "js-ethers-key", K1, "medium"),
    ("deno/wallet.ts", 5, "js-noble-secp256k1", K1, "medium"),
    ("remote/sign.ts", 4, "js-tsm-ecdsa-sign", None, "low"),
    ("remote/token.ts", 1, "jwt-es256", P256, "medium"),
    ("scripts/deploy.ts", 4, "js-ethers-key", K1, "medium"),
    ("scripts/deploy.ts", 5, "js-evm-verify", K1, "medium"),
    ("src/elliptic_alias.ts", 3, "js-elliptic-ec", P256, "medium"),
    ("src/elliptic_forms.js", 1, "js-elliptic-ec", K1, "medium"),
    ("src/elliptic_forms.js", 3, "js-elliptic-ec", K1, "medium"),
    ("src/keyring.ts", 3, "js-polkadot-keyring", K1, "medium"),
    ("src/labels.ts", 5, "js-secp256k1-label", K1, "medium"),
    ("src/login.ts", 6, "js-siwe-verify", K1, "medium"),
    ("src/login.ts", 7, "js-siwe-verify", K1, "medium"),
    ("src/v5/hdnode.ts", 3, "js-ethers-key", K1, "medium"),
    ("src/v5/signing_key.ts", 3, "js-ethers-key", K1, "medium"),
    ("src/v5/transactions.ts", 3, "js-evm-verify", K1, "medium"),
    ("src/v5/wallet.ts", 3, "js-ethers-key", K1, "medium"),
    ("src/v5/wallet.ts", 4, "js-evm-verify", K1, "medium"),
    ("src/v5/wallet.ts", 5, "js-evm-verify", K1, "medium"),
)
HITS = {(path, line, row) for path, line, row, *_ in SITES}
CURVES = {(path, line, "ecdsa", curve) for path, line, _, curve, _ in SITES}
FINDINGS = {(CHECK, severity, path, line) for path, line, *_, severity in SITES}

LIBRARIES = {
    "pkg:npm/%40ethersproject/hdnode@5.7.0": True,
    "pkg:npm/%40ethersproject/signing-key@5.7.0": True,
    "pkg:npm/%40ethersproject/transactions@5.7.0": True,
    "pkg:npm/%40ethersproject/wallet@5.7.0": True,
    "pkg:npm/%40polkadot/keyring@13.5.1": True,
    "pkg:npm/%40sepior/tsmsdkv2@63.0.0": True,
    "pkg:npm/elliptic@6.6.1": True,
    "pkg:npm/jsonwebtoken@9.0.2": True,
    "pkg:npm/siwe@2.3.2": True,
    "pkg:npm/hardhat@2.22.0": False,
}


@pytest.fixture
def root(neutral_copy) -> Path:
    return neutral_copy(FIXTURE)


def test_every_row_hits_only_at_its_site(root: Path) -> None:
    assert _hits(root) == HITS


def test_each_item_has_its_curve_after_inference(root: Path) -> None:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    entries = assess_all(inv.items, load_policy(), inv.key_refs)
    assert {(e.own_item.path, e.own_item.line, e.own_item.family, e.item.parameter)
            for e in entries} == CURVES
    assert {lib.purl: lib.crypto for lib in inv.libraries} == LIBRARIES


def test_analyze_and_assemble_give_the_exact_findings(root: Path) -> None:
    assert set(triples(root, scan(root).findings)) == FINDINGS


def test_check_marks_the_catalogued_libraries_and_not_hardhat(capsys, root: Path) -> None:
    code, report, text = _check(capsys, root, "--document")
    assert code == 0, text
    assert set(triples(root, report["findings"])) == FINDINGS
    marks = {lib["purl"]: props(lib).get(CRYPTO_LIBRARY) for lib in libraries(_document(report))}
    assert marks == {purl: "true" if crypto else None for purl, crypto in LIBRARIES.items()}
