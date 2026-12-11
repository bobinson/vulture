"""0111 T4 end to end: secp256k1 signing through blockchain and custody libraries.

The fixture `evm_signing` is generic code: one file per library (ethers, viem,
`@polkadot/keyring`, `@polkadot/util-crypto`, `@noble/curves`, `elliptic`, `secp256k1`),
a namespace-form ethers file, a worker that imports ethers over several lines (and a
relative module, which names no package), a `.mjs`
script that loads ethers with `require` inside `try`, a custody file (the TSM SDK), a
verify file (ethers `verifyMessage`, SIWE `.verify(`), a labels file (a bare quoted
`secp256k1`), a negatives file (the same common names with none of the packages imported)
and a `package.json` naming the eight packages, exactly one `@noble/*` package and one
library outside the catalog. `remote/` holds a TSM sign alone, so no curve reaches it.

Pinned, from the plan (§3.2-§3.5, §9 T4), scanned through `neutral_copy` (D4):

- every 0111 row id gives a hit (`detect.scan_text` over the walked fixture files), at exactly
  the lines below, and no 0111 row hits anywhere else;
- `analyze()` + `assemble()`: the exact `(check_id, file, line, severity)` findings: ECDSA
  secp256k1 signature is medium (policy row 25); a curveless ECDSA signature is low; the
  TSM sign beside a `curves.SECP256K1` key takes the curve from its file (D34);
- every item whose row names a provider links to that library's purl; the verify-name row
  and the label row name none; the negatives file gives nothing;
- `shared.offline.check.main` in-process: exit 0 (alert-only), the same findings; with
  `--document`, every catalogued library carries `vulture:crypto_library` = `"true"` and the
  library outside the catalog carries no such property.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _0111 import ROWS_0111, row_hits
from _agent_events import libraries, props, triples

from cbom_agent.core import detect
from cbom_agent.core.analyze import CbomConfig, analyze
from e2e.test_cbom_business import scan
from e2e.test_check_engine import (  # noqa: F401  (`_offline_env` is autouse: no network)
    _check,
    _document,
    _offline_env,
)
from shared.tools.file_scanner import clear_caches, tree_files

FIXTURE = "evm_signing"
CHECK = "cbom.signature.ecdsa"
CURVE = "secp256k1"
CRYPTO_LIBRARY = "vulture:crypto_library"
NEGATIVES = "src/local_helpers.ts"

ETHERS = "pkg:npm/ethers@6.13.4"
VIEM = "pkg:npm/viem@2.21.0"
KEYRING = "pkg:npm/%40polkadot/keyring@13.5.1"
UTIL_CRYPTO = "pkg:npm/%40polkadot/util-crypto@13.5.1"
TSM = "pkg:npm/%40sepior/tsmsdkv2@63.0.0"
NOBLE = "pkg:npm/%40noble/curves@1.9.1"
ELLIPTIC = "pkg:npm/elliptic@6.6.1"
SECP256K1 = "pkg:npm/secp256k1@5.0.1"
SIWE = "pkg:npm/siwe@2.3.2"
DOTENV = "pkg:npm/dotenv@16.4.5"
CATALOGUED = frozenset({ETHERS, VIEM, KEYRING, UTIL_CRYPTO, TSM, NOBLE, ELLIPTIC, SECP256K1, SIWE})

# (file, line, row id, parameter read on the line, use seen on the line, library purl,
#  finding severity). Every item is ECDSA with function `signature` (§3.2).
SITES = (
    ("remote/sign_only.ts", 4, "js-tsm-ecdsa-sign", None, True, TSM, "low"),
    ("scripts/deploy.mjs", 9, "js-ethers-key", CURVE, False, ETHERS, "medium"),
    ("src/custody.ts", 4, "js-tsm-ecdsa-key", CURVE, False, TSM, "medium"),
    ("src/custody.ts", 5, "js-tsm-ecdsa-sign", None, True, TSM, "medium"),
    ("src/elliptic_keys.ts", 3, "js-elliptic-ec", CURVE, False, ELLIPTIC, "medium"),
    ("src/ethers_keys.ts", 4, "js-ethers-key", CURVE, False, ETHERS, "medium"),
    ("src/ethers_keys.ts", 8, "js-ethers-key", CURVE, False, ETHERS, "medium"),
    ("src/labels.ts", 2, "js-secp256k1-label", CURVE, True, None, "medium"),
    ("src/namespace_wallet.ts", 3, "js-ethers-key", CURVE, False, ETHERS, "medium"),
    ("src/namespace_wallet.ts", 4, "js-ethers-key", CURVE, False, ETHERS, "medium"),
    ("src/noble_signer.ts", 4, "js-noble-secp256k1-key", CURVE, False, NOBLE, "medium"),
    ("src/noble_signer.ts", 8, "js-noble-secp256k1", CURVE, True, NOBLE, "medium"),
    ("src/polkadot_crypto.ts", 4, "js-polkadot-secp256k1-key", CURVE, False, UTIL_CRYPTO,
     "medium"),
    ("src/polkadot_crypto.ts", 5, "js-polkadot-secp256k1", CURVE, True, UTIL_CRYPTO, "medium"),
    ("src/polkadot_keyring.ts", 4, "js-polkadot-keyring", CURVE, False, KEYRING, "medium"),
    ("src/secp256k1_native.ts", 4, "js-secp256k1-npm", CURVE, True, SECP256K1, "medium"),
    ("src/verify.ts", 5, "js-evm-verify", CURVE, True, None, "medium"),
    ("src/verify.ts", 10, "js-siwe-verify", CURVE, True, SIWE, "medium"),
    ("src/viem_account.ts", 4, "js-viem-key", CURVE, False, VIEM, "medium"),
    ("workers/settle_worker.ts", 8, "js-ethers-key", CURVE, False, ETHERS, "medium"),
)
HITS = {(path, line, row) for path, line, row, *_ in SITES}
ITEMS = {(path, line, "ecdsa", param, "signature", seen, purl)
         for path, line, _, param, seen, purl, _ in SITES}
# (check id, severity, file, line): the projection of `_agent_events.triples`.
FINDINGS = {(CHECK, severity, path, line) for path, line, *_, severity in SITES}

# The tables themselves: every 0111 row has a site, and the negatives file has none.
assert {row for _, _, row in HITS} == ROWS_0111
assert NEGATIVES not in {path for path, *_ in SITES}


@pytest.fixture
def root(neutral_copy) -> Path:
    return neutral_copy(FIXTURE)


def _source_files(root: Path) -> list[Path]:
    """Every walked fixture file the line pass reads (the manifest is read by the library
    parser)."""
    clear_caches()
    return sorted(p for p in tree_files(str(root)) if p.name != "package.json")


def _hits(root: Path) -> set[tuple[str, int, str]]:
    found = set()
    for path in _source_files(root):
        name = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        found |= {(name, line, row) for row, line in row_hits(text, detect.language_of(name))}
    return found


def test_every_0111_row_hits_at_its_site(root: Path) -> None:
    assert {hit for hit in _hits(root) if hit[2] in ROWS_0111} == HITS


def test_analyze_and_assemble_give_the_exact_findings(root: Path) -> None:
    assert set(triples(root, scan(root).findings)) == FINDINGS


def test_items_link_to_the_library_their_row_names(root: Path) -> None:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    assert {(i.path, i.line, i.family, i.parameter, i.function, i.use_seen, i.library)
            for i in inv.items} == ITEMS
    assert {lib.purl: lib.crypto for lib in inv.libraries} == {
        **dict.fromkeys(CATALOGUED, True), DOTENV: False}


def test_check_is_alert_only_with_the_same_findings(capsys, root: Path) -> None:
    code, report, text = _check(capsys, root)
    assert code == 0, text
    assert set(triples(root, report["findings"])) == FINDINGS


def test_check_document_marks_the_catalogued_libraries(capsys, root: Path) -> None:
    code, report, text = _check(capsys, root, "--document")
    assert code == 0, text
    marks = {lib["purl"]: props(lib).get(CRYPTO_LIBRARY) for lib in libraries(_document(report))}
    assert marks == {**dict.fromkeys(CATALOGUED, "true"), DOTENV: None}
