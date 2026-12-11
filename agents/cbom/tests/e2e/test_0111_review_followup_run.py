"""0111 review follow-up end to end (RED): the `evm_followup` fixture through the whole agent.

The fixture is generic code:

- `src/session.ts`: a `SiweMessage` verified through a member name (`this.msg`), a
  type-annotated name, a construction left of the verify on one line, and two chained calls,
  one with nested parentheses and one wrapped (fix A).
  `jwt.verify`, a bare `msg` that was never bound (`this.msg` was), and a verify left of its
  construction on one line give no item.
- `src/keyrings.ts`: an sr25519 keyring followed, after its options object closes, by an
  unrelated `{ type: "ecdsa" }` (no item), and an ethereum keyring whose type follows a nested
  object inside its options (one item) (fix B).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _agent_events import libraries, props, triples
from unit.test_0111_review_fixes import KEYRING, SIWE_VERIFY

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

FIXTURE = "evm_followup"

# (file, line, row); every item is a secp256k1 ECDSA signature, a medium finding.
SITES = (
    ("src/keyrings.ts", 9, KEYRING),
    ("src/session.ts", 9, SIWE_VERIFY),
    ("src/session.ts", 15, SIWE_VERIFY),
    ("src/session.ts", 16, SIWE_VERIFY),
    ("src/session.ts", 17, SIWE_VERIFY),
    ("src/session.ts", 18, SIWE_VERIFY),
)
HITS = set(SITES)
CURVES = {(path, line, "ecdsa", K1) for path, line, _ in SITES}
FINDINGS = {(CHECK, "medium", path, line) for path, line, _ in SITES}

LIBRARIES = {
    "pkg:npm/%40polkadot/keyring@13.5.1": True,
    "pkg:npm/jsonwebtoken@9.0.2": True,
    "pkg:npm/siwe@2.3.2": True,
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


def test_check_gives_the_exact_findings_and_marks(capsys, root: Path) -> None:
    code, report, text = _check(capsys, root, "--document")
    assert code == 0, text
    assert set(triples(root, report["findings"])) == FINDINGS
    marks = {lib["purl"]: props(lib).get(CRYPTO_LIBRARY) for lib in libraries(_document(report))}
    assert marks == {purl: "true" if crypto else None for purl, crypto in LIBRARIES.items()}
