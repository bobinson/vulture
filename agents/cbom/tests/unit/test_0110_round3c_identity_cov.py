"""0110 round 3c, D36 coverage: what the line shows decides a finding's identity.

The frozen e2e `test_0110_identity_stable.py` pins the invariant on real scans. These unit
tests reach the branches it does not: the own item kept beside the inferred one, the title of
a line that mixes a key with a seen use, the severity fallback when an override silences the
inferred function, and presence decided by the line's own function.
"""

from __future__ import annotations

from typing import Any

import pytest

from cbom_agent.core.analyze import CbomConfig
from cbom_agent.core.assemble import assemble, assess_all
from cbom_agent.core.assets import Assessed
from cbom_agent.core.model import CryptoItem, Inventory
from cbom_agent.core.policy import load_policy

KE, SIG = "key_establishment", "signature"
PATH = "k/a.go"


def _key(line: int = 1, *, use_seen: bool = False) -> CryptoItem:
    return CryptoItem("rsa", "2048", "pke", KE, "code", PATH, line, use_seen=use_seen)


def _sign(line: int = 2) -> CryptoItem:
    return CryptoItem("rsa", "2048", "signature", SIG, "code", PATH, line)


def _run(items: list[CryptoItem], config: CbomConfig | None = None) -> Any:
    return assemble(Inventory(items, []), load_policy(), scope="full", status="complete",
                    config=config)


def _at(out: Any, line: int) -> list[dict]:
    return [f for f in out.findings if f["line_start"] == line]


def _severity(function: str) -> str | None:
    item = CryptoItem("rsa", "2048", "pke", function, "code", PATH, 1)
    return load_policy().assess(item).verdict.severity


def test_assessed_without_an_own_item_is_its_own() -> None:
    item = _key()
    assessment = load_policy().assess(item)
    entry = Assessed(item, assessment, "crypto/rsa/2048/key_establishment")
    assert entry.own_item is item and entry.own_assessment is assessment


def test_assess_all_keeps_the_line_item_beside_the_inferred_one() -> None:
    key = assess_all([_key(), _sign()], load_policy())[0]
    assert key.item.function == SIG and key.use is not None
    assert key.own_item == _key() and key.own_assessment.function == KE


def test_nothing_inferred_keeps_no_second_copy() -> None:
    (entry,) = assess_all([_key()], load_policy())
    assert entry.as_read is None and entry.as_read_assessment is None


def test_inferred_key_keeps_the_identity_of_its_line() -> None:
    policy = load_policy()
    own = policy.assess(_key())
    (finding,) = _at(_run([_key(), _sign()]), 1)
    assert finding["check_id"] == "cbom.key_establishment.rsa"
    assert finding["category"] == own.category
    assert finding["title"] == "RSA-2048 key"
    assert finding["severity"] == _severity(SIG)
    assert "use inferred from k/a.go:2" in finding["description"]


def test_a_key_alone_says_its_use_is_not_shown() -> None:
    (finding,) = _run([_key()]).findings
    assert finding["title"] == "RSA-2048 key"
    assert "use not shown in the code, treated as key establishment" in finding["description"]


@pytest.mark.parametrize("seen_first", [True, False], ids=["seen-first", "key-first"])
def test_a_seen_use_on_the_line_names_the_function_whatever_the_order(seen_first: bool) -> None:
    pair = [_key(use_seen=True), _key()]
    items = pair if seen_first else pair[::-1]
    (finding,) = _run(items).findings
    assert finding["title"] == "RSA-2048 key establishment"


def test_a_silenced_inferred_function_falls_back_to_the_line_severity() -> None:
    policy = load_policy()
    cls = policy.assess(_sign()).verdict.cls
    config = CbomConfig(severity_overrides={f"{cls}.{SIG}": "none"})
    out = _run([_key(), _sign()], config)
    assert _at(out, 2) == []  # control: the override silences the signature itself
    (finding,) = _at(out, 1)
    assert finding["severity"] == _severity(KE)
    assert finding["check_id"] == "cbom.key_establishment.rsa"


def test_presence_is_decided_by_the_line_function() -> None:
    config = CbomConfig(finding_functions=(SIG,))
    out = _run([_key(), _sign()], config)
    assert _at(out, 1) == []  # the line shows key establishment, not in the set
    assert len(_at(out, 2)) == 1  # control: the signature itself raises


def test_an_inferred_signature_never_drops_a_key_establishment_finding() -> None:
    config = CbomConfig(finding_functions=(KE,))
    (finding,) = _run([_key(), _sign()], config).findings
    assert finding["line_start"] == 1 and finding["severity"] == _severity(SIG)
