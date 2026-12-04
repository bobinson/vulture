"""0110 round 3d coverage: the branches the frozen round 3d scans do not reach.

- item 1: a signing item whose key is not among the items stays its own entry (a real scan
  always finds it: the signer resolved through that key's hit); a joined entry follows every
  other entry, raises no finding and takes the key's asset id;
- item 2: the call reader (`call_signer` rows): the row key is a boolean, the top-level
  arguments of a call, strings masked, a line too long to read ends the call;
- item 4: a key with no inferred curve keeps its own label on the "use not shown" line.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from _round3b import KE, SIG, assert_default, asset_at, go, scan

from cbom_agent.core import detect
from cbom_agent.core.assemble import assemble, assess_all
from cbom_agent.core.model import CryptoItem, Inventory
from cbom_agent.core.policy import load_policy

PATH = "k/a.go"
REL = "internal/pki/issue.go"
KEY = "key, err := rsa.GenerateKey(rand.Reader, 2048)"


def _key(line: int = 1) -> CryptoItem:
    return CryptoItem("rsa", "2048", "pke", KE, "code", PATH, line, use_seen=False)


def _signs(line: int = 2, key_line: int = 1) -> CryptoItem:
    return CryptoItem("rsa", None, "signature", SIG, "code", PATH, line, signed_with=key_line)


# --------------------------------------------------------------------------- item 1


def test_a_signing_item_joins_its_keys_asset_after_every_other_entry() -> None:
    entries = assess_all([_signs(), _key()], load_policy())
    assert [(e.own_item.line, e.joined) for e in entries] == [(1, False), (2, True)]
    assert entries[1].ref == entries[0].ref


def test_a_signing_item_whose_key_is_not_listed_stays_its_own() -> None:
    (entry,) = assess_all([_signs(key_line=7)], load_policy())
    assert not entry.joined
    assert entry.ref == "crypto/rsa/none/" + SIG


def test_a_key_of_another_family_on_the_line_is_not_the_signer() -> None:
    other = CryptoItem("ecdsa", "P-256", "signature", SIG, "code", PATH, 1, use_seen=False)
    (_, entry) = assess_all([other, _signs()], load_policy())
    assert not entry.joined


def test_a_joined_entry_raises_no_finding() -> None:
    out = assemble(Inventory([_key(), _signs()], []), load_policy(), scope="full",
                   status="complete")
    assert [f["line_start"] for f in out.findings] == [1]
    assert out.pqc_readiness["in_scope_total"] == 1


# --------------------------------------------------------------------------- item 2


def _raw(**changes: Any) -> dict[str, Any]:
    raw = {"id": "t", "kind": "algorithm", "family": "rsa", "languages": ["go"],
           "anchors": ["x("], "regex": r"x\(", "ignore_case": False, "captures": {}}
    return {**raw, **changes}


def test_loader_refuses_a_call_signer_that_is_not_a_boolean() -> None:
    with pytest.raises(detect.PatternError):
        detect._row(_raw(call_signer="yes"))


def test_a_call_signer_row_signs() -> None:
    row = detect._row(_raw(call_signer=True))
    assert (row.signer, row.call_signer, row.signs) == (None, True, True)
    assert not detect._row(_raw()).signs


@pytest.mark.parametrize(("text", "args"), [
    ("a, b)", ["a", " b"]),
    ("f(a, b), []T{c, d}, e)", ["f(a, b)", " []T{c, d}", " e"]),
    ("a,\n\tb,\n)", ["a", "\n\tb", "\n"]),
    ("a, (b", None),
    ("", None),
])
def test_the_top_level_arguments_of_a_call(text: str, args: list[str] | None) -> None:
    assert detect._call_args(text) == args


@pytest.mark.parametrize(("args", "name"), [
    (["a", " key"], "key"),
    (["a", "\n\tkey", "\n"], "key"),
    (["a", " ca.key"], None),
    (["a", ' "key"'], None),
    (["\n"], None),
    (None, None),
])
def test_the_signer_is_a_bare_last_argument(args: list[str] | None, name: str | None) -> None:
    assert detect._last_name(args) == name


@pytest.mark.parametrize(("line", "quotes", "masked"), [
    ('f(")", x)', '"`', 'f("_", x)'),
    ("f(`a)`, x)", '"`', "f(`__`, x)"),
    ("f(')', x)", "", "f(')', x)"),
])
def test_string_text_is_masked(line: str, quotes: str, masked: str) -> None:
    assert detect._masked(line, quotes) == masked


def test_a_line_too_long_to_read_ends_the_call(neutral_dir: Path) -> None:
    filler = "\t" + ", ".join(f"arg{n}" for n in range(80)) + ","
    assert len(filler) > detect.LINE_CAP  # control
    _, out = scan(neutral_dir, {REL: go(KEY, "der, err := x509.CreateCertificate(", filler,
                                        "\t&key.PublicKey, key)", package="pki")})
    assert_default(out, REL, 4)


def test_a_call_within_the_bound_is_read(neutral_dir: Path) -> None:
    args = [f"\targ{n}," for n in range(detect.CALL_LINES - 2)]
    text = go(KEY, "der, err := x509.CreateCertificate(", *args, "\tkey)", package="pki")
    _, out = scan(neutral_dir, {REL: text})
    assert asset_at(out.document, REL, 4)["bom-ref"].endswith("/" + SIG)


# --------------------------------------------------------------------------- item 4


def test_a_key_without_an_inferred_curve_keeps_its_own_label() -> None:
    item = CryptoItem("ecdsa", "P-384", "signature", SIG, "code", PATH, 1, use_seen=False)
    out = assemble(Inventory([item], []), load_policy(), scope="full", status="complete")
    (finding,) = out.findings
    assert "ECDSA P-384: use not shown" in finding["description"], finding["description"]
