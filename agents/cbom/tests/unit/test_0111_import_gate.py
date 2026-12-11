"""0111 T1 — the import reader and the `imports` row gate (plan §3.1).

A row may name the npm packages (`imports`) a JS/TS file must import for the row to count.
`detect.imported(text)` reads the package name of every import specifier in a text, and
`_rows_in_play` keeps a gated row only when (a) one of its names occurs in the text, (b) one
of its anchors does, and (c) the file imports one of its names. The reader runs at most once
per file, and only when some gated row passed (a) and (b). A row without `imports` is
unchanged. The reader's pattern (`detect.IMPORT_PATTERN`) obeys the bounded-quantifier rule
(D26) and the shared timing budget, like every table pattern.

Rows here are synthetic (injected by replacing `detect.rows_by_language`, as
`test_0110_round3_vendored.py` does), so the gate is tested apart from the shipped rows.
"""

from __future__ import annotations

import json
import re
import re._parser as sre_parse  # type: ignore[import-not-found]
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from _0111 import row_hits

from cbom_agent.core import detect
from shared.testing.timing import budget

JS = "javascript"
JS_LANGUAGES = (JS, "typescript")
ETHERS_ROW = {
    "id": "t-0111-ethers", "kind": "algorithm", "family": "ecdsa", "primitive": "signature",
    "function": "signature", "languages": list(JS_LANGUAGES), "anchors": ["MakeKey("],
    "regex": r"MakeKey\(", "ignore_case": False, "captures": {}, "imports": ["ethers"],
}
VIEM_ROW = {**ETHERS_ROW, "id": "t-0111-viem", "anchors": ["SignIt("], "regex": r"SignIt\(",
            "imports": ["viem"]}
POLKADOT_ROW = {**ETHERS_ROW, "id": "t-0111-polkadot", "anchors": ["Keyring("],
                "regex": r"Keyring\(", "imports": ["@polkadot/keyring", "@polkadot/api"]}
UNGATED_ROW = {k: v for k, v in ETHERS_ROW.items() if k != "imports"} | {"id": "t-0111-plain"}


# --------------------------------------------------------------------------- helpers


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Make the given raw rows the only JS/TS rows (no shipped row can add a hit)."""

    def _install(*raws: dict[str, Any]) -> None:
        rows = tuple(detect._row(raw) for raw in raws)
        index = {language: rows for language in JS_LANGUAGES}
        monkeypatch.setattr(detect, "rows_by_language", lambda: index)

    return _install


@pytest.fixture
def reader_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The texts `detect.imported` was called with, in order."""
    calls: list[str] = []
    real = detect.imported

    def counted(text: str) -> frozenset[str]:
        calls.append(text)
        return real(text)

    monkeypatch.setattr(detect, "imported", counted)
    return calls


# --------------------------------------------------------------------------- schema


VALID_IMPORTS = [
    pytest.param(list(JS_LANGUAGES), ["ethers"], id="plain"),
    pytest.param(["typescript"], ["viem"], id="typescript-only"),
    pytest.param(["javascript"], ["@polkadot/keyring", "@polkadot/api"], id="scoped-pair"),
    pytest.param(list(JS_LANGUAGES), ["@sepior/tsmsdkv2", "secp256k1"], id="digits"),
    pytest.param(list(JS_LANGUAGES), ["@noble/curves", "util-crypto.js", "a_b"], id="punct"),
]


@pytest.mark.parametrize(("languages", "imports"), VALID_IMPORTS)
def test_a_well_formed_imports_key_loads(languages: list[str], imports: list[str]) -> None:
    """Guard: a JS/TS row naming npm packages loads, and keeps the names it was given."""
    row = detect._row({**ETHERS_ROW, "languages": languages, "imports": imports})
    assert set(row.extra["imports"]) == set(imports)


BAD_IMPORTS = [
    pytest.param(["python"], ["ethers"], id="python-row"),
    pytest.param(["javascript", "python"], ["ethers"], id="mixed-languages"),
    pytest.param(["go"], ["ethers"], id="go-row"),
    pytest.param(list(JS_LANGUAGES), [], id="empty-list"),
    pytest.param(list(JS_LANGUAGES), "", id="empty-string"),
    pytest.param(list(JS_LANGUAGES), "ethers", id="string-not-list"),
    pytest.param(list(JS_LANGUAGES), [""], id="empty-name"),
    pytest.param(list(JS_LANGUAGES), ["ethers", ""], id="one-empty-name"),
    pytest.param(list(JS_LANGUAGES), ["@noble/*"], id="wildcard"),
    pytest.param(list(JS_LANGUAGES), ["*"], id="bare-wildcard"),
    pytest.param(list(JS_LANGUAGES), ["eth'ers"], id="single-quote"),
    pytest.param(list(JS_LANGUAGES), ['eth"ers'], id="double-quote"),
    pytest.param(list(JS_LANGUAGES), ["Ethers"], id="upper-case"),
    pytest.param(list(JS_LANGUAGES), ["@noble/"], id="scope-without-name"),
    pytest.param(list(JS_LANGUAGES), [1], id="not-a-string"),
    pytest.param(list(JS_LANGUAGES), None, id="null"),
]


@pytest.mark.parametrize(("languages", "imports"), BAD_IMPORTS)
def test_a_malformed_imports_key_is_refused_at_load(languages: list[str], imports: Any) -> None:
    with pytest.raises(detect.PatternError):
        detect._row({**ETHERS_ROW, "languages": languages, "imports": imports})


# --------------------------------------------------------------------------- the reader

READ = [
    pytest.param("import { Wallet } from 'ethers';\n", {"ethers"}, id="single-line"),
    pytest.param("import {\n  Wallet,\n  JsonRpcProvider,\n} from \"ethers\";\n", {"ethers"},
                 id="multi-line-named"),
    pytest.param("import elliptic from 'elliptic';\n", {"elliptic"}, id="default"),
    pytest.param("import * as secp from '@noble/secp256k1';\n", {"@noble/secp256k1"},
                 id="namespace"),
    pytest.param("export { verifyMessage } from 'viem';\n", {"viem"}, id="export-from"),
    pytest.param("export * from \"siwe\";\n", {"siwe"}, id="export-star"),
    pytest.param("import type { Hex } from 'viem';\n", {"viem"}, id="import-type"),
    pytest.param("import ethers = require('ethers');\n", {"ethers"}, id="import-equals-require"),
    pytest.param("let ethers;\ntry {\n  ({ ethers } = require(\"ethers\"));\n} catch (e) {\n"
                 "  ethers = null;\n}\n", {"ethers"}, id="require-in-try"),
    pytest.param("const { Wallet } = await import('ethers');\n", {"ethers"}, id="dynamic-import"),
    pytest.param("const s = require( 'secp256k1' );\n", {"secp256k1"}, id="require-spaced"),
    pytest.param("import 'siwe';\n", {"siwe"}, id="side-effect"),
    pytest.param("import { privateKeyToAccount } from 'viem/accounts';\n", {"viem"},
                 id="subpath"),
    pytest.param("import { secp256k1 } from '@noble/curves/secp256k1';\n", {"@noble/curves"},
                 id="scoped-subpath"),
    pytest.param("import { secp256k1 } from '@noble/curves/secp256k1.js';\n", {"@noble/curves"},
                 id="scoped-subpath-file"),
    pytest.param("import { Keyring } from '@polkadot/keyring';\n", {"@polkadot/keyring"},
                 id="scoped"),
    pytest.param("const { TSMClient } = require('@sepior/tsmsdkv2');\n", {"@sepior/tsmsdkv2"},
                 id="scoped-require"),
    pytest.param("import { Wallet } from 'ethers';\nimport { toHex } from 'viem';\n"
                 "const { Keyring } = require('@polkadot/api');\nimport x from './x';\n",
                 {"ethers", "viem", "@polkadot/api"}, id="several"),
    pytest.param("import { a } from 'ethers';\nimport { b } from 'ethers/lib/utils';\n",
                 {"ethers"}, id="same-package-twice"),
    pytest.param("import { Wallet } from 'ethers-extra';\n", {"ethers-extra"},
                 id="longer-name"),
    pytest.param("import { signer } from './chain';\n", set(), id="relative"),
    pytest.param("import { signer } from '../ethers';\n", set(), id="relative-parent"),
    pytest.param("jest.mock(\"ethers\");\n", set(), id="jest-mock"),
    pytest.param("const real = jest.requireActual(\"ethers\");\n", set(),
                 id="jest-require-actual"),
    pytest.param("const w = new Wallet(key);\n", set(), id="no-import"),
    pytest.param("", set(), id="empty"),
]


@pytest.mark.parametrize(("text", "names"), READ)
def test_imported_reads_the_package_name_of_each_specifier(text: str, names: set[str]) -> None:
    found = detect.imported(text)
    assert isinstance(found, frozenset)
    assert found == names


# --------------------------------------------------------------------------- the gate

ROW = ETHERS_ROW["id"]
GATE = [
    # (text, the gated row's hits)
    pytest.param("const w = MakeKey(k);\n", [], id="no-import"),
    pytest.param("import { Wallet } from 'ethers';\nconst w = MakeKey(k);\n", [(ROW, 2)],
                 id="import"),
    pytest.param("import {\n  Wallet,\n} from 'ethers';\nconst a = MakeKey(k);\n"
                 "const b = MakeKey(j);\n", [(ROW, 4), (ROW, 5)], id="multi-line-import"),
    pytest.param("let ethers;\ntry {\n  ({ ethers } = require(\"ethers\"));\n} catch (e) {}\n"
                 "const w = MakeKey(k);\n", [(ROW, 5)], id="require-in-try"),
    pytest.param("// import { Wallet } from 'ethers';\nconst w = MakeKey(k);\n", [(ROW, 2)],
                 id="import-in-comment-limit"),
    pytest.param("const doc = \"import { Wallet } from 'ethers'\";\nconst w = MakeKey(k);\n",
                 [(ROW, 2)], id="import-in-string-limit"),
    pytest.param("import { signer } from './chain';\nconst w = MakeKey(k);\n", [],
                 id="wrapper-module-limit"),
    pytest.param("import { signer } from './ethers';\nconst w = MakeKey(k);\n", [],
                 id="relative-named-like-package"),
    pytest.param("import { Wallet } from 'ethers-extra';\nconst w = MakeKey(k);\n", [],
                 id="longer-name"),
    pytest.param("jest.mock(\"ethers\");\nconst w = MakeKey(k);\n", [], id="jest-mock"),
    pytest.param("// signs with ethers\nconst w = MakeKey(k);\n", [], id="name-in-prose"),
]


@pytest.mark.parametrize("language", JS_LANGUAGES)
@pytest.mark.parametrize(("text", "expected"), GATE)
def test_a_gated_row_counts_only_where_its_package_is_imported(
    install: Callable[..., None], language: str, text: str, expected: list[tuple[str, int]],
) -> None:
    install(ETHERS_ROW)
    assert row_hits(text, language) == expected


@pytest.mark.parametrize("text", [pytest.param(p.values[0], id=p.id) for p in GATE])
def test_a_row_without_imports_is_unchanged(
    install: Callable[..., None], reader_calls: list[str], text: str,
) -> None:
    """Guard: the same texts through an ungated row: every call is a hit, the reader idle."""
    install(UNGATED_ROW)
    line = next(n for n, code in enumerate(text.splitlines(), 1) if "MakeKey(" in code)
    assert row_hits(text, JS)[0] == (UNGATED_ROW["id"], line)
    assert reader_calls == []


def test_gated_and_ungated_rows_side_by_side(install: Callable[..., None]) -> None:
    """Without the import only the ungated row counts; with it, both do."""
    install(ETHERS_ROW, UNGATED_ROW)
    body = "const w = MakeKey(k);\n"
    assert row_hits(body, JS) == [(UNGATED_ROW["id"], 1)]
    assert row_hits("import { Wallet } from 'ethers';\n" + body, JS) == [
        (ETHERS_ROW["id"], 2), (UNGATED_ROW["id"], 2)]


@pytest.mark.parametrize(("spec", "expected"), [
    pytest.param("@polkadot/keyring", [(POLKADOT_ROW["id"], 2)], id="first-name"),
    pytest.param("@polkadot/api", [(POLKADOT_ROW["id"], 2)], id="second-name"),
    pytest.param("@polkadot/util", [], id="other-package-of-the-scope"),
])
def test_any_one_of_the_row_names_opens_the_gate(
    install: Callable[..., None], spec: str, expected: list[tuple[str, int]],
) -> None:
    install(POLKADOT_ROW)
    text = f"import {{ Keyring }} from '{spec}';\nconst ring = new Keyring({{ type: 'ecdsa' }});\n"
    assert row_hits(text, "typescript") == expected


# --------------------------------------------------------------------------- read once


def test_the_reader_runs_once_for_a_file_with_two_gated_rows(
    install: Callable[..., None], reader_calls: list[str],
) -> None:
    install(ETHERS_ROW, VIEM_ROW)
    text = ("import { Wallet } from 'ethers';\nimport { toHex } from 'viem';\n"
            "const w = MakeKey(k);\nconst s = SignIt(m);\n")
    assert row_hits(text, JS) == [(ETHERS_ROW["id"], 3), (VIEM_ROW["id"], 4)]
    assert len(reader_calls) == 1


def test_one_import_opens_only_its_own_rows(
    install: Callable[..., None], reader_calls: list[str],
) -> None:
    """Both rows pass (a) and (b) (`viem` is named in prose); only `ethers` is imported."""
    install(ETHERS_ROW, VIEM_ROW)
    text = ("import { Wallet } from 'ethers';\n// not viem here\n"
            "const w = MakeKey(k);\nconst s = SignIt(m);\n")
    assert row_hits(text, JS) == [(ETHERS_ROW["id"], 3)]
    assert len(reader_calls) == 1


IDLE = [
    pytest.param("import { Wallet } from 'ethers';\nconst w = other(k);\n", id="no-anchor"),
    pytest.param("import { Wallet } from 'web3';\nconst w = MakeKey(k);\n", id="no-name"),
    pytest.param("const w = plain(k);\n", id="neither"),
]


@pytest.mark.parametrize("text", IDLE)
def test_the_reader_is_not_run_unless_a_gated_row_passes_its_cheap_checks(
    install: Callable[..., None], reader_calls: list[str], text: str,
) -> None:
    install(ETHERS_ROW)
    assert row_hits(text, JS) == []
    assert reader_calls == []


# --------------------------------------------------------------------------- guards (D26)


def test_the_reader_pattern_has_bounded_quantifiers_only() -> None:
    pattern = detect.IMPORT_PATTERN
    assert isinstance(pattern, re.Pattern)
    assert list(detect.problems(sre_parse.parse(pattern.pattern, pattern.flags))) == []


# The same gate as the table patterns (test_detection_code.py): one child process with a hard
# timeout, 512 KB on one line per input, a 4 KB warm-up, best of 3, the shared budget.
SEARCH_BUDGET_MS = budget(10.0)
HOSTILE = {
    "from_quote": "from '",
    "from_unclosed": "from '" + "a" * 300,
    "from_newline": "from 'x\n",
    "require_paren": "require(",
    "spaces": " ",
    "tabs": "\t",
    "parens": "(",
    "letters": "a",
}

_CHILD = r"""
import json, re, sys, time
pattern, flags, units, out = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]), sys.argv[4]
pat = re.compile(pattern, flags)
size = 512 * 1024
with open(out, "w", encoding="utf-8") as fh:
    for name, unit in units.items():
        subject = (unit * (size // len(unit) + 1))[:size]
        fh.write(json.dumps({"input": name, "status": "start"}) + "\n")
        fh.flush()
        sum(1 for _ in pat.finditer(subject[:4096]))
        best = None
        for _ in range(3):
            t = time.perf_counter()
            sum(1 for _ in pat.finditer(subject))
            d = (time.perf_counter() - t) * 1000.0
            best = d if best is None else min(best, d)
        fh.write(json.dumps({"input": name, "ms": best}) + "\n")
        fh.flush()
"""


def test_the_reader_pattern_reads_hostile_input_within_the_budget(neutral_dir: Path) -> None:
    pattern = detect.IMPORT_PATTERN
    out = neutral_dir / "import_redos.jsonl"
    args = [sys.executable, "-I", "-c", _CHILD, pattern.pattern, str(pattern.flags),
            json.dumps(HOSTILE), str(out)]
    timeout = 30.0 + 2.0 * len(HOSTILE) * 4 * SEARCH_BUDGET_MS / 1000.0
    timed_out = False
    try:
        subprocess.run(args, check=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    done = {r["input"]: r["ms"] for r in records if "ms" in r}
    hung = [r["input"] for r in records if r.get("status") == "start" and r["input"] not in done]
    assert not timed_out and not hung, f"pathological reader pattern: {hung}"
    assert set(done) == set(HOSTILE)
    slow = {name: round(ms, 2) for name, ms in done.items() if ms >= SEARCH_BUDGET_MS}
    assert not slow, f"over {SEARCH_BUDGET_MS:.1f} ms per 512 KB read: {slow}"
