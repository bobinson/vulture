"""0108 S7: the Python port of the v2 fingerprint (design §4.9, §4.12).

``fingerprint.v2(finding)`` must equal ``findingid.V2(check_id, title,
file_path, "", category, agent_type, is_rollup)`` over the strings Go decodes
from the ``vulture-check/1`` JSON, so a baseline written on a laptop matches
in CI and matches SARIF's ``vultureFingerprint/v2``. The shared vector file
``backend/pkg/findingid/testdata/v2_vectors.json`` (26 rows, inputs written by
hand, values computed by Go) is reproduced here and by
``findingid/v2_vectors_0108_test.go``.

Each field is first read as Go's decoder gives it: ``None`` or a missing key
is ``""``; a lone surrogate (a file name that is not UTF-8, ``\\udcff``)
becomes U+FFFD and an adjacent high+low pair one character. Then Go's trim
(``unicode.IsSpace``: U+001C-001F kept, U+0085 and U+00A0 trimmed) and Go's
simple lowercase (``İ`` -> ``i``, ``Σ`` -> ``σ``).

Green at RED (guard): ``test_the_vector_file_has_the_rows_the_design_names``
(it reads only the file).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from shared.offline import baseline, fingerprint
from tests.unit.offline._support import AGENTS_DIR

VECTORS = AGENTS_DIR.parent / "backend" / "pkg" / "findingid" / "testdata" / "v2_vectors.json"
SURROGATE_ROW = "lone low surrogate in file_path"


def _vectors() -> list[dict]:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def _named(name: str) -> dict:
    found = [row for row in _vectors() if row["name"] == name]
    assert len(found) == 1, name
    return found[0]


def test_the_vector_file_has_the_rows_the_design_names() -> None:
    """Green at RED (guard)."""
    rows = _vectors()
    assert len(rows) == 26
    assert len({row["name"] for row in rows}) == 26
    nulls = _named("null check_id, title and category")
    assert (nulls["check_id"], nulls["title"], nulls["category"]) == (None, None, None)
    assert _named("rollup parent")["is_rollup"] is True
    assert "\\" in _named("Windows absolute path kept as is")["file_path"]


@pytest.mark.parametrize("name", [row["name"] for row in _vectors()])
def test_every_vector_reproduces(name: str) -> None:
    row = _named(name)
    assert fingerprint.v2(row) == row["v2"]


def test_the_surrogate_row_really_holds_u_dcff() -> None:
    row = _named(SURROGATE_ROW)
    assert row["file_path"] == "a\udcff.py"
    value = fingerprint.v2(row)
    assert value == row["v2"]


def test_a_pair_built_in_code_equals_the_joined_character() -> None:
    base = {"check_id": "cwe.x.y", "title": "t", "category": "CWE-1", "agent_type": "cwe"}
    split = fingerprint.v2({**base, "file_path": "face" + chr(0xD83D) + chr(0xDE00) + ".py"})
    joined = fingerprint.v2({**base, "file_path": "face\U0001f600.py"})
    assert split == joined
    assert split != fingerprint.v2({**base, "file_path": "face\ufffd\ufffd.py"})


def test_missing_keys_read_as_empty() -> None:
    assert fingerprint.v2({}) == _named("every field empty")["v2"]


def test_v2_leaves_the_finding_unchanged() -> None:
    row = _named("U+00A0 is trimmed")
    before = copy.deepcopy(row)
    fingerprint.v2(row)
    assert row == before


def test_baseline_round_trips_a_row_whose_path_is_not_utf8(tmp_path: Path) -> None:
    row = {
        "check_id": "cwe.x.y",
        "title": "t",
        "file_path": "a\udcff.py",
        "category": "CWE-1",
        "agent_type": "cwe",
        "severity": "high",
        "line_start": 7,
    }
    target = tmp_path / "base.json"
    baseline.write(target, [row], "dev")
    lines = baseline.load(target)
    assert lines == {_named(SURROGATE_ROW)["v2"]: [7]}
    current = [dict(row)]
    assert baseline.mark(current, lines, True) == {"matched": 1, "new": 0, "stale": 0}
    assert current[0]["baseline"] is True
