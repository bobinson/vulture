"""0108 archive review: a skill's own summary row is a finding, not a rollup parent.

Two kinds of row carry ``is_rollup: True``. The validate stage's grouping
parent (``provenance: "catalog_rollup"``) only groups member rows that are
listed on their own, so the check leaves it out. A skill may also write one
row for a whole table (the CWE-862 access-control skill does, for a file with
many unprotected routes): that row names its detector in ``provenance`` and
has no member rows, so leaving it out lost the finding. On juice-shop the
check dropped five such rows, one rated high_confidence, that the server keeps.
A row with no provenance stays a parent, as before.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shared.offline.verdict import blocking_findings, is_rollup_parent
from tests.unit.offline._support import FakeEngine, FakeResult, finding, install_engine, write

SKILL_ROLLUP = finding("high", 4, is_rollup=True, provenance="skill", instance_count=12)
PARENT = finding("high", 1, is_rollup=True, provenance="catalog_rollup")


@pytest.mark.parametrize(("row", "parent"), [
    (PARENT, True),
    (finding("high", is_rollup=True), True),
    (finding("high", is_rollup=True, provenance=None), True),
    (SKILL_ROLLUP, False),
    (finding("high", provenance="catalog_rollup"), False),
    (finding("high"), False),
])
def test_only_a_grouping_parent_is_a_rollup_parent(row: dict, parent: bool) -> None:
    assert is_rollup_parent(row) is parent


def test_a_skill_summary_row_blocks_and_a_parent_does_not() -> None:
    assert blocking_findings([PARENT, SKILL_ROLLUP], "high") == [SKILL_ROLLUP]


def test_check_reports_the_skill_summary_row_and_leaves_the_parent_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "app/a.py", "def a():\n    return 1\n")
    install_engine(monkeypatch, "routes", FakeEngine(
        lambda _s: FakeResult([PARENT, SKILL_ROLLUP], {}, {}, [], [])))
    from shared.offline.check import main

    code = main(["--types", "routes", "--root", str(root), "--exit-on", "high"])
    report = json.loads(capsys.readouterr().out)
    assert [(row["line_start"], row["is_rollup"]) for row in report["findings"]] == [(4, True)]
    assert report["engines"][0]["summary"]["findings"] == 1
    assert (report["verdict"], code) == ("blocked", 1)


def test_the_server_path_keeps_the_skill_summary_row() -> None:
    from shared.testing.server_path import result_rows

    event = "event: result\ndata: " + json.dumps({"findings": [PARENT, SKILL_ROLLUP]})
    assert result_rows([event]) == [SKILL_ROLLUP]
