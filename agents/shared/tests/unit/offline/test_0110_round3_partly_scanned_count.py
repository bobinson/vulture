"""0110 round 3, R6 (D35), GREEN addition to the frozen
`test_0110_round3_partly_scanned.py`: a `long_lines_skipped` entry whose
engine gives no usable count.

`partial` and `lines_skipped` come together or not at all. Without a count
(no detail, an empty one, a word, 0, a non-ASCII digit, more than nine digits)
the entry stays `{path, reason}` and the note keeps
`not scanned: <path> (long_lines_skipped)`, as before R6. The Go renderers
follow the same rule (`backend/pkg/report`).
"""

from __future__ import annotations

import pytest

from tests.unit.offline._support import (
    PLAIN,
    FakeEngine,
    FakeResult,
    install_engine,
    rels,
    run_check,
    write,
)

WIDE = "app/wide.py"


@pytest.fixture
def repo(neutral_dir):
    root = neutral_dir / "repo"
    write(root, WIDE, PLAIN)
    return root


@pytest.mark.parametrize("detail", [{}, {"detail": ""}, {"detail": "many"}, {"detail": "0"},
                                    {"detail": "٣"}, {"detail": "1234567890"}], ids=repr)
def test_no_usable_count_stays_not_scanned(capsys, monkeypatch, repo, detail) -> None:
    entry = {"path": WIDE, "reason": "long_lines_skipped", **detail}
    install_engine(monkeypatch, "cbom", FakeEngine(lambda _s: FakeResult([], {}, {}, [], [entry])))
    run = run_check(["--types", "cbom", "--root", str(repo)], capsys)
    assert run.code == 0, run.text
    rows = run.report["not_scanned"]
    assert rels(rows, repo) == {WIDE}
    assert set(rows[0]) == {"path", "reason"}, rows[0]
    assert f"not scanned: {WIDE} (long_lines_skipped)" in run.err.splitlines(), run.err
    assert "partly scanned" not in run.err, run.err


def test_one_skipped_line_reads_singular(capsys, monkeypatch, repo) -> None:
    entry = {"path": WIDE, "reason": "long_lines_skipped", "detail": "1"}
    install_engine(monkeypatch, "cbom", FakeEngine(lambda _s: FakeResult([], {}, {}, [], [entry])))
    run = run_check(["--types", "cbom", "--root", str(repo)], capsys)
    assert f"partly scanned: {WIDE} (1 long line skipped)" in run.err.splitlines(), run.err
