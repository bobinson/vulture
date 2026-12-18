"""0108 S7: the causes a refused ``--write-baseline`` names (design §4.9, P24).

A refusal names each cause with its remedy. A ``not_scanned`` entry whose
reason has no remedy in the baseline sense (cbom's ``parse_error``, say) did
not make the engine incomplete, so it is not named as a cause: the engine's
error is. Written by the GREEN step for a branch the frozen S7 tests do not
reach.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.baseline_runs import CODE, engine, new_lines, row, run
from tests.unit.offline._support import write


def test_an_entry_with_no_remedy_is_not_named_as_a_cause(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path
) -> None:
    root = neutral_dir / "repo"
    write(root, "app/a.py", CODE)
    target = neutral_dir / "base.json"
    engine(
        monkeypatch,
        "partly",
        [row(1)],
        errors=["partly engine failed: boom"],
        not_scanned=[{"path": "app/a.py", "reason": "parse_error"}],
    )
    plain = run(capsys, root, "partly")
    done = run(capsys, root, "partly", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    added = new_lines(plain.err, done.err)
    assert str(target) in added and "boom" in added, added
    assert "parse_error" not in added, added
    assert not target.exists()
