"""0108 S3: the parity key of a finding (design §4.7; test support).

``shared.testing.parity.parity_keys(findings, root)`` gives one
``(check_id, rel_path, line_start, severity, likely_fp)`` tuple per row, the
path made relative to ``root``. The parity tests and the G4 gate compare
``vulture check`` with the server path through it. This test runs no engine,
so it still runs after a fast rollback and keeps ``parity.py`` covered.

Green at RED (guard): the helper is test support, written whole in the stub
commit.
"""

from __future__ import annotations

from pathlib import Path

from shared.testing.parity import parity_keys

ROOT = Path("/work/repo")


def _row(**extra: object) -> dict:
    row: dict = {
        "check_id": "cwe.injection.command",
        "file_path": str(ROOT / "app" / "run.py"),
        "line_start": 5,
        "severity": "critical",
        "validation_status": "high_confidence",
        "title": "Command injection",
    }
    row.update(extra)
    return row


def test_one_key_per_row_with_a_root_relative_path() -> None:
    assert parity_keys([_row()], ROOT) == {
        ("cwe.injection.command", "app/run.py", 5, "critical", False)
    }


def test_a_relative_path_is_kept() -> None:
    (key,) = parity_keys([_row(file_path="app/run.py")], ROOT)
    assert key[1] == "app/run.py"


def test_a_path_outside_the_root_is_kept_as_given() -> None:
    (key,) = parity_keys([_row(file_path="/elsewhere/x.py")], ROOT)
    assert key[1] == "/elsewhere/x.py"


def test_an_empty_or_missing_path_stays_empty() -> None:
    missing = _row()
    del missing["file_path"]
    keys = parity_keys([_row(file_path=""), _row(file_path=None), missing], ROOT)
    assert {key[1] for key in keys} == {""}


def test_likely_fp_is_the_only_status_that_counts() -> None:
    keys = parity_keys(
        [_row(validation_status="likely_fp"), _row(validation_status="suspicious"), _row()],
        ROOT,
    )
    assert {key[4] for key in keys} == {True, False}
    assert len(keys) == 2


def test_rows_differing_outside_the_key_give_one_key() -> None:
    keys = parity_keys(
        [_row(title="one", id="a" * 32), _row(title="two", id="b" * 32, line_end=9)], ROOT
    )
    assert len(keys) == 1


def test_each_key_field_separates_rows() -> None:
    rows = [
        _row(),
        _row(check_id="cwe.crypto.weak_hash"),
        _row(file_path=str(ROOT / "other.py")),
        _row(line_start=6),
        _row(severity="high"),
        _row(validation_status="likely_fp"),
    ]
    assert len(parity_keys(rows, ROOT)) == len(rows)


def test_no_rows_no_keys() -> None:
    assert parity_keys([], ROOT) == set()
