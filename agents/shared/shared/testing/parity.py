"""The parity key of a finding (design §4.7).

The parity tests and the G4 gate (``check_0108_helper.py parity``) compare
``vulture check`` with the server path through this one function, so the gate
and the tests compare the same keys.
"""

from __future__ import annotations

from pathlib import Path

from shared.offline.selection import root_relative


def _path(raw: object, root: Path) -> str:
    """``raw`` relative to ``root`` when it is under it; an empty or missing
    path stays empty."""
    return root_relative(raw, root) if raw else ""


def parity_keys(findings: list[dict], root: Path) -> set[tuple]:
    """One ``(check_id, rel_path, line_start, severity, likely_fp)`` key per row."""
    return {
        (
            row.get("check_id"),
            _path(row.get("file_path"), root),
            row.get("line_start"),
            row.get("severity"),
            row.get("validation_status") == "likely_fp",
        )
        for row in findings
    }
