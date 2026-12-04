"""0110 §5.14 `shared.offline.verdict` and D5: the leaf helpers that move out of
`cwe_agent/offline.py` (severity list, exit codes, `blocking_findings`).

D5: `cwe_agent/offline.py` is not moved; it IMPORTS these names from
`shared.offline`, so the 0098 tests (which read `offline.blocking_findings`,
`offline.SEVERITIES`, the exit constants) stay valid without edits. The identity
assertions below are what proves the move: equal values alone pass today.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from tests.unit.offline._support import SHARED_DIR

SEVERITIES = ("info", "low", "medium", "high", "critical")


def _verdict():
    from shared.offline import verdict

    return verdict


def test_severity_scale_is_the_0098_scale() -> None:
    assert _verdict().SEVERITIES == SEVERITIES


def test_exit_codes() -> None:
    v = _verdict()
    assert (v.EXIT_PASS, v.EXIT_BLOCKED, v.EXIT_ERROR) == (0, 1, 2)


@pytest.mark.parametrize("name", ["SEVERITIES", "blocking_findings"])
def test_cwe_offline_reexports_the_shared_object(name: str) -> None:
    """D5: CWE imports the moved names; the same object, not a copy."""
    from cwe_agent import offline

    assert getattr(offline, name) is getattr(_verdict(), name)


@pytest.mark.parametrize("name", ["EXIT_PASS", "EXIT_BLOCKED", "EXIT_ERROR"])
def test_cwe_offline_still_exposes_exit_codes(name: str) -> None:
    from cwe_agent import offline

    assert getattr(offline, name) == getattr(_verdict(), name)


def test_blocking_findings_lives_in_shared() -> None:
    from cwe_agent import offline

    assert offline.blocking_findings.__module__ == "shared.offline.verdict"


def _row(severity: str, **extra) -> dict:
    return {"severity": severity, "check_id": "cbom.signature.ecdsa", **extra}


# (gate, finding, blocks?) -- the 0098 gate semantics, now owned by shared.
BLOCKING_CASES = [
    ("high", _row("high"), True),
    ("high", _row("critical"), True),
    ("high", _row("medium"), False),
    ("medium", _row("medium"), True),
    ("medium", _row("low"), False),
    ("info", _row("info"), True),
    ("low", _row("info"), False),
    ("critical", _row("high"), False),
    ("high", _row("HIGH"), True),  # severity compared case-insensitively
    ("info", _row("severe"), False),  # an unknown severity never blocks
    ("info", {"check_id": "x"}, False),  # no severity never blocks
    ("high", _row("high", validation_status="likely_fp"), False),
    ("high", _row("high", is_rollup=True), False),
    ("high", _row("high", validation_status="confirmed"), True),
]


@pytest.mark.parametrize(("gate", "row", "blocks"), BLOCKING_CASES)
def test_blocking_findings(gate: str, row: dict, blocks: bool) -> None:
    assert _verdict().blocking_findings([row], gate) == ([row] if blocks else [])


def test_blocking_findings_keeps_order_and_filters() -> None:
    rows = [_row("low"), _row("high"), _row("medium"), _row("critical")]
    assert _verdict().blocking_findings(rows, "medium") == [rows[1], rows[2], rows[3]]


def test_blocking_findings_empty() -> None:
    assert _verdict().blocking_findings([], "info") == []


@pytest.mark.parametrize("module", [
    "shared.offline.verdict",
    "shared.offline.engines",
    "shared.offline.check",
])
def test_shared_offline_imports_no_agent(module: str) -> None:
    """§5.14: `shared.offline` imports nothing from any agent at import time;
    engines load with importlib only when their type is selected."""
    probe = (
        f"import sys, json; sys.path.insert(0, {str(SHARED_DIR)!r}); import {module}; "
        "print(json.dumps(sorted(m for m in sys.modules "
        "if m.split('.')[0].endswith('_agent'))))"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip().splitlines()[-1]) == []
