"""The complexity ratchet (scripts/complexity_gate.py).

The rule is cyclomatic complexity below 5 for product code (tests excluded).
Functions that were at 5 or more when the rule began are listed, with their
complexity, in scripts/complexity_baseline.txt. The gate fails on:

- a function at 5 or more that the list does not name (new code must be < 5);
- a listed function whose complexity went UP;
- a listed function that is now below 5 or gone (the list must shrink with it).

`--update` only removes entries or lowers them; it never adds one.

Run: agents/.venv-dev/bin/python -m pytest scripts/tests/test_complexity_gate.py
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_GATE = Path(__file__).resolve().parents[1] / "complexity_gate.py"
_spec = importlib.util.spec_from_file_location("complexity_gate", _GATE)
gate = importlib.util.module_from_spec(_spec)
sys.modules["complexity_gate"] = gate
_spec.loader.exec_module(gate)


# ── the rule ──────────────────────────────────────────────────────────────


def test_the_limit_is_five():
    assert gate.LIMIT == 5


def test_a_new_function_at_five_fails():
    result = gate.compare({"go:backend/a.go:f": 5}, {})
    assert result.new == ["go:backend/a.go:f"] and not result.ok


def test_a_new_function_below_five_passes():
    result = gate.compare({}, {})
    assert result.ok


def test_a_listed_function_that_grows_fails():
    result = gate.compare({"py:agents/x.py:f": 9}, {"py:agents/x.py:f": 8})
    assert result.grown == [("py:agents/x.py:f", 8, 9)] and not result.ok


def test_a_listed_function_at_or_below_its_entry_passes():
    assert gate.compare({"k": 8}, {"k": 8}).ok
    assert gate.compare({"k": 6}, {"k": 8}).ok


def test_a_listed_function_now_below_five_or_gone_is_stale():
    result = gate.compare({}, {"gone": 7})
    assert result.stale == ["gone"] and not result.ok


def test_update_only_shrinks():
    baseline = {"lower": 9, "same": 6, "fixed": 7, "gone": 5}
    current = {"lower": 7, "same": 6, "brand_new": 12}
    assert gate.shrink(baseline, current) == {"lower": 7, "same": 6}


# ── the baseline file ─────────────────────────────────────────────────────


def test_baseline_round_trips_sorted(tmp_path: Path):
    path = tmp_path / "baseline.txt"
    gate.write_baseline(path, {"b": 6, "a": 12})
    text = path.read_text()
    assert [line for line in text.splitlines() if not line.startswith("#")] == ["12\ta", "6\tb"]
    assert gate.read_baseline(path) == {"a": 12, "b": 6}


def test_a_missing_baseline_reads_as_empty(tmp_path: Path):
    assert gate.read_baseline(tmp_path / "none.txt") == {}


# ── Go: gocyclo's output ──────────────────────────────────────────────────


def test_gocyclo_lines_become_keys_without_line_numbers():
    out = (
        "7 server auditDetailRouter internal/server/server.go:334:1\n"
        "5 handler (*AuditHandler).Create internal/handler/audit_handler.go:94:1\n"
    )
    assert gate.parse_gocyclo(out, "backend") == {
        "go:backend/internal/server/server.go:auditDetailRouter": 7,
        "go:backend/internal/handler/audit_handler.go:(*AuditHandler).Create": 5,
    }


# ── Python: radon over the source tree ────────────────────────────────────


def _branches(n: int) -> str:
    return "".join(f"    if x == {i}:\n        return {i}\n" for i in range(n))


def test_python_functions_methods_and_closures_are_measured(tmp_path: Path):
    pkg = tmp_path / "agents" / "demo"
    pkg.mkdir(parents=True)
    (pkg / "mod.py").write_text(
        "def simple(x):\n    return x\n\n"
        f"def busy(x):\n{_branches(5)}    return -1\n\n"
        f"class C:\n    def method(self, x):\n    {_branches(4).replace(chr(10) + '    ', chr(10) + '        ')}        return -1\n"
    )
    got = gate.python_entries(tmp_path / "agents", "agents")
    assert got["py:agents/demo/mod.py:busy"] == 6
    assert got["py:agents/demo/mod.py:C.method"] == 5
    assert "py:agents/demo/mod.py:simple" not in got


@pytest.mark.parametrize("rel", [
    "demo/tests/unit/test_x.py", "demo/tests/conftest.py", "demo/test_y.py",
    ".venv-dev/lib/site.py", ".venv/lib/site.py", "demo/__pycache__/m.py",
])
def test_tests_and_venvs_are_not_measured(tmp_path: Path, rel: str):
    target = tmp_path / "agents" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"def busy(x):\n{_branches(6)}    return -1\n")
    assert gate.python_entries(tmp_path / "agents", "agents") == {}


def test_two_python_functions_with_one_name_get_distinct_keys(tmp_path: Path):
    pkg = tmp_path / "agents"
    pkg.mkdir()
    body = f"def busy(x):\n{_branches(5)}    return -1\n"
    indented = "    " + body.replace("\n", "\n    ").rstrip() + "\n"
    (pkg / "m.py").write_text("if True:\n" + indented + "else:\n" + indented)
    got = gate.python_entries(pkg, "agents")
    assert set(got) == {"py:agents/m.py:busy", "py:agents/m.py:busy#2"}


# ── the report ────────────────────────────────────────────────────────────


def test_the_report_names_each_failure_and_the_way_out():
    result = gate.compare({"new": 6, "grew": 9}, {"grew": 7, "stale": 8})
    text = gate.report(result)
    assert "new" in text and "grew" in text and "stale" in text
    assert "below 5" in text and "make complexity-update" in text
