"""0110 §10.5: the SARIF `vulture check` writes is valid SARIF 2.1.0.

The Go renderer's output is pinned as golden files
(backend/pkg/report/testdata/golden/*.sarif, checked byte for byte by
backend/pkg/report/sarif_golden_0110_test.go). Each golden is validated here
against the vendored OASIS schema, so Go needs no JSON-Schema dependency.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft4Validator

REPO = Path(__file__).resolve().parents[4]
SCHEMA = REPO / "agents/cbom/cbom_agent/data/schemas/sarif-2.1.0.schema.json"
GOLDENS = sorted((REPO / "backend/pkg/report/testdata/golden").glob("*.sarif"))


def test_there_are_goldens_to_validate() -> None:
    assert len(GOLDENS) >= 3, f"want the SARIF goldens of every check report, found {GOLDENS}"


@pytest.mark.parametrize("golden", GOLDENS, ids=lambda p: p.name)
def test_sarif_golden_is_valid_sarif_2_1_0(golden: Path) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft4Validator.check_schema(schema)
    doc = json.loads(golden.read_text(encoding="utf-8"))
    errors = sorted(Draft4Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])
    assert doc["version"] == "2.1.0"
    assert doc["runs"], "a SARIF log with no run"
