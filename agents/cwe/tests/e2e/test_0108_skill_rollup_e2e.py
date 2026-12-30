"""0108 archive review: ``vulture check --types cwe`` keeps a skill's summary row.

A file with many unprotected routes gets ONE CWE-862 row from the
access-control skill, marked ``is_rollup`` because it stands for every route.
The check left out every ``is_rollup`` row, so this finding vanished from the
check while the server kept it (juice-shop ``server.ts:215``). The check and
the server path must agree on it, and it must block at its severity.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine
from tests._neutral import neutral_dir

ROUTES = "".join(f"app.get('/api/Thing{i}', handler{i}())\n" for i in range(12))
AUTHZ = "cwe.access_control.missing_authz"


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def root(request: pytest.FixtureRequest) -> Path:
    tree = neutral_dir(request) / "repo"
    (tree / "app").mkdir(parents=True)
    (tree / "app" / "routes.ts").write_text(ROUTES, encoding="utf-8")
    return tree


def _check(capsys: pytest.CaptureFixture, root: Path) -> tuple[int, dict]:
    from shared.offline.check import main
    from shared.tools.file_scanner import clear_caches

    capsys.readouterr()
    try:
        code = main(["--types", "cwe", "--root", str(root), "--exit-on", "high"])
    finally:
        clear_caches()
    return code, json.loads(capsys.readouterr().out)


def _summary_rows(rows: list[dict]) -> list[tuple]:
    return [(r["line_start"], r["line_end"], r.get("is_rollup")) for r in rows
            if r.get("check_id") == AUTHZ]


def test_the_check_reports_the_route_table_row_like_the_server(
    capsys: pytest.CaptureFixture, root: Path
) -> None:
    requires_engine("cwe")
    from cwe_agent.config import ALL_CATEGORIES
    from cwe_agent.skills import SKILL_MAP
    from shared.testing.server_path import server_rows

    code, report = _check(capsys, root)
    server = server_rows(str(root), SKILL_MAP, ALL_CATEGORIES, "run-0108-skill-rollup")
    assert _summary_rows(report["findings"]) == [(1, 12, True)]
    assert _summary_rows(server) == [(1, 12, True)]
    assert code == 1, "a high CWE-862 row blocks at the cwe gate"
    assert report["verdict"] == "blocked"
