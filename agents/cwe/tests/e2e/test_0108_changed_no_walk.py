"""0108 S3 E2E: a ``--changed`` cwe run walks no tree (design §4.3, P20).

A temp git repository holds three Python files; one, staged, holds a high
finding and no CWE-639/566/862/863 row (such a row would make finalize build
the route model, the one walk a changed-files run may make). ``vulture check
--types cwe --changed`` runs in process with a spy on
``file_scanner._walk_tree``, which every walk goes through: no call has the
scan root as its root, and the report holds the staged file's finding.

Calls ``requires_engine("cwe")``: it skips only after a fast rollback.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from shared.testing.offline_engines import requires_engine
from tests._neutral import neutral_dir

TLS_OFF = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"
CLEAN = "def add(a, b):\n    return a + b\n"
ROUTE_MODEL_CWES = {"CWE-639", "CWE-566", "CWE-862", "CWE-863"}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Documented defaults, and no git config of the developer's."""
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"):
        monkeypatch.delenv(name, raising=False)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, timeout=60)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def repo(request: pytest.FixtureRequest) -> Path:
    root = neutral_dir(request) / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.name", "Vulture Test")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    _write(root, "app/a.py", CLEAN)
    _write(root, "app/b.py", CLEAN)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    _write(root, "app/tls.py", TLS_OFF)
    _git(root, "add", "app/tls.py")
    return root


def test_a_changed_run_makes_no_walk_of_the_root(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    requires_engine("cwe")
    from shared.offline.check import main
    from shared.tools import file_scanner

    real = file_scanner._walk_tree
    walked: list[Path] = []

    def spy(root: Path, *args: Any, **kwargs: Any) -> Any:
        walked.append(Path(root))
        return real(root, *args, **kwargs)

    monkeypatch.setattr(file_scanner, "_walk_tree", spy)
    capsys.readouterr()
    try:
        code = main(["--types", "cwe", "--changed", "--root", str(repo)])
    finally:
        file_scanner.clear_caches()
    out, err = capsys.readouterr()
    text = f"exit {code}\nstderr:\n{err}"
    report = json.loads(out) if out.strip().startswith("{") else None
    assert report is not None, text
    assert [(e["type"], e["errors"]) for e in report["engines"]] == [("cwe", [])], text
    rows = report["findings"]
    assert {r["file_path"] for r in rows} == {"app/tls.py"}, rows
    assert "high" in {r["severity"] for r in rows}, rows
    assert not [r for r in rows if r.get("category") in ROUTE_MODEL_CWES], (
        "a route-model row makes finalize walk once: the fixture no longer tests the walk"
    )
    assert [w for w in walked if w == repo] == [], f"walks of the scan root: {len(walked)}"
