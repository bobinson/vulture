"""0108 S3 E2E: a pre-commit hook run of ``check --types cwe --changed`` (U9).

The launch Go makes (``tests.unit.offline._support.BOOTSTRAP``, ``sys.path`` =
shared, cwe, cbom) in a temp git repository whose three files each hold a high
finding; one of them is staged:

- ``check --types cwe --changed --exit-on high`` exits 1 and every finding is
  in the staged file;
- with nothing staged: verdict ``no_files``, exit 0.

No timing assertion. The Go ``--changed`` forwarding is frozen 0110 behaviour,
and S9's install matrix runs the real binary. Calls ``requires_engine("cwe")``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine
from tests.support.fake_skills import commit_all, git, init_repo, neutral_root, write
from tests.support.isolated_child import agent_dirs
from tests.unit.offline._support import BOOTSTRAP, child_env

TLS_OFF = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"
ARGS = ["--types", "cwe", "--changed", "--exit-on", "high"]


@pytest.fixture
def repo() -> Iterator[Path]:
    with neutral_root() as base:
        root = init_repo(base / "repo")
        write(root, "app/a.py", TLS_OFF)
        write(root, "app/b.py", TLS_OFF)
        commit_all(root, "base")
        yield root


def _hook(repo: Path) -> tuple[int, dict, str]:
    dirs = agent_dirs("shared", "cwe", "cbom")
    env = {**child_env(), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    proc = subprocess.run(
        [sys.executable, "-I", "-c", BOOTSTRAP, str(len(dirs)), *dirs, *ARGS],
        cwd=str(repo),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    text = f"exit {proc.returncode}\nstderr:\n{proc.stderr}"
    assert proc.stdout.strip().startswith("{"), text
    return proc.returncode, json.loads(proc.stdout), text


def test_a_staged_high_finding_blocks_and_only_the_staged_file_is_reported(repo: Path) -> None:
    requires_engine("cwe")
    write(repo, "app/c.py", TLS_OFF)
    git(repo, "add", "app/c.py")
    code, report, text = _hook(repo)
    assert [(e["type"], e["errors"]) for e in report["engines"]] == [("cwe", [])], text
    assert (code, report["verdict"]) == (1, "blocked"), text
    assert report["findings"], text
    assert {f["file_path"] for f in report["findings"]} == {"app/c.py"}, text


def test_nothing_staged_is_no_files(repo: Path) -> None:
    requires_engine("cwe")
    code, report, text = _hook(repo)
    assert (code, report["verdict"]) == (0, "no_files"), text
    assert [e["type"] for e in report["engines"]] == ["cwe"], text
    assert report["findings"] == []
