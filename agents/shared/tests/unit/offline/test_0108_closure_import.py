"""0108 S2 closure at import level (design §4.6, P6).

A ``python -I`` child with ``sys.path`` = shared, cwe, xss imports one skill
package and reports ``sys.modules``. Importing ``cwe_agent.skills`` or
``xss_agent.skills`` must load none of the server stack: the skill modules build
their SDK tools lazily, so an offline check never pays for the Agents SDK.
Each package is imported in its own child, so neither hides the other.

The real launch of ``check --types <type>`` is S3's (cwe) and S4's (xss).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.unit.offline._support import AGENTS_DIR, SHARED_DIR, child_env

FORBIDDEN = frozenset({"agents", "openai", "mcp", "starlette", "fastapi", "litellm"})
CWE_DIR = AGENTS_DIR / "cwe"
XSS_DIR = AGENTS_DIR / "xss"
DIRS = [str(SHARED_DIR), str(CWE_DIR), str(XSS_DIR)]

_CHILD = """\
import importlib, json, sys
sys.path[:0] = json.loads(sys.argv[1])
package = importlib.import_module(sys.argv[2])
print(json.dumps({
    "file": package.__file__,
    "skills": sorted(package.SKILL_MAP),
    "modules": sorted({name.split(".")[0] for name in sys.modules}),
}))
"""


def _import_in_child(package: str, cwd: Path) -> dict:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, json.dumps(DIRS), package],
        cwd=str(cwd),
        env=child_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@pytest.mark.parametrize(
    ("package", "home", "skills"),
    [("cwe_agent.skills", CWE_DIR, 25), ("xss_agent.skills", XSS_DIR, 5)],
)
def test_importing_a_skill_package_loads_no_server_stack(
    package: str, home: Path, skills: int, neutral_dir: Path
) -> None:
    report = _import_in_child(package, neutral_dir)
    assert Path(report["file"]).resolve().is_relative_to(home.resolve())
    assert len(report["skills"]) == skills
    loaded = sorted(FORBIDDEN & set(report["modules"]))
    assert loaded == [], f"{package} loaded {loaded}"
