"""0108 S2 closure at import level (design §4.6, P6).

A ``python -I`` child with ``sys.path`` = shared, cwe, xss imports one skill
package and reports ``sys.modules``. Importing ``cwe_agent.skills`` or
``xss_agent.skills`` must load none of the server stack: the skill modules build
their SDK tools lazily, so an offline check never pays for the Agents SDK.
Each package is imported in its own child, so neither hides the other.

The real launch of ``check --types <type>`` is S3's (cwe) and S4's (xss).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.isolated_child import AGENTS_DIR, agent_dirs, run_isolated

_CHILD = """\
import importlib
package = importlib.import_module(sys.argv[2])
print(json.dumps({
    "file": package.__file__,
    "skills": len(package.SKILL_MAP),
    "loaded": server_stack_loaded(),
}))
"""


@pytest.mark.parametrize(
    ("package", "home", "skills"),
    [("cwe_agent.skills", AGENTS_DIR / "cwe", 25), ("xss_agent.skills", AGENTS_DIR / "xss", 5)],
)
def test_importing_a_skill_package_loads_no_server_stack(
    package: str, home: Path, skills: int, neutral_dir: Path
) -> None:
    report = run_isolated(_CHILD, agent_dirs("shared", "cwe", "xss"), [package], neutral_dir)
    assert Path(report["file"]).resolve().is_relative_to(home.resolve())
    assert report["skills"] == skills
    assert report["loaded"] == [], f"{package} loaded {report['loaded']}"
