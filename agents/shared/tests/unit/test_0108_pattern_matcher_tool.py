"""0108 S2 (design §4.6, P6): ``shared.tools.pattern_matcher`` without the SDK.

``cwe_agent/skills/_lexical.py`` imports ``pattern_matcher``, so a top-level
``from agents import function_tool`` there loads the Agents SDK into every
offline check. After S2 the module tool ``search_pattern_tool`` is built
lazily, and the factory ``make_search_pattern_tool`` imports ``function_tool``
itself, because the server calls it on every LLM run with a source path.

One ``python -I`` child (``sys.path`` = shared) imports the module, records
``sys.modules``, then calls the factory BEFORE anything else builds a tool (so a
factory that lost its own import fails with ``NameError``), then reads the
module tool twice. Each test reads one part of the child's report.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import shared

SHARED_DIR = Path(shared.__file__).resolve().parents[1]
FORBIDDEN = ["agents", "openai", "mcp", "starlette", "fastapi", "litellm"]

_CHILD = """\
import json, sys
sys.path[:0] = [sys.argv[1]]
forbidden = set(json.loads(sys.argv[3]))
report = {}
from shared.tools import pattern_matcher
report["loaded"] = sorted(forbidden & {name.split(".")[0] for name in sys.modules})
report["doc"] = pattern_matcher.make_search_pattern_tool.__doc__
try:
    built = pattern_matcher.make_search_pattern_tool(sys.argv[2])
except Exception as exc:
    report["factory"] = {"error": type(exc).__name__ + ": " + str(exc)}
else:
    from agents import FunctionTool
    report["factory"] = {"function_tool": isinstance(built, FunctionTool), "name": built.name}
from agents import FunctionTool
import shared.tools
first = pattern_matcher.search_pattern_tool
report["module_tool"] = {
    "function_tool": isinstance(first, FunctionTool),
    "name": first.name,
    "same_on_second_read": first is pattern_matcher.search_pattern_tool,
    "same_as_package": first is shared.tools.search_pattern_tool,
}
print(json.dumps(report))
"""


@pytest.fixture(scope="module")
def child(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("search_root")
    (root / "app.py").write_text("print('hello')\n")
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, str(SHARED_DIR), str(root), json.dumps(FORBIDDEN)],
        cwd=str(root),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_importing_pattern_matcher_loads_no_sdk(child: dict) -> None:
    assert child["loaded"] == [], f"shared.tools.pattern_matcher loaded {child['loaded']}"


def test_the_factory_builds_a_function_tool_on_its_own(child: dict) -> None:
    """green at RED (guard): the factory still builds a confined tool when no
    tool was built before it (it imports ``function_tool`` itself)."""
    assert child["factory"] == {"function_tool": True, "name": "search_pattern_confined"}


def test_the_factory_keeps_its_docstring(child: dict) -> None:
    """green at RED (guard): the factory's import sits after its docstring."""
    assert child["doc"] is not None
    assert child["doc"].startswith("Feature 0057 P1c: a source-root-CONFINED search_pattern tool.")


def test_the_module_tool_is_one_function_tool(child: dict) -> None:
    """green at RED (guard): ``search_pattern_tool`` is built once and is the
    object ``shared.tools`` serves."""
    assert child["module_tool"] == {
        "function_tool": True,
        "name": "search_pattern",
        "same_on_second_read": True,
        "same_as_package": True,
    }
