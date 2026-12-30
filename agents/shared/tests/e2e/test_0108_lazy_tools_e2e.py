"""0108 S2 E2E (design §4.6, P6): skills run without the SDK, the server keeps its tools.

Business rule: an offline check imports the cwe and xss skill packages and runs
their skills without ever loading the Agents SDK or the server stack; the
server, which reads ``SKILL_TOOLS`` and ``ALL_TOOLS``, still gets the very same
tool objects as before. One mechanism serves both: ``lazy_tools`` in each skill
module and ``lazy_exports`` in each package (``cwe_agent.skills``,
``xss_agent.skills``, ``shared.tools``).

- A ``python -I`` child (``sys.path`` = shared, cwe, xss) runs one cwe and one
  xss skill on a small repo, reports the server modules it loaded, then reads
  both ``SKILL_TOOLS`` as the server does.
- In process: the server agents hold the packages' tools; ``shared.tools``
  serves its tools and functions and nothing else; a new agent package written the cwe way,
  with and without a list name, serves its tools through the real SDK.
"""

from __future__ import annotations

import importlib
import sys
import types
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from agents import FunctionTool

from tests.support.isolated_child import agent_dirs, run_isolated

_CHILD = """\
root = sys.argv[2]
import cwe_agent.skills, xss_agent.skills
cwe = cwe_agent.skills.SKILL_MAP["injection"](root)
xss = xss_agent.skills.SKILL_MAP["reflected_xss"](root)
offline = {
    "loaded": server_stack_loaded(),
    "cwe_categories": sorted({f["category"] for f in cwe["findings"]}),
    "xss_findings": len(xss["findings"]),
}
from agents import FunctionTool
server = {}
for name, package in (("cwe", cwe_agent.skills), ("xss", xss_agent.skills)):
    tools = package.SKILL_TOOLS
    server[name] = {
        "count": len(tools),
        "function_tools": all(isinstance(tool, FunctionTool) for tool in tools),
        "names": [tool.name for tool in tools],
        "served_by_name": all(getattr(package, tool.name + "_tool") is tool for tool in tools),
    }
print(json.dumps({"offline": offline, "server": server}))
"""


@pytest.fixture(scope="module")
def child(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("repo")
    # Scan targets only: written to disk for the skills to find, never run.
    (root / "cmd.py").write_text("import os\ndef run(cmd):\n    os.system(cmd)\n")
    (root / "views.py").write_text("def view():\n    return mark_safe(data)\n")
    return run_isolated(_CHILD, agent_dirs("shared", "cwe", "xss"), [str(root)], root)


class TestOfflineProcess:
    def test_skills_run_without_loading_the_server_stack(self, child: dict) -> None:
        offline = child["offline"]
        assert offline["loaded"] == [], f"running cwe and xss skills loaded {offline['loaded']}"

    def test_the_skills_still_find_what_they_found(self, child: dict) -> None:
        """green at RED (guard): the skills themselves are unchanged."""
        assert "CWE-78" in child["offline"]["cwe_categories"]
        assert child["offline"]["xss_findings"] >= 1

    def test_the_server_reads_every_skill_tool_afterwards(self, child: dict) -> None:
        """green at RED (guard): read after the skills ran, ``SKILL_TOOLS``
        holds every tool, each a ``FunctionTool`` and the one the package
        serves under its own name."""
        cwe, xss = child["server"]["cwe"], child["server"]["xss"]
        assert (cwe["count"], cwe["function_tools"], cwe["served_by_name"]) == (25, True, True)
        assert (xss["count"], xss["function_tools"], xss["served_by_name"]) == (5, True, True)
        assert (
            cwe["names"][0] == "check_injection" and cwe["names"][-1] == "check_workspace_autorun"
        )
        assert xss["names"] == [
            "check_reflected_xss",
            "check_stored_xss",
            "check_dom_xss",
            "check_template_injection",
            "check_header_injection",
        ]


class TestServerTools:
    @pytest.mark.parametrize(("agent", "count"), [("cwe_agent", 25), ("xss_agent", 5)])
    def test_the_server_agent_holds_the_packages_tools(self, agent: str, count: int) -> None:
        """green at RED (guard): ``agent.py`` reads ``SKILL_TOOLS`` from its
        skills package and gets the same list of the same objects."""
        skills = __import__(f"{agent}.skills", fromlist=["SKILL_TOOLS"])
        server = __import__(f"{agent}.agent", fromlist=["SKILL_TOOLS"])
        assert server.SKILL_TOOLS is skills.SKILL_TOOLS
        assert len(skills.SKILL_TOOLS) == count
        for tool in skills.SKILL_TOOLS:
            assert isinstance(tool, FunctionTool)
            assert getattr(skills, tool.name + "_tool") is tool

    def test_the_shared_tool_package_serves_its_tools(self) -> None:
        """green at RED (guard): ``ALL_TOOLS`` keeps its six tools in order,
        each the object its home module and the package serve."""
        import shared.tools

        names = [tool.name for tool in shared.tools.ALL_TOOLS]
        assert names == [
            "read_file",
            "list_files",
            "search_pattern",
            "parse_ast",
            "check_dependencies",
            "git_log",
        ]
        for tool in shared.tools.ALL_TOOLS:
            assert getattr(shared.tools, tool.name + "_tool") is tool
        assert {"ALL_TOOLS", *(name + "_tool" for name in names)} <= set(dir(shared.tools))

    def test_the_shared_tool_package_serves_its_functions(self) -> None:
        """green at RED (guard): ``shared.tools`` also serves the six plain
        functions behind its tools, each the object its home module holds, and
        ``from shared.tools import *`` names all twelve and ``ALL_TOOLS``."""
        import shared.tools

        homes = {
            "read_file": "file_reader",
            "list_files": "file_lister",
            "search_pattern": "pattern_matcher",
            "parse_ast": "ast_parser",
            "check_dependencies": "dependency_checker",
            "git_log": "git_history",
        }
        for name, home in homes.items():
            module = importlib.import_module(f"shared.tools.{home}")
            assert getattr(shared.tools, name) is getattr(module, name)
        exported = {"ALL_TOOLS", *homes, *(name + "_tool" for name in homes)}
        assert set(shared.tools.__all__) == exported
        assert exported <= set(dir(shared.tools))

    def test_the_shared_tool_package_serves_nothing_else(self) -> None:
        """green at RED (guard): an unknown name is an ``AttributeError``, and
        a scanner submodule still imports through the package."""
        import shared.tools

        with pytest.raises(AttributeError, match="no_such_tool"):
            shared.tools.no_such_tool
        namespace: dict[str, object] = {}
        exec("from shared.tools import file_scanner", namespace)
        assert callable(namespace["file_scanner"].scan_code_files)  # type: ignore[attr-defined]

    def test_a_skill_module_serves_only_its_own_tool(self) -> None:
        """green at RED (guard)."""
        from cwe_agent.skills import injection_check

        assert isinstance(injection_check.check_injection_tool, FunctionTool)
        with pytest.raises(AttributeError, match="no_such_tool"):
            injection_check.no_such_tool


# ─── A new agent package, written the way cwe and xss are after S2 ──────────

_SKILL = """\
from shared.lazy_exports import lazy_tools


def {fn}(source_path: str) -> dict:
    \"\"\"Check {fn}.

    Args:
        source_path: Path to source directory.
    \"\"\"
    return {{"findings": [], "path": source_path}}


__getattr__ = lazy_tools(globals(), {{"{fn}_tool": "{fn}"}})
"""

_PACKAGE = """\
from shared.lazy_exports import lazy_exports

from .alpha_check import check_alpha
from .beta_check import check_beta

SKILL_MAP = {{"alpha": check_alpha, "beta": check_beta}}

__getattr__, __dir__ = lazy_exports(
    globals(),
    {{"check_alpha_tool": "alpha_check", "check_beta_tool": "beta_check"}},
    {lists}
)
"""


@pytest.fixture
def new_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[bool], types.ModuleType]]:
    """Write ``<unique>_agent/skills`` with two skill modules; with
    ``lists=True`` the package also serves ``SKILL_TOOLS``."""
    monkeypatch.syspath_prepend(str(tmp_path))
    names: list[str] = []

    def make(lists: bool) -> types.ModuleType:
        name = f"new{uuid.uuid4().hex}_agent"
        names.append(name)
        skills = tmp_path / name / "skills"
        skills.mkdir(parents=True)
        (tmp_path / name / "__init__.py").write_text("")
        list_arg = '{"SKILL_TOOLS": ("check_alpha_tool", "check_beta_tool")},' if lists else ""
        (skills / "__init__.py").write_text(_PACKAGE.format(lists=list_arg))
        (skills / "alpha_check.py").write_text(_SKILL.format(fn="check_alpha"))
        (skills / "beta_check.py").write_text(_SKILL.format(fn="check_beta"))
        return __import__(f"{name}.skills", fromlist=["SKILL_MAP"])

    yield make
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


class TestNewAgentPackage:
    def test_skills_run_before_any_tool_is_built(
        self, new_agent: Callable[[bool], types.ModuleType]
    ) -> None:
        skills = new_agent(True)
        assert skills.SKILL_MAP["alpha"]("repo") == {"findings": [], "path": "repo"}
        assert "check_alpha_tool" not in vars(sys.modules[skills.__name__ + ".alpha_check"])

    def test_the_list_serves_real_tools_built_once(
        self, new_agent: Callable[[bool], types.ModuleType]
    ) -> None:
        skills = new_agent(True)
        beta = skills.check_beta_tool  # one tool read before the list
        tools = skills.SKILL_TOOLS
        assert [tool.name for tool in tools] == ["check_alpha", "check_beta"]
        assert all(isinstance(tool, FunctionTool) for tool in tools)
        assert tools[1] is beta is sys.modules[skills.__name__ + ".beta_check"].check_beta_tool
        assert tools[0] is skills.check_alpha_tool
        assert skills.SKILL_TOOLS is tools
        assert {"SKILL_TOOLS", "SKILL_MAP", "check_alpha_tool", "check_beta_tool"} <= set(
            dir(skills)
        )

    def test_unknown_names_are_attribute_errors(
        self, new_agent: Callable[[bool], types.ModuleType]
    ) -> None:
        skills = new_agent(True)
        with pytest.raises(AttributeError, match="no_such_tool"):
            skills.no_such_tool
        alpha = sys.modules[skills.__name__ + ".alpha_check"]
        with pytest.raises(AttributeError, match="no_such_tool"):
            alpha.no_such_tool

    def test_a_package_without_a_list_serves_its_tools_only(
        self, new_agent: Callable[[bool], types.ModuleType]
    ) -> None:
        skills = new_agent(False)
        tool = skills.check_alpha_tool
        assert isinstance(tool, FunctionTool) and tool.name == "check_alpha"
        assert skills.check_alpha_tool is tool
        with pytest.raises(AttributeError, match="SKILL_TOOLS"):
            skills.SKILL_TOOLS
        assert "SKILL_TOOLS" not in dir(skills)
        assert {"check_alpha_tool", "check_beta_tool"} <= set(dir(skills))
