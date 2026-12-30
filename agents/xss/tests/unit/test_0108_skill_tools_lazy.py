"""0108 S2 (design §4.6, P6): xss's lazy skill tools are the same objects.

green at RED (guard): at HEAD ``SKILL_TOOLS`` is built eagerly from the 5
``*_tool`` objects of the skill modules. After S2 it is served by
``lazy_exports``; these tests pin that the lazy build hands out the very same
objects, in the same order. Laziness itself is tested by
``shared/tests/unit/offline/test_0108_closure_import.py``.
"""

from __future__ import annotations

import importlib

import pytest
from agents import FunctionTool

import xss_agent.skills

# SKILL_TOOLS order: (home submodule, tool name, the function it wraps).
SKILL_TOOLS = [
    ("reflected_xss_check", "check_reflected_xss_tool", "check_reflected_xss"),
    ("stored_xss_check", "check_stored_xss_tool", "check_stored_xss"),
    ("dom_xss_check", "check_dom_xss_tool", "check_dom_xss"),
    ("template_injection_check", "check_template_injection_tool", "check_template_injection"),
    ("header_injection_check", "check_header_injection_tool", "check_header_injection"),
]


def test_skill_tools_has_5_function_tools() -> None:
    tools = xss_agent.skills.SKILL_TOOLS
    assert len(tools) == 5
    assert all(isinstance(tool, FunctionTool) for tool in tools)
    assert xss_agent.skills.SKILL_TOOLS is tools


@pytest.mark.parametrize(
    ("index", "entry"), list(enumerate(SKILL_TOOLS)), ids=[e[1] for e in SKILL_TOOLS]
)
def test_each_skill_tool_is_its_submodules_tool(index: int, entry: tuple[str, str, str]) -> None:
    home, tool_name, fn_name = entry
    module = importlib.import_module(f"xss_agent.skills.{home}")
    tool = getattr(module, tool_name)
    assert xss_agent.skills.SKILL_TOOLS[index] is tool
    assert getattr(xss_agent.skills, tool_name) is tool
    assert tool.name == fn_name
    assert getattr(xss_agent.skills, fn_name) is getattr(module, fn_name)


def test_every_tool_name_is_exported() -> None:
    names = {tool_name for _home, tool_name, _fn in SKILL_TOOLS}
    assert names <= set(xss_agent.skills.__all__)
    assert names | {"SKILL_TOOLS", "SKILL_MAP"} <= set(dir(xss_agent.skills))
