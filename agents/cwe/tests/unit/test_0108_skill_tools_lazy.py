"""0108 S2 (design §4.6, P6): cwe's lazy skill tools are the same objects.

green at RED (guard): at HEAD ``SKILL_TOOLS`` is built eagerly from the 25
``*_tool`` objects of the skill modules, and ``shared.tools.ALL_TOOLS`` holds
6 tools. After S2 both are served by ``lazy_exports``; these tests pin that the
lazy build hands out the very same objects, in the same order. Laziness itself
is tested by ``shared/tests/unit/offline/test_0108_closure_import.py``.
"""

from __future__ import annotations

import importlib

import pytest
from agents import FunctionTool

import cwe_agent.skills
import shared.tools

# SKILL_TOOLS order: (home submodule, tool name, the function it wraps).
SKILL_TOOLS = [
    ("injection_check", "check_injection_tool", "check_injection"),
    ("buffer_check", "check_buffer_handling_tool", "check_buffer_handling"),
    ("auth_check", "check_authentication_tool", "check_authentication"),
    ("crypto_check", "check_cryptography_tool", "check_cryptography"),
    ("input_validation_check", "check_input_validation_tool", "check_input_validation"),
    ("resource_check", "check_resource_management_tool", "check_resource_management"),
    ("info_exposure_check", "check_information_exposure_tool", "check_information_exposure"),
    ("access_control_check", "check_access_control_tool", "check_access_control"),
    ("error_handling_check", "check_error_handling_tool", "check_error_handling"),
    ("concurrency_check", "check_concurrency_tool", "check_concurrency"),
    ("web_security_check", "check_web_security_tool", "check_web_security"),
    ("configuration_check", "check_configuration_tool", "check_configuration"),
    ("dependency_check", "check_dependency_security_tool", "check_dependency_security"),
    ("data_handling_check", "check_data_handling_tool", "check_data_handling"),
    ("memory_safety_check", "check_memory_safety_tool", "check_memory_safety"),
    ("path_equivalence_check", "check_path_equivalence_tool", "check_path_equivalence"),
    ("divide_by_zero_check", "check_divide_by_zero_tool", "check_divide_by_zero"),
    ("dangerous_function_check", "check_dangerous_function_tool", "check_dangerous_function"),
    ("insufficient_logging_check", "check_insufficient_logging_tool", "check_insufficient_logging"),
    ("uncaught_exception_check", "check_uncaught_exception_tool", "check_uncaught_exception"),
    ("weak_entropy_check", "check_weak_entropy_tool", "check_weak_entropy"),
    (
        "plaintext_transmission_check",
        "check_plaintext_transmission_tool",
        "check_plaintext_transmission",
    ),
    ("catalog_detector", "check_catalog_generic_tool", "check_catalog_generic"),
    ("secret_scan", "check_secrets_tool", "check_secrets"),
    ("workspace_autorun_check", "check_workspace_autorun_tool", "check_workspace_autorun"),
]

# ALL_TOOLS order: (home submodule of shared.tools, tool name, tool's name).
ALL_TOOLS = [
    ("file_reader", "read_file_tool", "read_file"),
    ("file_lister", "list_files_tool", "list_files"),
    ("pattern_matcher", "search_pattern_tool", "search_pattern"),
    ("ast_parser", "parse_ast_tool", "parse_ast"),
    ("dependency_checker", "check_dependencies_tool", "check_dependencies"),
    ("git_history", "git_log_tool", "git_log"),
]


def test_skill_tools_has_25_function_tools() -> None:
    tools = cwe_agent.skills.SKILL_TOOLS
    assert len(tools) == 25
    assert all(isinstance(tool, FunctionTool) for tool in tools)
    assert cwe_agent.skills.SKILL_TOOLS is tools


@pytest.mark.parametrize(
    ("index", "entry"), list(enumerate(SKILL_TOOLS)), ids=[e[1] for e in SKILL_TOOLS]
)
def test_each_skill_tool_is_its_submodules_tool(index: int, entry: tuple[str, str, str]) -> None:
    home, tool_name, fn_name = entry
    module = importlib.import_module(f"cwe_agent.skills.{home}")
    tool = getattr(module, tool_name)
    assert cwe_agent.skills.SKILL_TOOLS[index] is tool
    assert getattr(cwe_agent.skills, tool_name) is tool
    assert tool.name == fn_name
    assert getattr(cwe_agent.skills, fn_name) is getattr(module, fn_name)


def test_every_tool_name_is_exported() -> None:
    names = {tool_name for _home, tool_name, _fn in SKILL_TOOLS}
    assert names <= set(cwe_agent.skills.__all__)
    assert names | {"SKILL_TOOLS", "SKILL_MAP"} <= set(dir(cwe_agent.skills))


def test_all_tools_is_unchanged() -> None:
    tools = shared.tools.ALL_TOOLS
    assert len(tools) == 6
    assert [tool.name for tool in tools] == [name for _home, _tool, name in ALL_TOOLS]
    for index, (home, tool_name, _name) in enumerate(ALL_TOOLS):
        module = importlib.import_module(f"shared.tools.{home}")
        assert tools[index] is getattr(module, tool_name) is getattr(shared.tools, tool_name)
