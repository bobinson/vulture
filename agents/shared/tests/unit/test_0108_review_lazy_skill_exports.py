"""0108 review: one helper for the lazy exports of a skill package, and the
transport package on the shared helper (design §4.6).

``lazy_skill_exports(namespace, skill_map)`` gives a skill package its
``(__all__, __getattr__, __dir__)``: the skill functions, a ``<fn>_tool`` per
skill built from the module that defines it on first access, and
``SKILL_TOOLS`` in the map's order. The cwe and xss packages used to repeat
these three statements. ``shared.transport`` now serves its names through
``lazy_exports`` too.
"""

from __future__ import annotations

import subprocess
import sys
import types
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

_SKILL = """\
from shared.lazy_exports import lazy_tools


def {fn}(source_path: str) -> dict:
    return {{"findings": [], "path": source_path}}


__getattr__ = lazy_tools(globals(), {{"{fn}_tool": "{fn}"}})
"""

_INIT = """\
from shared.lazy_exports import lazy_skill_exports
from {pkg}.beta_check import check_beta
from {pkg}.alpha_check import check_alpha

SKILL_MAP = {{"beta": check_beta, "alpha": check_alpha}}

__all__, __getattr__, __dir__ = lazy_skill_exports(globals(), SKILL_MAP)
"""


@pytest.fixture
def package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[types.ModuleType]:
    monkeypatch.syspath_prepend(str(tmp_path))
    name = f"lazy_skills_{uuid.uuid4().hex}"
    folder = tmp_path / name
    folder.mkdir()
    (folder / "__init__.py").write_text(_INIT.format(pkg=name))
    (folder / "alpha_check.py").write_text(_SKILL.format(fn="check_alpha"))
    (folder / "beta_check.py").write_text(_SKILL.format(fn="check_beta"))
    yield __import__(name)
    for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
        del sys.modules[key]


def test_all_names_the_map_the_tools_and_the_skills(package: types.ModuleType) -> None:
    assert package.__all__ == [
        "SKILL_MAP",
        "SKILL_TOOLS",
        "check_alpha",
        "check_alpha_tool",
        "check_beta",
        "check_beta_tool",
    ]


def test_skill_tools_keep_the_map_order_and_come_from_each_home(
    package: types.ModuleType,
) -> None:
    homes = sys.modules[f"{package.__name__}.beta_check"], sys.modules[f"{package.__name__}.alpha_check"]
    assert "check_beta_tool" not in vars(package)
    tools = package.SKILL_TOOLS
    assert tools == [homes[0].check_beta_tool, homes[1].check_alpha_tool]
    assert "check_beta_tool" in vars(package)


def test_dir_lists_the_lazy_names(package: types.ModuleType) -> None:
    assert {"SKILL_TOOLS", "check_alpha_tool", "check_beta_tool"} <= set(dir(package))


def test_an_unknown_name_is_an_attribute_error(package: types.ModuleType) -> None:
    with pytest.raises(AttributeError, match="check_gamma_tool"):
        package.check_gamma_tool


def test_the_real_skill_packages_keep_their_exports() -> None:
    from cwe_agent import skills as cwe_skills

    assert cwe_skills.__all__[:2] == ["SKILL_MAP", "SKILL_TOOLS"]
    assert len(cwe_skills.__all__) == 2 + 2 * len(cwe_skills.SKILL_MAP)


def test_transport_serves_its_names_lazily_and_lists_them() -> None:
    probe = (
        "import sys; import shared.transport as t; "
        "assert 'shared.transport.sse_app' not in sys.modules; "
        "assert {'AgUiEventEmitter', 'create_sse_app'} <= set(dir(t)); "
        "from shared.transport.event_emitter import AgUiEventEmitter; "
        "assert t.AgUiEventEmitter is AgUiEventEmitter; "
        "assert 'shared.transport.sse_app' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    from shared import transport

    with pytest.raises(AttributeError, match="nothing_here"):
        transport.nothing_here
