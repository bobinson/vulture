"""0108 S2 (design §4.6, P6): ``shared.lazy_exports``.

``lazy_tools`` is a module ``__getattr__`` that builds an SDK tool the first
time its name is read and keeps it, so a module that only runs its skill never
imports the Agents SDK. ``lazy_exports`` gives a package ``(__getattr__,
__dir__)``: a name is imported from its home submodule on first access, and a
list name (``SKILL_TOOLS``, ``ALL_TOOLS``) is the list of those names' values,
the same objects the submodules hand out.

``function_tool`` is a spy in a fake ``agents`` module, so these tests see
exactly when and how often a tool is built. The packages are written to a temp
dir under unique names and dropped from ``sys.modules`` afterwards.
"""

from __future__ import annotations

import inspect
import sys
import types
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from shared.lazy_exports import lazy_exports, lazy_tools


class _Tool:
    """What the fake ``function_tool`` returns: a new object per call."""

    def __init__(self, fn: Callable[..., object]) -> None:
        self.fn = fn


class _Spy:
    """A fake ``function_tool`` that records every function it wraps."""

    def __init__(self) -> None:
        self.calls: list[Callable[..., object]] = []

    def __call__(self, fn: Callable[..., object]) -> _Tool:
        self.calls.append(fn)
        return _Tool(fn)


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> _Spy:
    """``from agents import function_tool`` gets the spy."""
    fake = _Spy()
    module = types.ModuleType("agents")
    module.function_tool = fake  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agents", module)
    return fake


def _skill_module() -> types.ModuleType:
    """A skill module the way the 30 cwe and xss modules are written after S2."""
    module = types.ModuleType("fake_skill_module")

    def check_alpha(source_path: str) -> dict:
        return {"findings": [], "path": source_path}

    def check_beta(source_path: str) -> dict:
        return {"findings": [], "path": source_path}

    module.check_alpha = check_alpha  # type: ignore[attr-defined]
    module.check_beta = check_beta  # type: ignore[attr-defined]
    module.__getattr__ = lazy_tools(  # type: ignore[attr-defined]
        vars(module), {"check_alpha_tool": "check_alpha", "check_beta_tool": "check_beta"}
    )
    return module


class TestLazyTools:
    def test_nothing_is_built_before_a_tool_is_read(self, spy: _Spy) -> None:
        module = _skill_module()
        assert module.check_alpha("x") == {"findings": [], "path": "x"}
        assert spy.calls == []
        assert "check_alpha_tool" not in vars(module)

    def test_the_first_read_builds_the_tool_from_its_function(self, spy: _Spy) -> None:
        module = _skill_module()
        tool = module.check_alpha_tool
        assert isinstance(tool, _Tool)
        assert tool.fn is module.check_alpha
        assert spy.calls == [module.check_alpha]

    def test_the_tool_is_kept_in_the_module(self, spy: _Spy) -> None:
        module = _skill_module()
        tool = module.check_alpha_tool
        assert vars(module)["check_alpha_tool"] is tool

    def test_a_second_read_returns_the_same_object_and_builds_nothing(self, spy: _Spy) -> None:
        module = _skill_module()
        first = module.check_alpha_tool
        assert module.check_alpha_tool is first
        assert getattr(module, "check_alpha_tool") is first
        assert spy.calls == [module.check_alpha]

    def test_each_name_builds_its_own_function_once(self, spy: _Spy) -> None:
        module = _skill_module()
        beta = module.check_beta_tool
        alpha = module.check_alpha_tool
        assert beta.fn is module.check_beta and alpha.fn is module.check_alpha
        assert beta is not alpha
        assert spy.calls == [module.check_beta, module.check_alpha]

    def test_an_unknown_name_raises_attribute_error_without_the_sdk(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A name that is not a tool is rejected before anything imports
        ``agents``: with ``agents`` unimportable, the error is still the
        ``AttributeError`` that ``hasattr`` and ``from ... import`` rely on."""
        monkeypatch.setitem(sys.modules, "agents", None)
        module = _skill_module()
        with pytest.raises(AttributeError, match="no_such_tool"):
            module.no_such_tool
        assert hasattr(module, "no_such_tool") is False

    def test_a_name_outside_names_builds_nothing(self, spy: _Spy) -> None:
        """Only the tool names in ``names`` are served, also when the SDK can
        be imported."""
        module = _skill_module()
        with pytest.raises(AttributeError, match="check_gamma_tool"):
            module.check_gamma_tool
        assert spy.calls == []
        assert "check_gamma_tool" not in vars(module)


# ─── lazy_exports ────────────────────────────────────────────────────────────

_SUBMODULE = """\
from shared.lazy_exports import lazy_tools


def {fn}(source_path: str) -> dict:
    return {{"findings": [], "path": source_path}}


__getattr__ = lazy_tools(globals(), {{"{fn}_tool": "{fn}"}})
"""

_WITH_LISTS = """\
from shared.lazy_exports import lazy_exports

PLAIN = 1

__getattr__, __dir__ = lazy_exports(
    globals(),
    {
        "check_alpha_tool": "alpha_check",
        "check_beta_tool": "beta_check",
        "check_alpha": "alpha_check",
    },
    {"SKILL_TOOLS": ("check_beta_tool", "check_alpha_tool")},
)
"""

_WITHOUT_LISTS = """\
from shared.lazy_exports import lazy_exports

PLAIN = 1

__getattr__, __dir__ = lazy_exports(
    globals(),
    {"check_alpha_tool": "alpha_check", "check_beta_tool": "beta_check"},
)
"""


@pytest.fixture
def make_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[str], types.ModuleType]]:
    """Write a package with two lazy skill modules and one plain submodule,
    import it under a unique name, and drop it from ``sys.modules`` after."""
    monkeypatch.syspath_prepend(str(tmp_path))
    names: list[str] = []

    def make(init_source: str) -> types.ModuleType:
        name = f"lazy_pkg_{uuid.uuid4().hex}"
        names.append(name)
        package = tmp_path / name
        package.mkdir()
        (package / "__init__.py").write_text(init_source)
        (package / "alpha_check.py").write_text(_SUBMODULE.format(fn="check_alpha"))
        (package / "beta_check.py").write_text(_SUBMODULE.format(fn="check_beta"))
        (package / "other.py").write_text("VALUE = 7\n")
        return __import__(name)

    yield make
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


class TestLazyExports:
    def test_lists_defaults_to_none(self) -> None:
        """green at RED (guard): never a shared mutable ``{}`` default."""
        assert inspect.signature(lazy_exports).parameters["lists"].default is None

    def test_importing_the_package_imports_no_home(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        assert f"{package.__name__}.alpha_check" not in sys.modules
        assert f"{package.__name__}.beta_check" not in sys.modules
        assert spy.calls == []

    def test_a_home_is_imported_on_first_access(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        tool = package.check_alpha_tool
        home = sys.modules[f"{package.__name__}.alpha_check"]
        assert tool is home.check_alpha_tool
        assert tool.fn is home.check_alpha
        assert f"{package.__name__}.beta_check" not in sys.modules
        assert spy.calls == [home.check_alpha]

    def test_a_home_name_is_kept_and_served_once(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        first = package.check_alpha_tool
        assert vars(package)["check_alpha_tool"] is first
        assert package.check_alpha_tool is first
        assert len(spy.calls) == 1

    def test_a_home_name_that_is_not_a_tool_is_served_as_it_is(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        """A plain function in ``homes`` (``shared.tools`` serves six) is the
        home's own object and builds no tool."""
        package = make_package(_WITH_LISTS)
        function = package.check_alpha
        home = sys.modules[f"{package.__name__}.alpha_check"]
        assert function is home.check_alpha
        assert package.check_alpha is function
        assert "check_alpha_tool" not in vars(home)
        assert spy.calls == []

    def test_a_list_name_holds_the_homes_objects_in_order(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        alpha = package.check_alpha_tool  # one member read before the list
        tools = package.SKILL_TOOLS
        alpha_home = sys.modules[f"{package.__name__}.alpha_check"]
        beta_home = sys.modules[f"{package.__name__}.beta_check"]
        assert isinstance(tools, list)
        assert len(tools) == 2
        assert tools[0] is beta_home.check_beta_tool
        assert tools[1] is alpha_home.check_alpha_tool is alpha
        assert tools[0] is package.check_beta_tool
        assert len(spy.calls) == 2

    def test_a_list_name_read_first_imports_its_homes(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        tools = package.SKILL_TOOLS
        assert [tool.fn.__name__ for tool in tools] == ["check_beta", "check_alpha"]
        assert tools[0] is package.check_beta_tool
        assert tools[1] is package.check_alpha_tool
        assert len(spy.calls) == 2

    def test_a_list_name_is_kept_and_served_once(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        first = package.SKILL_TOOLS
        assert package.SKILL_TOOLS is first
        assert vars(package)["SKILL_TOOLS"] is first
        assert len(spy.calls) == 2

    def test_dir_lists_every_export_and_the_packages_own_names(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        listed = dir(package)
        assert {"check_alpha_tool", "check_beta_tool", "check_alpha", "SKILL_TOOLS"} <= set(listed)
        assert {"PLAIN", "__name__"} <= set(listed)
        assert spy.calls == []

    def test_an_unknown_name_raises_attribute_error_and_imports_nothing(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITH_LISTS)
        with pytest.raises(AttributeError, match="no_such_name"):
            package.no_such_name
        assert hasattr(package, "no_such_name") is False
        assert not [k for k in sys.modules if k.startswith(package.__name__ + ".")]
        assert spy.calls == []

    def test_a_plain_submodule_still_imports_through_the_package(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        """``from package import submodule`` falls through to the submodule
        import because an unknown name raises ``AttributeError``."""
        package = make_package(_WITH_LISTS)
        namespace: dict[str, object] = {}
        exec(f"from {package.__name__} import other", namespace)
        assert namespace["other"].VALUE == 7  # type: ignore[attr-defined]
        assert spy.calls == []

    def test_without_lists_the_homes_are_exported(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITHOUT_LISTS)
        tool = package.check_beta_tool
        assert tool is sys.modules[f"{package.__name__}.beta_check"].check_beta_tool
        assert package.check_beta_tool is tool
        assert len(spy.calls) == 1

    def test_without_lists_a_list_name_raises_attribute_error(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITHOUT_LISTS)
        with pytest.raises(AttributeError, match="SKILL_TOOLS"):
            package.SKILL_TOOLS
        assert spy.calls == []

    def test_without_lists_dir_lists_the_homes_only(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        package = make_package(_WITHOUT_LISTS)
        listed = set(dir(package))
        assert {"check_alpha_tool", "check_beta_tool", "PLAIN"} <= listed
        assert "SKILL_TOOLS" not in listed

    def test_two_packages_do_not_share_their_lists(
        self, spy: _Spy, make_package: Callable[[str], types.ModuleType]
    ) -> None:
        """One package's list names never leak into another's (no shared
        default between calls)."""
        with_lists = make_package(_WITH_LISTS)
        without = make_package(_WITHOUT_LISTS)
        assert "SKILL_TOOLS" in dir(with_lists)
        assert "SKILL_TOOLS" not in dir(without)
        with pytest.raises(AttributeError):
            without.SKILL_TOOLS
        assert len(with_lists.SKILL_TOOLS) == 2
