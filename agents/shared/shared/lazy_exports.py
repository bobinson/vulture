"""Lazy SDK tools and lazy package re-exports.

A module that builds its SDK tools through :func:`lazy_tools`, and a package
that re-exports through :func:`lazy_exports`, import the Agents SDK only when a
tool is first used, so an offline run never loads it.

Both return PEP 562 hooks. A name they serve is stored in the module's own
namespace on first access, so Python finds it there afterwards and the hook
runs once per name. A name they do not serve raises ``AttributeError``, which
``hasattr`` and ``from package import submodule`` rely on.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any


def _no_attribute(namespace: dict, name: str) -> AttributeError:
    """The error Python itself raises for a missing module attribute."""
    return AttributeError(f"module {namespace.get('__name__')!r} has no attribute {name!r}")


def lazy_tools(namespace: dict, names: dict[str, str]) -> Callable[[str], Any]:
    """A module ``__getattr__`` that builds ``function_tool(namespace[fn])``
    for a tool name in ``names`` (tool name -> function name) on first access,
    stores it in ``namespace``, and returns it. ``function_tool`` is imported
    inside, on first use."""

    def __getattr__(name: str) -> Any:
        function_name = names.get(name)
        if function_name is None:
            raise _no_attribute(namespace, name)
        from agents import function_tool

        tool = namespace[name] = function_tool(namespace[function_name])
        return tool

    return __getattr__


def lazy_exports(
    namespace: dict,
    homes: dict[str, str],
    lists: dict[str, tuple[str, ...]] | None = None,
) -> tuple[Callable[[str], Any], Callable[[], list[str]]]:
    """``(__getattr__, __dir__)`` for a package: a name in ``homes`` is
    imported from its submodule on first access; a name in ``lists`` is the
    list of those names' values, in order. ``lists=None`` means the package
    has no list names."""
    list_names = lists or {}

    def member(name: str) -> Any:
        """A list member: the stored value, else served now."""
        return namespace[name] if name in namespace else __getattr__(name)

    def resolve(name: str) -> Any:
        if name in list_names:
            return [member(each) for each in list_names[name]]
        home = importlib.import_module(f"{namespace['__name__']}.{homes[name]}")
        return getattr(home, name)

    def __getattr__(name: str) -> Any:
        if name not in homes and name not in list_names:
            raise _no_attribute(namespace, name)
        value = namespace[name] = resolve(name)
        return value

    def __dir__() -> list[str]:
        return sorted({*namespace, *homes, *list_names})

    return __getattr__, __dir__
