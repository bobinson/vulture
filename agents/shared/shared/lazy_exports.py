"""Lazy SDK tools and lazy package re-exports.

A module that builds its SDK tools through :func:`lazy_tools`, and a package
that re-exports through :func:`lazy_exports`, import the Agents SDK only when a
tool is first used, so an offline run never loads it.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def lazy_tools(namespace: dict, names: dict[str, str]) -> Callable[[str], Any]:
    """A module ``__getattr__`` that builds ``function_tool(namespace[fn])``
    for a tool name in ``names`` (tool name -> function name) on first access,
    stores it in ``namespace``, and returns it. ``function_tool`` is imported
    inside, on first use."""
    raise NotImplementedError


def lazy_exports(
    namespace: dict,
    homes: dict[str, str],
    lists: dict[str, tuple[str, ...]] | None = None,
) -> tuple[Callable[[str], Any], Callable[[], list[str]]]:
    """``(__getattr__, __dir__)`` for a package: a name in ``homes`` is
    imported from its submodule on first access; a name in ``lists`` is the
    list of those names' values, in order. ``lists=None`` means the package
    has no list names."""
    raise NotImplementedError
