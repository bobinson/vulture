"""Shared transport layer.

The package names load on first use (PEP 562), so importing
``shared.transport.event_emitter`` does not pull in ``sse_app`` and with it
FastAPI. The offline ``vulture check`` path relies on that (feature 0110).
"""

from importlib import import_module
from typing import Any

_EXPORTS = {
    "AgUiEventEmitter": "shared.transport.event_emitter",
    "create_sse_app": "shared.transport.sse_app",
}

__all__ = ["AgUiEventEmitter", "create_sse_app"]


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(module), name)
