"""Shared transport layer.

The package names load on first use (PEP 562), so importing
``shared.transport.event_emitter`` does not pull in ``sse_app`` and with it
FastAPI. The offline ``vulture check`` path relies on that (feature 0110).
"""

from shared.lazy_exports import lazy_exports

__all__ = ["AgUiEventEmitter", "create_sse_app"]

__getattr__, __dir__ = lazy_exports(
    globals(), {"AgUiEventEmitter": "event_emitter", "create_sse_app": "sse_app"}
)
