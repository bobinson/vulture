"""0110 D27: importing the event emitter (and so `shared.audit_runner`) must not
load the HTTP server stack. The offline `vulture check` path imports
`shared.audit_runner`; FastAPI there costs start-up time and drags the server
dependency set into a command that serves nothing.

Each probe runs in a fresh interpreter, because `sys.modules` in the test
process already holds whatever other tests imported.
"""

import subprocess
import sys
from pathlib import Path

import pytest

SHARED_ROOT = Path(__file__).resolve().parents[2]
SERVER_STACK = ("fastapi", "starlette", "uvicorn", "sse_starlette")


def _loaded_after(statement: str) -> set[str]:
    probe = (
        f"import sys; sys.path.insert(0, {str(SHARED_ROOT)!r}); {statement}; "
        f"print(','.join(m for m in {SERVER_STACK!r} if m in sys.modules))"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, check=True,
    )
    return {m for m in out.stdout.strip().split(",") if m}


@pytest.mark.parametrize("statement", [
    "import shared.transport.event_emitter",
    "import shared.audit_runner",
    "from shared.transport.event_emitter import AgUiEventEmitter",
])
def test_offline_imports_do_not_load_the_server_stack(statement: str) -> None:
    assert _loaded_after(statement) == set()


def test_package_names_still_resolve() -> None:
    from shared import transport

    assert transport.AgUiEventEmitter.__name__ == "AgUiEventEmitter"
    assert callable(transport.create_sse_app)


def test_unknown_package_name_raises_attribute_error() -> None:
    from shared import transport

    with pytest.raises(AttributeError):
        getattr(transport, "no_such_name")


def test_submodule_import_form_still_works() -> None:
    from shared.transport import sse_app

    assert callable(sse_app.create_sse_app)
