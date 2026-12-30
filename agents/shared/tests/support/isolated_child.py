"""A ``python -I`` child that reports which server modules it loaded.

Inside pytest, ``sys.modules`` holds whatever earlier tests imported, so an
"is the Agents SDK loaded?" check must ask a new interpreter. ``run_isolated``
starts one with ``-I`` (no user site, no cwd on ``sys.path``, no ``PYTHON*``
variables), puts the given directories first on ``sys.path``, runs ``code``
and returns the JSON object it prints on its LAST stdout line, so an import
that writes to stdout cannot corrupt the answer.

``code`` may call ``server_stack_loaded()``: the names of ``SERVER_STACK``
that ``sys.modules`` holds at that moment, sorted. Its own arguments start at
``sys.argv[2]``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import shared

AGENTS_DIR = Path(shared.__file__).resolve().parents[2]

# The server stack an offline check must never load (0110 §10.4, 0108 §4.6).
SERVER_STACK = ("agents", "openai", "mcp", "starlette", "fastapi", "litellm")

_PREAMBLE = f"""\
import json, sys
sys.path[:0] = json.loads(sys.argv[1])
def server_stack_loaded():
    return sorted(set({SERVER_STACK!r}) & {{name.split(".")[0] for name in sys.modules}})
"""


def agent_dirs(*names: str) -> list[str]:
    """The source directories of the named agents (``shared``, ``cwe``, ...)."""
    return [str(AGENTS_DIR / name) for name in names]


def run_isolated(code: str, dirs: list[str], args: list[str], cwd: Path) -> dict:
    """Run ``code`` in a ``python -I`` child; return the JSON object it prints last."""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _PREAMBLE + code, json.dumps(dirs), *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.splitlines()[-1])
