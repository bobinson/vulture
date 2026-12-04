"""Advisory output of the offline runners: notes on stderr that can never
cost the report on stdout (moved from ``cwe_agent/offline.py``, 0110).

A note is escaped (``escape_unprintable``), so a file name or message cannot
steer a terminal. A stream that cannot be written is silenced, never raised.
"""

from __future__ import annotations

import os
import sys
from typing import Any

from shared.text_safety import escape_unprintable


def silence(stream: Any) -> None:
    """Point ``stream``'s descriptor at devnull, so the text still buffered in
    it, and the interpreter's exit flush, cannot fail again."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, stream.fileno())
        os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass  # no real descriptor behind the stream: nothing left to flush


def write_quietly(stream: Any, text: str) -> None:
    """Advisory output: a stream that cannot be written is silenced, never
    raised, so it cannot change the verdict or cost the stdout report."""
    try:
        stream.write(text)
        stream.flush()
    except (OSError, ValueError, AttributeError):
        silence(stream)


def note(text: str) -> None:
    """One line on stderr, escaped. Nothing at all when stderr is closed (a
    ``print`` to ``None`` would fall back to stdout, the report)."""
    if sys.stderr is not None:
        write_quietly(sys.stderr, escape_unprintable(text) + "\n")
