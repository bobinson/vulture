"""Text made safe to print on a terminal (moved from ``shared.llm.errors``).

Standard library only, so a start-up path (the offline runner) can escape what
it prints without importing the LLM stack. ``shared.llm.errors`` re-exports
:func:`escape_unprintable`, so its existing imports keep working.
"""

from __future__ import annotations

import unicodedata

# Controls (C0, DEL, C1), format characters (every Bidi_Control character,
# zero-width and joiner marks, the soft hyphen), lone surrogates, and the line
# and paragraph separators: none prints as itself, and each can rewrite or hide
# what a terminal shows.
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _escaped(ch: str) -> str:
    return ch.encode("unicode_escape", "backslashreplace").decode("ascii")


def _unprintable(ch: str) -> bool:
    return unicodedata.category(ch) in _INVISIBLE_CATEGORIES


def escape_unprintable(text: str) -> str:
    """``text`` with every control, format (bidi, zero-width), line-separator
    and lone-surrogate character written as its Python escape, so it cannot
    steer a terminal or fail to encode."""
    return "".join(_escaped(c) if _unprintable(c) else c for c in text)


def go_decoded(s: str) -> str:
    """``s`` as Go reads it from the JSON ``json.dumps`` writes: a lone
    surrogate becomes U+FFFD and a high+low pair one character. Every valid
    UTF-8 string comes back unchanged, so it can be encoded without error."""
    return s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
