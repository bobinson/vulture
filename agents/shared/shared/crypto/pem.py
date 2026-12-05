"""PEM blocks in any text (feature 0110, design §5.6).

Blocks are found by a literal `-----BEGIN ` search, not by line patterns, so a block inside a
long JSON line is still found; escaped `\\n` (and `\\/`) inside a block is decoded. One pass:
each END marker is searched once from the BEGIN before it, and the next search starts after
it, so the scan is linear in the text.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

BEGIN = "-----BEGIN "
END = "-----END "
DASHES = "-----"
MAX_BLOCK = 64 * 1024
MAX_LABEL = 64
_ESCAPES = (("\\r\\n", "\n"), ("\\n", "\n"), ("\\/", "/"))


@dataclass(frozen=True, slots=True)
class PemBlock:
    """One block: its label, the 1-based line of its BEGIN marker, and the block as PEM bytes.

    `pem` is None when the block is over the size cap (it is then not parsed at all).
    """

    label: str
    line: int
    pem: bytes | None

    @property
    def marker(self) -> str:
        """The BEGIN line only: the one piece of a block that may be quoted as evidence."""
        return f"{BEGIN}{self.label}{DASHES}"


def _decode(block: str) -> bytes:
    for escaped, plain in _ESCAPES:
        if escaped in block:
            block = block.replace(escaped, plain)
    return block.encode("ascii", errors="replace")


def _label(text: str, start: int) -> str | None:
    head = start + len(BEGIN)
    stop = text.find(DASHES, head, head + MAX_LABEL + 1)
    label = text[head:stop] if stop >= 0 else ""
    return label if label and "\n" not in label else None


def _block(text: str, pos: int, end: int, line: int, max_block: int) -> PemBlock | None:
    label = _label(text, pos)
    closing = f"{END}{label}{DASHES}"
    if label is None or not text.startswith(closing, end):
        return None
    stop = end + len(closing)
    return PemBlock(label, line, _decode(text[pos:stop]) if stop - pos <= max_block else None)


def iter_pem_blocks(text: str, max_block: int = MAX_BLOCK) -> Iterator[PemBlock]:
    """Every well-formed block of `text` (BEGIN and END labels equal), in order.

    The END marker after a BEGIN is searched once and reused for every BEGIN before it, and
    lines are counted incrementally, so the whole scan is linear in the text.
    """
    pos, end, line, counted = text.find(BEGIN), -1, 1, 0
    while pos >= 0:
        if end < pos:
            end = text.find(END, pos)
        if end < 0:
            return
        line, counted = line + text.count("\n", counted, pos), pos
        block = _block(text, pos, end, line, max_block)
        if block is not None:
            yield block
        pos = text.find(BEGIN, pos + len(BEGIN))
