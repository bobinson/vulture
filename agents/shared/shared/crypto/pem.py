"""PEM blocks in any text (feature 0110, design §5.6).

Blocks are found by a literal `-----BEGIN ` search, not by line patterns, so a block inside a
long JSON line is still found; escaped `\\n` (and `\\/`) inside a block is decoded. A block
never holds another BEGIN marker (RFC 7468), so each END marker closes at most the last BEGIN
since the END before it: an earlier BEGIN is a bare marker (a constant, a list of labels) or a
truncated block. One pass: each END is found once and the BEGIN before it searched back to
the previous END only, so the scan is linear in the text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

BEGIN = "-----BEGIN "
END = "-----END "
DASHES = "-----"
MAX_BLOCK = 64 * 1024
MAX_LABEL = 64
_BEGIN, _END, _DASHES = BEGIN.encode(), END.encode(), DASHES.encode()
_ESCAPES = (("\\r\\n", "\n"), ("\\n", "\n"), ("\\/", "/"))
# A body counts as encoded material when one of its lines is base64 alone, or when it holds a
# base64 run this long (a key pasted as string literals, one quoted row per line). A marker in
# a string constant, a regex or placeholder text has neither.
_BASE64_LINE = re.compile(rb"^[ \t]*[A-Za-z0-9+/=]+[ \t]*\r?$", re.MULTILINE)
_BASE64_RUN = re.compile(rb"[A-Za-z0-9+/]{16}")


@dataclass(frozen=True, slots=True)
class PemBlock:
    """One block: its label, the 1-based lines of its BEGIN and END markers in the scanned
    text, and the block as PEM bytes (escapes decoded).

    `pem` is None when the block is over the size cap (it is then not parsed at all).
    """

    label: str
    line: int
    pem: bytes | None
    last_line: int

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
    pem = _decode(text[pos:stop]) if stop - pos <= max_block else None
    return PemBlock(label, line, pem, line + text.count("\n", pos, stop))


def _spans(text: str) -> Iterator[tuple[int, int]]:
    """(BEGIN, END) offsets of each candidate block: every END with the last BEGIN after the
    END before it. The searches never overlap, so this is linear in the text."""
    after, end = 0, text.find(END)
    while end >= 0:
        begin = text.rfind(BEGIN, after, end)
        if begin >= 0:
            yield begin, end
        after = end + len(END)
        end = text.find(END, after)


def iter_pem_blocks(text: str, max_block: int = MAX_BLOCK) -> Iterator[PemBlock]:
    """Every well-formed block of `text`, in order: BEGIN and END labels equal and no other
    BEGIN marker between them. Lines are counted incrementally, so the scan is linear."""
    line, counted = 1, 0
    for begin, end in _spans(text):
        line, counted = line + text.count("\n", counted, begin), begin
        block = _block(text, begin, end, line, max_block)
        if block is not None:
            yield block


def body_span(pem: bytes) -> tuple[int, int]:
    """(start, end) of a block's body: after its BEGIN marker, before its END marker (the
    markers may share a line with the body: `cryptography` parses that too)."""
    return pem.find(_DASHES, len(_BEGIN)) + len(_DASHES), pem.rfind(_END)


def has_body(pem: bytes) -> bool:
    """Whether a block holds encoded material between its markers (see `_BASE64_LINE`)."""
    start, end = body_span(pem)
    body = pem[start:end]
    return bool(_BASE64_LINE.search(body) or _BASE64_RUN.search(body))

