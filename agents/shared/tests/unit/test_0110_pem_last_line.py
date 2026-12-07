"""Feature 0110: a PEM block carries the line of its END marker, and the body rule is shared.

`last_line` is the 1-based line of the END marker in the scanned text (not in the decoded
block: an escaped one-line block starts and ends on one line). `has_body` (moved from the CBOM
agent so every agent reads blocks alike) says whether a block holds encoded material.
"""

from __future__ import annotations

from shared.crypto.pem import has_body, iter_pem_blocks

BODY = "MIIBszCCAVmgAwIBAgIUE1n0\n"


def test_a_multi_line_block_ends_on_its_end_marker_line() -> None:
    text = "x\n-----BEGIN X-----\n" + BODY + BODY + "-----END X-----\n"
    (block,) = iter_pem_blocks(text)
    assert (block.line, block.last_line) == (2, 5)


def test_an_escaped_block_starts_and_ends_on_one_line() -> None:
    text = 'a\nk = "-----BEGIN X-----\\nAAAA\\nBBBB\\n-----END X-----\\n"\n'
    (block,) = iter_pem_blocks(text)
    assert (block.line, block.last_line) == (2, 2)


def test_the_body_rule_is_shared() -> None:
    assert has_body(b"-----BEGIN X-----\nMIIBszCCAVmgAwIB\n-----END X-----")
    assert not has_body(b'-----BEGIN X-----"\nCERT_FOOTER = "-----END X-----')
