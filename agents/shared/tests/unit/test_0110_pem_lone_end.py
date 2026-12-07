"""Feature 0110: an END marker with no BEGIN before it starts no block.

A lone `-----END X-----` (a constant, a truncated test fixture, the tail of a block cut off
above) has no BEGIN between it and the END before it, so the scan moves past it. A whole
block after it is still found, with its own line.
"""

from __future__ import annotations

from shared.crypto.pem import iter_pem_blocks

BODY = "MIIBszCCAVmgAwIBAgIUE1n0\n"


def _found(text: str) -> list[tuple[str, int]]:
    return [(b.label, b.line) for b in iter_pem_blocks(text)]


def test_a_lone_end_marker_is_no_block() -> None:
    assert _found('const END: &str = "-----END CERTIFICATE-----";\n') == []


def test_a_lone_end_before_a_whole_block_keeps_the_block() -> None:
    text = (
        "-----END CERTIFICATE-----\n"
        "-----BEGIN CERTIFICATE-----\n" + BODY + "-----END CERTIFICATE-----\n"
    )
    assert _found(text) == [("CERTIFICATE", 2)]


def test_a_whole_block_then_a_stray_end_gives_one_block() -> None:
    text = (
        "-----BEGIN CERTIFICATE-----\n"
        + BODY
        + "-----END CERTIFICATE-----\n"
        + "-----END CERTIFICATE-----\n"
    )
    assert _found(text) == [("CERTIFICATE", 1)]
