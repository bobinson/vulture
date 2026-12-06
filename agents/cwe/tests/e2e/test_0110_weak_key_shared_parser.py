"""Feature 0110 business test: the CWE weak-key check reads inline PEM keys with the shared parser.

`crypto_check` read an inline key's RSA size with its own PEM scan. It now takes the block from
`shared.crypto.pem`, as the secret scan and the CBOM agent do, so all three agree on what a
block is. A weak inline key (1024-bit) is still reported at its BEGIN line, as a plain block,
an escaped one-line string, or after a marker constant or a truncated block; a strong key is
not. A block whose END label is not its BEGIN label is no block (RFC 7468), so its size is not
read: no agent reads such a block.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from cwe_agent.skills.crypto_check import check_cryptography
from shared.tools.file_scanner import clear_caches

WEAK = "cwe.crypto.weak_key"


@pytest.fixture(scope="module")
def keys() -> dict[int, str]:
    out = {}
    for bits in (1024, 2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        out[bits] = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL,
                                      ser.NoEncryption()).decode()
    return out


def _weak_lines(root: Path, text: str) -> list[int]:
    (root / "k.py").write_text(text)
    clear_caches()
    try:
        rows = check_cryptography(str(root))["findings"]
    finally:
        clear_caches()
    return [r["line_start"] for r in rows if r["check_id"] == WEAK]


def test_a_weak_block_is_reported_at_its_begin_line(tmp_path: Path, keys) -> None:
    assert _weak_lines(tmp_path, 'KEY = """\n' + keys[1024] + '"""\n') == [2]


def test_a_strong_block_is_not_reported(tmp_path: Path, keys) -> None:
    assert _weak_lines(tmp_path, 'KEY = """\n' + keys[2048] + '"""\n') == []


def test_an_escaped_one_line_key_is_read(tmp_path: Path, keys) -> None:
    assert _weak_lines(tmp_path, 'K = "' + keys[1024].replace("\n", "\\n") + '"\n') == [1]


def test_a_marker_constant_before_the_key_is_not_a_key(tmp_path: Path, keys) -> None:
    text = 'HEADER = "-----BEGIN RSA PRIVATE KEY-----"\nx = 1\nKEY = """\n' + keys[1024] + '"""\n'
    assert _weak_lines(tmp_path, text) == [4]


def test_a_truncated_block_before_the_key_is_not_a_key(tmp_path: Path, keys) -> None:
    text = ('A = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA\\n"\n'
            'KEY = """\n' + keys[1024] + '"""\n')
    assert _weak_lines(tmp_path, text) == [3]


def test_a_block_with_a_mismatched_end_label_is_not_read(tmp_path: Path, keys) -> None:
    body = "\n".join(keys[1024].splitlines()[1:-1])
    text = ('K = """-----BEGIN RSA PRIVATE KEY-----\n' + body
            + '\n-----END EC PRIVATE KEY-----"""\n')
    assert _weak_lines(tmp_path, text) == []
