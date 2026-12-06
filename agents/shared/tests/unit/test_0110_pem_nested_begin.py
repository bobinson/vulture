"""Feature 0110: a PEM block never holds another BEGIN marker (RFC 7468).

Found by a live scan of a Rust PEM parser: a list of marker constants
(`b"-----BEGIN CERTIFICATE-----", b"-----BEGIN PKCS7-----", ...`) was paired with an END
marker hundreds of lines later, and the code between was read as a certificate body. So a
BEGIN with another BEGIN before its END starts no block: the BEGIN nearest the END is the only
candidate, as for a truncated test block followed by a whole one. Real blocks, bundles and
escaped JSON blocks are found as before.
"""

from __future__ import annotations

from shared.crypto.pem import iter_pem_blocks

BODY = "MIIBszCCAVmgAwIBAgIUE1n0\n"


def _found(text: str) -> list[tuple[str, int]]:
    return [(b.label, b.line) for b in iter_pem_blocks(text)]


def test_a_marker_list_paired_with_a_far_end_is_no_block() -> None:
    text = ('const PEM_LABELS: [&[u8]; 3] = [\n'
            '    b"-----BEGIN CERTIFICATE-----",\n'
            '    b"-----BEGIN TRUSTED CERTIFICATE-----",\n'
            '    b"-----BEGIN PKCS7-----",\n'
            '];\n'
            'fn authority_key_identifier() -> Vec<u8> {\n'
            '    out\n'
            '}\n'
            'const END: &str = "-----END CERTIFICATE-----";\n')
    assert _found(text) == []


def test_a_truncated_block_before_a_whole_one_starts_no_block() -> None:
    text = ("-----BEGIN CERTIFICATE-----\n" + BODY
            + "-----BEGIN CERTIFICATE-----\n" + BODY + "-----END CERTIFICATE-----\n")
    assert _found(text) == [("CERTIFICATE", 3)]


def test_the_same_in_escaped_strings_on_two_lines() -> None:
    text = ('("-----BEGIN CERTIFICATE-----\\nAAAA\\n", "truncated"),\n'
            '("-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n", "whole"),\n')
    blocks = list(iter_pem_blocks(text))
    assert [(b.label, b.line) for b in blocks] == [("CERTIFICATE", 2)]
    assert blocks[0].pem == b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"


def test_many_markers_before_one_whole_block() -> None:
    text = 'b"-----BEGIN X-----",\n' * 1000 + "-----BEGIN X-----\n" + BODY + "-----END X-----\n"
    assert _found(text) == [("X", 1001)]


def test_a_bundle_still_gives_every_block() -> None:
    one = "-----BEGIN CERTIFICATE-----\n" + BODY + "-----END CERTIFICATE-----\n"
    assert _found(one + "\n" + one) == [("CERTIFICATE", 1), ("CERTIFICATE", 5)]


def test_an_armored_signed_message_keeps_its_signature_block() -> None:
    text = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhello\n"
            "-----BEGIN PGP SIGNATURE-----\n" + BODY + "-----END PGP SIGNATURE-----\n")
    assert _found(text) == [("PGP SIGNATURE", 5)]
