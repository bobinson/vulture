"""0110 round 3d, item 3: a certificate with a serial that is not positive raises no warning.

`cryptography` warns (CryptographyDeprecationWarning) when it parses a certificate whose serial
is zero or negative, and on every FFDH key object it builds. Round 3b silenced both with
`warnings.catch_warnings`, which swaps the process-wide filters and races with other threads.
Now neither warning is raised: the inventory never reads the serial, so the certificate is
parsed with its serial's first byte made positive (`keys.positive_serial`), and an FFDH key
(a key file, or a certificate's key) is typed from its bytes (`keys.ffdh_bits`), never built.
These tests run with warnings as errors where a warning is the point, and pin the branches a
real scan does not reach (truncated or odd DER, a body that is not base64).
"""

from __future__ import annotations

import base64
import datetime
import warnings
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID

from cbom_agent.core import keys

SERIAL = 0x12_34_56_78_9A
POSITIVE = bytes([0x02, 0x05, 0x12, 0x34, 0x56, 0x78, 0x9A])
NEGATIVE = bytes([0x02, 0x05, 0x92, 0x34, 0x56, 0x78, 0x9A])  # sign bit set


@pytest.fixture(scope="module")
def good_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "round3d-serial")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(SERIAL)
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    assert der.count(POSITIVE) == 1
    return der


@pytest.fixture(scope="module")
def bad_der(good_der: bytes) -> bytes:
    return good_der.replace(POSITIVE, NEGATIVE)


def _pem(der: bytes, label: str = "CERTIFICATE") -> bytes:
    body = base64.b64encode(der)
    rows = b"\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n".encode() + rows + f"\n-----END {label}-----\n".encode()


@pytest.fixture
def warnings_are_errors() -> Iterator[None]:
    """Any warning raised inside the test fails it (local to the test, never left behind)."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        yield


# ---------------------------------------------------------------- the byte rewrite


def test_a_negative_serial_has_its_first_byte_made_positive(bad_der: bytes) -> None:
    fixed = keys.positive_serial(bad_der)
    assert len(fixed) == len(bad_der)
    assert fixed == bad_der.replace(NEGATIVE, bytes([0x02, 0x05, 0x12, 0x34, 0x56, 0x78, 0x9A]))


def test_a_positive_serial_is_returned_as_is(good_der: bytes) -> None:
    assert keys.positive_serial(good_der) is good_der


@pytest.mark.parametrize(("first", "want"), [(0x00, 0x01), (0x80, 0x01), (0xFF, 0x7F)])
def test_a_one_byte_serial_that_is_not_positive_becomes_positive(first: int, want: int) -> None:
    """Short-form lengths, no version field (a v1 certificate): zero, -128 and -1."""
    der = bytes([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, first])
    assert keys.positive_serial(der) == bytes([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, want])


def test_the_version_field_is_stepped_over() -> None:
    der = bytes([0x30, 0x0A, 0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0xC0])
    assert keys.positive_serial(der)[-1] == 0x40


@pytest.mark.parametrize("der", [
    b"",
    b"\x30",
    bytes([0x30, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05]),  # five length bytes
    bytes([0x30, 0x82, 0x01]),  # long form cut short
    bytes([0x30, 0x03, 0x02, 0x01, 0x80]),  # a SEQUENCE of an INTEGER: not a certificate
    bytes([0x30, 0x05, 0x30, 0x03, 0x04, 0x01, 0x80]),  # no INTEGER where the serial is
    bytes([0x31, 0x05, 0x30, 0x03, 0x02, 0x01, 0x80]),  # not a SEQUENCE
])
def test_anything_not_shaped_as_a_certificate_is_returned_as_is(der: bytes) -> None:
    assert keys.positive_serial(der) is der


# ---------------------------------------------------------------- PEM bodies


def test_a_pem_body_that_is_not_base64_reads_as_no_der() -> None:
    assert keys._pem_der(b"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----") == b""


def test_header_lines_are_not_part_of_the_der(good_der: bytes) -> None:
    lines = _pem(good_der).splitlines()
    pem = b"\n".join((lines[0], b"Comment: a header line", *lines[1:]))
    assert keys._pem_der(pem) == good_der


@pytest.mark.parametrize("label", ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"])
def test_a_rebuilt_block_keeps_its_markers(good_der: bytes, label: str) -> None:
    rebuilt = keys._pem_with(_pem(b"\x00", label).rstrip(b"\n"), good_der)
    assert rebuilt == _pem(good_der, label).rstrip(b"\n")


def _one_line(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----" + base64.b64encode(der) + b"-----END CERTIFICATE-----"


def _crlf(der: bytes) -> bytes:
    return _pem(der).replace(b"\n", b"\r\n")


@pytest.mark.parametrize("layout", [_pem, _one_line, _crlf], ids=["wrapped", "one-line", "crlf"])
def test_every_layout_the_loader_parses_reads_back(good_der: bytes, layout: Any) -> None:
    assert keys._pem_der(layout(good_der)) == good_der


# ---------------------------------------------------------------- no warning, still listed


def _loader_warns(load: Any, data: bytes) -> bool:
    """Live control: `cryptography` itself does warn on `data`."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        load(data)
    return any(issubclass(w.category, CryptographyDeprecationWarning) for w in caught)


@pytest.mark.parametrize("layout", [_pem, _one_line, _crlf], ids=["wrapped", "one-line", "crlf"])
def test_a_negative_serial_pem_certificate_is_listed_without_a_warning(
    bad_der: bytes, layout: Any,
) -> None:
    pem = layout(bad_der)
    assert _loader_warns(x509.load_pem_x509_certificate, pem)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        found = keys._certificate("load_pem_x509_certificate", pem, keys.Site("c.pem", 1, ""))
    assert [(i.source_kind, i.family, i.parameter) for i in found.items] == [
        ("certificate", "ecdsa", "P-256")]


@pytest.mark.usefixtures("warnings_are_errors")
def test_a_negative_serial_found_in_a_text_file_is_listed_without_a_warning(
    bad_der: bytes,
) -> None:
    found = keys.scan_pem_text(_pem(bad_der).decode(), "certs/negative.pem")
    assert [i.source_kind for i in found.items] == ["certificate"]


def test_a_negative_serial_der_certificate_is_listed_without_a_warning(bad_der: bytes) -> None:
    assert _loader_warns(x509.load_der_x509_certificate, bad_der)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        found = keys._certificate("load_der_x509_certificate", bad_der, keys.Site("c.der", 0, ""))
    assert [i.source_kind for i in found.items] == ["certificate"]


def test_a_zero_serial_is_listed_without_a_warning(good_der: bytes) -> None:
    start, length = keys._serial_at(good_der)
    zero = good_der[:start - 1] + bytes([1, 0]) + good_der[start + length:]
    zero = _relength(zero, len(good_der) - len(zero))
    assert _loader_warns(x509.load_der_x509_certificate, zero)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        found = keys._certificate("load_der_x509_certificate", zero, keys.Site("z.der", 0, ""))
    assert [i.source_kind for i in found.items] == ["certificate"]


@pytest.mark.usefixtures("warnings_are_errors")
def test_a_pem_body_that_is_not_base64_is_still_reported_not_parsed() -> None:
    """The original loader still runs on it and its failure is listed, as before."""
    found = keys.scan_pem_text("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
                               "certs/bad.pem")
    assert [i.family for i in found.items] == ["unknown"]


# ---------------------------------------------------------------- DER rebuilding (tests only)


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8)
    return bytes([0x80 + len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _children(der: bytes) -> list[bytes]:
    """The elements inside the SEQUENCE `der`."""
    at, length = keys._content(der, 0)
    out, end = [], at + length
    while at < end:
        nxt = keys._after(der, at)
        out.append(der[at:nxt])
        at = nxt
    return out


def _relength(cert: bytes, shrink: int) -> bytes:
    """`cert` with its Certificate and TBSCertificate lengths re-encoded after the serial in the
    TBS shrank by `shrink` bytes (the TBS is rebuilt from its children)."""
    top = cert[:2 + (cert[1] - 0x80 if cert[1] >= 0x80 else 0)]
    rest = cert[len(top):]
    tbs_head = rest[:2 + (rest[1] - 0x80 if rest[1] >= 0x80 else 0)]
    tbs_len = int.from_bytes(tbs_head[2:]) if rest[1] >= 0x80 else rest[1]
    tbs_body = rest[len(tbs_head):len(tbs_head) + tbs_len - shrink]
    tail = rest[len(tbs_head) + tbs_len - shrink:]
    assert shrink >= 0 and top
    return _tlv(0x30, _tlv(0x30, tbs_body) + tail)


def _with_key(cert_der: bytes, spki: bytes) -> bytes:
    """`cert_der` with its subject key replaced by `spki` (the signature no longer verifies;
    `cryptography` does not check it on load). Its builder refuses an FFDH subject key."""
    tbs, *rest = _children(cert_der)
    fields = _children(tbs)
    fields[1 + (fields[0][0] == 0xA0) + 4] = spki
    return _tlv(0x30, _tlv(0x30, b"".join(fields)) + b"".join(rest))


# ---------------------------------------------------------------- FFDH

# RFC 2409 group 2 (1024-bit MODP): fixed, so no slow parameter generation.
OAKLEY_2 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E34"
    "04DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6"
    "F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
PKCS3 = "1.2.840.113549.1.3.1"
X942 = "1.2.840.10046.2.1"


def _int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1))


def _x942_ders() -> tuple[bytes, bytes]:
    """An X9.42 (dhpublicnumber) key pair, built by hand: OpenSSL will not generate one for a
    safe-prime group, and the agent never asks it to (the key is read from its bytes)."""
    q, x = (OAKLEY_2 - 1) // 2, 5
    algorithm = _tlv(0x30, bytes.fromhex("06072a8648ce3e0201")
                     + _tlv(0x30, _int(OAKLEY_2) + _int(2) + _int(q)))
    spki = _tlv(0x30, algorithm + _tlv(0x03, b"\x00" + _int(pow(2, x, OAKLEY_2))))
    return spki, _tlv(0x30, _int(0) + algorithm + _tlv(0x04, _int(x)))


def _pkcs3_ders() -> tuple[bytes, bytes]:
    """A PKCS #3 (dhKeyAgreement) key pair, generated by `cryptography` (which warns)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        key = dh.DHParameterNumbers(OAKLEY_2, 2).parameters().generate_private_key()
        spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
        return spki, key.private_bytes(serialization.Encoding.DER,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())


@pytest.fixture(scope="module", params=[PKCS3, X942])
def ffdh_ders(request: pytest.FixtureRequest) -> dict[str, bytes]:
    """The SubjectPublicKeyInfo and PKCS #8 DER of an FFDH key, for each FFDH algorithm."""
    spki, pkcs8 = (_pkcs3_ders if request.param == PKCS3 else _x942_ders)()
    return {"PUBLIC KEY": spki, "PRIVATE KEY": pkcs8}


def test_both_ffdh_algorithms_are_covered(ffdh_ders: dict[str, bytes]) -> None:
    """Precondition: each key names its own FFDH OID (both forms)."""
    for der in ffdh_ders.values():
        at = keys._content(der, 0)[0]
        at = keys._after(der, at) if der[at] == 0x02 else at
        oid = keys._content(der, at)[0]
        assert der[oid:keys._after(der, oid)] in keys._FFDH_OIDS


@pytest.mark.usefixtures("warnings_are_errors")
@pytest.mark.parametrize(("label", "loader"), [
    ("PUBLIC KEY", "load_der_public_key"),
    ("PRIVATE KEY", "load_der_private_key"),
])
def test_an_ffdh_key_file_is_typed_without_a_warning(
    ffdh_ders: dict[str, bytes], label: str, loader: str,
) -> None:
    der = ffdh_ders[label]
    from_pem = keys.scan_pem_text(_pem(der, label).decode(), "keys/dh.pem").items
    from_der = keys._key(keys._public_type, loader, der, keys.Site("keys/dh.der", 0, "")).items
    assert [(i.family, i.parameter) for i in (*from_pem, *from_der)] == [("dh", "1024")] * 2


@pytest.mark.usefixtures("warnings_are_errors")
def test_an_ffdh_der_file_is_typed_without_a_warning(ffdh_ders: dict[str, bytes]) -> None:
    """A binary key file goes through the DER readers in turn (certificate, private, public)."""
    found = [keys._der(der, "keys/dh.der").items for der in ffdh_ders.values()]
    assert [(i.family, i.parameter) for items in found for i in items] == [("dh", "1024")] * 2


@pytest.mark.usefixtures("warnings_are_errors")
def test_an_ffdh_certificate_key_is_typed_without_a_warning(
    ffdh_ders: dict[str, bytes], good_der: bytes,
) -> None:
    cert = _with_key(good_der, ffdh_ders["PUBLIC KEY"])
    found = keys._certificate("load_der_x509_certificate", cert, keys.Site("dh.der", 0, ""))
    assert [(i.source_kind, i.family, i.parameter) for i in found.items] == [
        ("certificate", "dh", "1024")]


def test_the_ffdh_certificate_does_warn_through_the_library(good_der: bytes) -> None:
    """Live control: building the key object is what warns."""
    cert = x509.load_der_x509_certificate(_with_key(good_der, _pkcs3_ders()[0]))
    assert _loader_warns(lambda c: c.public_key(), cert)


@pytest.mark.parametrize("der", [
    b"", b"\x30\x00", b"not der at all",
    bytes([0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A]),  # an OID that is not FFDH
    bytes([0x30, 0x0B, 0x30, 0x09, 0x06, 0x07, *bytes.fromhex("2a8648ce3e0201")]),  # no params
])
def test_no_ffdh_key_reads_as_none(der: bytes) -> None:
    assert keys.ffdh_bits(der) is None


def test_a_key_that_is_not_ffdh_is_left_to_the_library() -> None:
    spki = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert keys.ffdh_bits(spki) is None
    assert keys._ffdh("load_ssh_private_key", b"ssh-rsa AAAA") is None
