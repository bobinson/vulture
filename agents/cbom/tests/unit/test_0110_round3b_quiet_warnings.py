"""0110 round 3b, E (RED): a certificate's deprecation warning stays quiet, locally.

Found by scanning WordPress: one certificate in the tree has a serial number that is not
positive (RFC 5280 forbids it). `cryptography` loads it and raises
`CryptographyDeprecationWarning`, which Python printed to stderr with the absolute path of
`cbom_agent/core/keys.py` during `vulture check`.

Pinned: loading such a certificate (PEM and DER, two loader paths) raises no
`CryptographyDeprecationWarning` to the caller, and the certificate is still listed. The
suppression is local: the process's warning filters are the same after the scan, and another
warning category raised while a certificate loads still reaches the caller.

[V] The certificate is built at test time and its serial patched to a negative value in the
DER bytes (the builder refuses one); its signature is then invalid, which the loader does not
check. Only this one warning category is pinned as silenced.
"""

from __future__ import annotations

import base64
import datetime
import warnings
from pathlib import Path
from typing import Any

import pytest
from _round3b import scan
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID

SERIAL = 0x5A3C7E
POSITIVE = bytes([0x02, 0x03, 0x5A, 0x3C, 0x7E])
NEGATIVE = bytes([0x02, 0x03, 0xDA, 0x3C, 0x7E])  # the same INTEGER with its sign bit set


@pytest.fixture(scope="module")
def negative_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "negative-serial")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(SERIAL)
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    assert der.count(POSITIVE) == 1
    return der.replace(POSITIVE, NEGATIVE)


def _pem(der: bytes) -> bytes:
    body = base64.b64encode(der)
    lines = b"\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return b"-----BEGIN CERTIFICATE-----\n" + lines + b"\n-----END CERTIFICATE-----\n"


def test_precondition_the_certificate_warns(negative_der: bytes) -> None:
    """Live control: loading it directly does raise the warning."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        x509.load_der_x509_certificate(negative_der)
    assert any(issubclass(w.category, CryptographyDeprecationWarning) for w in caught)


def _scan_recording(neutral_dir: Path, files: dict[str, bytes]) -> tuple[Any, list[Any]]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        inv, _ = scan(neutral_dir, files)
    return inv, caught


FORMS = [("pem", "certs/negative.pem", _pem), ("der", "certs/negative.der", lambda d: d)]


@pytest.mark.parametrize(("rel", "encode"), [f[1:] for f in FORMS], ids=[f[0] for f in FORMS])
def test_a_negative_serial_raises_no_deprecation_warning(
    neutral_dir: Path, negative_der: bytes, rel: str, encode: Any,
) -> None:
    inv, caught = _scan_recording(neutral_dir, {rel: encode(negative_der)})
    assert [i for i in inv.items if i.path == rel and i.source_kind == "certificate"], inv.items
    loud = [(w.category.__name__, w.filename) for w in caught
            if issubclass(w.category, CryptographyDeprecationWarning)]
    assert loud == [], loud


# --------------------------------------------------------------------------- guards


@pytest.mark.parametrize(("rel", "encode"), [f[1:] for f in FORMS], ids=[f[0] for f in FORMS])
def test_guard_the_certificate_is_still_listed(
    neutral_dir: Path, negative_der: bytes, rel: str, encode: Any,
) -> None:
    inv, _ = _scan_recording(neutral_dir, {rel: encode(negative_der)})
    found = [i for i in inv.items if i.path == rel and i.source_kind == "certificate"]
    assert [(i.family, i.parameter) for i in found] == [("ecdsa", "P-256")], inv.items


def test_guard_the_process_filters_are_unchanged(neutral_dir: Path, negative_der: bytes) -> None:
    before = list(warnings.filters)
    scan(neutral_dir, {"certs/negative.pem": _pem(negative_der)})
    assert warnings.filters == before


def test_guard_another_warning_still_reaches_the_caller(
    neutral_dir: Path, negative_der: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the one category is silenced: a UserWarning raised while loading surfaces."""
    real = x509.load_pem_x509_certificate

    def loud(data: bytes, *args: Any) -> Any:
        warnings.warn("probe-0110-round3b", UserWarning, stacklevel=1)
        return real(data, *args)

    monkeypatch.setattr(x509, "load_pem_x509_certificate", loud)
    _, caught = _scan_recording(neutral_dir, {"certs/negative.pem": _pem(negative_der)})
    assert any(w.category is UserWarning and "probe-0110-round3b" in str(w.message)
               for w in caught), [(w.category, str(w.message)) for w in caught]
