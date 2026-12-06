"""Feature 0110: PEM shapes found by a live CBOM scan of OpenStack 2025.1.

1. A PEM marker with no encoded body is not key material: a marker in a string constant
   (`CERT_HEADER = "-----BEGIN CERTIFICATE-----"`), in a regular expression, or around
   placeholder text gives no item, no finding and no `incomplete_sources` entry.
   A body counts when one of its lines is base64 alone, or when it holds a base64 run of
   16 or more characters (a key pasted as concatenated string literals), so damaged or
   truncated material is still listed as `unknown`, as before.
2. A PEM block indented in documentation (reStructuredText, Markdown) is read as if its
   lines were not indented.
3. A legacy encrypted private key (`Proc-Type: 4,ENCRYPTED`) is typed by its label:
   `RSA PRIVATE KEY` is RSA, `EC PRIVATE KEY` an EC key, `DSA PRIVATE KEY` DSA. Its size
   is not visible, so it keeps its `encrypted` note. PKCS #8 `ENCRYPTED PRIVATE KEY` names
   no family and stays `unknown`.
"""

from __future__ import annotations

import datetime
import textwrap

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from cbom_agent.core.keys import scan_pem_text


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert_pem(key: rsa.RSAPrivateKey) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(ser.Encoding.PEM).decode()


# ---------------------------------------------------------------- 1. marker, no body

MARKER_ONLY = {
    "string constants (barbican dogtag.py)": (
        'CERT_HEADER = "-----BEGIN CERTIFICATE-----"\n'
        'CERT_FOOTER = "-----END CERTIFICATE-----"\n'),
    "indented constants (barbican dogtag.py)": (
        "    DSA_PRIVATE_KEY_HEADER = '-----BEGIN DSA PRIVATE KEY-----'\n"
        "    DSA_PRIVATE_KEY_FOOTER = '-----END DSA PRIVATE KEY-----'\n"),
    "bytes constants (octavia cert_parser.py)": (
        "X509_BEG = b'-----BEGIN CERTIFICATE-----'\n"
        "X509_END = b'-----END CERTIFICATE-----'\n"),
    "regular expression (cinder ds8k_connection.py)": (
        '_PEM_RE = re.compile(u"""-----BEGIN CERTIFICATE-----\\r?\n'
        '.+?\\r?-----END CERTIFICATE-----\\r?\\n?""", re.DOTALL)\n'),
    "placeholder text (manila driver .rst)": (
        "   .. code-block:: text\n\n"
        "      -----BEGIN CERTIFICATE-----\n"
        "      the cert contents are here\n"
        "      -----END CERTIFICATE-----\n"),
    "elided body": "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----\n",
}


@pytest.mark.parametrize("text", MARKER_ONLY.values(), ids=MARKER_ONLY.keys())
def test_a_marker_without_a_body_gives_nothing(text: str) -> None:
    found = scan_pem_text(text, "app/x.py")
    assert found.items == [] and found.notes == []


TRUNCATED_CERT = (  # magnum api-ref sample: one line of a real certificate
    '{"pem":"-----BEGIN CERTIFICATE-----\\nMIICzDCCAbSgAwIBAgIQOOkVcEN7TNa9E80GoUs4xDANBgkqhkiG9w0BAQsFADAO'
    '\\n-----END CERTIFICATE-----\\n"}\n')


def test_truncated_material_is_still_listed_unknown() -> None:
    found = scan_pem_text(TRUNCATED_CERT, "samples/ca.json")
    assert [i.family for i in found.items] == ["unknown"]
    assert [n.reason for n in found.notes] == ["parse_error"]


def test_a_key_pasted_as_string_literals_is_still_listed(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                ser.NoEncryption()).decode()
    lines = pem.strip().splitlines()
    js = "const key = " + " +\n  ".join(f"'{line}\\n'" for line in lines) + ";\n"
    found = scan_pem_text(js, "app/key.js")
    assert len(found.items) == 1


# ---------------------------------------------------------------- 2. indented blocks


def test_an_indented_certificate_is_read(rsa_key: rsa.RSAPrivateKey) -> None:
    rst = "Example::\n\n" + textwrap.indent(_cert_pem(rsa_key), "    ")
    found = scan_pem_text(rst, "doc/guide.rst")
    assert [(i.family, i.parameter) for i in found.items] == [("rsa", "2048")]
    assert found.notes == []


def test_an_indented_key_is_read(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.public_key().public_bytes(ser.Encoding.PEM,
                                            ser.PublicFormat.SubjectPublicKeyInfo).decode()
    found = scan_pem_text(textwrap.indent(pem, "\t  "), "README.md")
    assert [(i.family, i.parameter) for i in found.items] == [("rsa", "2048")]


# ---------------------------------------------------------------- 3. legacy encryption


def _legacy(key: object) -> str:
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL,
                             ser.BestAvailableEncryption(b"pw")).decode()


def test_a_legacy_encrypted_rsa_key_is_rsa(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = _legacy(rsa_key)
    assert "Proc-Type: 4,ENCRYPTED" in pem and "BEGIN RSA PRIVATE KEY" in pem
    found = scan_pem_text(pem, "certs/private/ca.key.pem")
    assert [(i.family, i.parameter) for i in found.items] == [("rsa", None)]
    assert [n.reason for n in found.notes] == ["encrypted"]


def test_a_legacy_encrypted_ec_key_is_an_ec_key() -> None:
    found = scan_pem_text(_legacy(ec.generate_private_key(ec.SECP256R1())), "k.pem")
    assert [(i.family, i.parameter) for i in found.items] == [("ecdh", None)]
    assert [n.reason for n in found.notes] == ["encrypted"]


def test_a_pkcs8_encrypted_key_stays_unknown(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                ser.BestAvailableEncryption(b"pw")).decode()
    found = scan_pem_text(pem, "k.pem")
    assert [i.family for i in found.items] == ["unknown"]
    assert [n.reason for n in found.notes] == ["encrypted"]


def test_an_indented_legacy_encrypted_key_is_rsa(rsa_key: rsa.RSAPrivateKey) -> None:
    found = scan_pem_text(textwrap.indent(_legacy(rsa_key), "    "), "doc/x.rst")
    assert [(i.family, i.parameter) for i in found.items] == [("rsa", None)]


