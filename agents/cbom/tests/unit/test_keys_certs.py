"""0110 §5.6 — keys and certificates, through ``analyze()`` (D20, D25, F9).

Covers: certificates in PEM (``.pem``/``.crt``/``.cer``) and DER (``.der``), a
self-signed CA and a leaf, a post-quantum (ML-DSA-87) certificate; private keys in
PEM (PKCS8 and traditional), DER and OpenSSH form; public keys in PEM and
``id_*.pub`` OpenSSH form; PEM blocks inside a Python string and inside a JSON
line longer than the 400-character cap (escaped ``\\n``); type and size only with
``unsafe_skip_rsa_key_validation`` (a key that fails the RSA consistency check
must still be typed); encrypted or unparseable material listed as ``unknown``
(F9); the 1 MB per-file and 64 KB per-block caps; and no key or certificate
bytes anywhere in the Inventory or the log.

Every key is generated here; nothing secret is committed.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime
import json
import logging
import re
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from cbom_agent.core.analyze import analyze
from shared.tools.file_scanner import tree_files

ser = serialization
NOW = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)


# --------------------------------------------------------------------------
# helpers (public interfaces only)
# --------------------------------------------------------------------------


def _config() -> Any:
    """Default ``CbomConfig`` (the plan names the type, not its module)."""
    from cbom_agent.core import model

    cls = getattr(model, "CbomConfig", None) or getattr(sys.modules[analyze.__module__], "CbomConfig")
    return cls()


def _scan(root: Path) -> Any:
    return analyze(sorted(tree_files(root)), root, _config())


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _put(root: Path, rel: str, data: bytes | str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return path


def _rel(item: Any, root: Path) -> str:
    path = Path(str(item.path))
    if path.is_absolute():
        path = path.relative_to(root)
    return path.as_posix()


def _in_file(inv: Any, root: Path, rel: str) -> list[Any]:
    return [item for item in inv.items if _rel(item, root) == rel]


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _nodes(item: Any) -> Iterator[Any]:
    yield item
    for part in item.parts or ():
        yield from _nodes(part)


def _labels(item: Any) -> str:
    """Every family and parameter of the item and its parts, normalised."""
    return "|".join(_norm(n.family) + _norm(n.parameter) for n in _nodes(item))


def _has_number(text: Any, number: int) -> bool:
    return re.search(rf"(?<!\d){number}(?!\d)", str(text)) is not None


def _sizes(item: Any) -> str:
    return "|".join(str(n.parameter) for n in _nodes(item))


def _is_unknown(item: Any) -> bool:
    return _norm(item.family) == "unknown"


def _pem_private(key: Any, fmt: Any = ser.PrivateFormat.PKCS8) -> bytes:
    return key.private_bytes(ser.Encoding.PEM, fmt, ser.NoEncryption())


def _der_private(key: Any) -> bytes:
    return key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def _ssh_private(key: Any) -> bytes:
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())


def _pem_public(key: Any) -> bytes:
    return key.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


def _ssh_public(key: Any) -> bytes:
    return key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    key: Any, *, issuer_key: Any | None = None, ca: bool = False, cn: str = "svc",
    issuer_cn: str | None = None, dns_names: int = 0,
) -> x509.Certificate:
    signer = issuer_key or key
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn or cn))
        .public_key(key.public_key())
        .serial_number(4242)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if dns_names:
        names = [x509.DNSName(f"host-{i:06d}.example.internal") for i in range(dns_names)]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(signer, hashes.SHA256())


def _cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(ser.Encoding.PEM)


def _cert_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(ser.Encoding.DER)


def _inconsistent_rsa(key: rsa.RSAPrivateKey) -> rsa.RSAPrivateKey:
    """Same modulus, wrong CRT coefficient: a validated load raises ValueError,
    a load with ``unsafe_skip_rsa_key_validation=True`` succeeds."""
    pn = key.private_numbers()
    bad = rsa.RSAPrivateNumbers(
        pn.p, pn.q, pn.d, pn.dmp1, pn.dmq1, (pn.iqmp + 1) % pn.p, pn.public_numbers)
    return bad.private_key(unsafe_skip_rsa_key_validation=True)


# Minimal DER encoder for an ML-DSA-87 certificate (OID 2.16.840.1.101.3.4.3.19).
def _len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def _seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _mldsa87_cert_der() -> bytes:
    alg = _seq(bytes.fromhex("0609608648016503040313"))
    name = _name("pq-root").public_bytes()
    validity = _seq(_tlv(0x17, b"260101000000Z"), _tlv(0x17, b"270101000000Z"))
    spki = _seq(alg, _tlv(0x03, b"\x00" + bytes(range(256)) * 10 + b"\x01" * 32))
    tbs = _seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x07"), alg, name,
               validity, name, spki)
    return _seq(tbs, alg, _tlv(0x03, b"\x00" + b"\x5a" * 4627))


# --------------------------------------------------------------------------
# session keys (RSA-4096 is slow; generate it once)
# --------------------------------------------------------------------------


@pytest.fixture(scope="session")
def keys() -> dict[str, Any]:
    return {
        "rsa1024": rsa.generate_private_key(public_exponent=65537, key_size=1024),
        "rsa2048": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "rsa2048b": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "rsa4096": rsa.generate_private_key(public_exponent=65537, key_size=4096),
        "p384": ec.generate_private_key(ec.SECP384R1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
    }


# --------------------------------------------------------------------------
# certificates
# --------------------------------------------------------------------------


@pytest.mark.parametrize("rel", ["pki/root.pem", "pki/root.crt", "pki/root.cer"])
def test_pem_certificate_is_a_certificate_item(
    neutral_dir: Path, keys: dict[str, Any], rel: str,
) -> None:
    root = _root(neutral_dir)
    _put(root, rel, b"# issued by ops\n" + _cert_pem(_cert(keys["rsa2048"], ca=True)))
    (item,) = _in_file(_scan(root), root, rel)
    assert item.function == "certificate"
    assert item.source_kind == "ca_root"  # self-signed, CA=true (vocabulary: test_policy_rules.py)
    assert item.family == "rsa"
    assert item.line == 2
    assert _has_number(_sizes(item), 2048)
    assert any("sha" in label and "256" in label for label in _labels(item).split("|"))


def test_leaf_certificate_signed_by_a_ca(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    leaf = _cert(keys["rsa2048b"], issuer_key=keys["rsa2048"], cn="api", issuer_cn="ca")
    _put(root, "deploy/api.crt", _cert_pem(leaf))
    (item,) = _in_file(_scan(root), root, "deploy/api.crt")
    assert item.function == "certificate"
    assert item.source_kind == "certificate"  # a leaf is not a CA root (rule C2)
    assert item.family == "rsa"
    assert _has_number(_sizes(item), 2048)


def test_der_certificate_has_no_line(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    _put(root, "pki/root.der", _cert_der(_cert(keys["p384"], ca=True)))
    (item,) = _in_file(_scan(root), root, "pki/root.der")
    assert item.function == "certificate"
    assert not item.line  # binary file: line 0, so no code window is read
    assert "p384" in _labels(item)


def test_mldsa87_certificate(neutral_dir: Path) -> None:
    der = _mldsa87_cert_der()
    cert = x509.load_der_x509_certificate(der)  # the fixture is a well-formed certificate
    assert cert.public_key_algorithm_oid.dotted_string == "2.16.840.1.101.3.4.3.19"
    root = _root(neutral_dir)
    _put(root, "pki/pq-root.der", der)
    (item,) = _in_file(_scan(root), root, "pki/pq-root.der")
    assert item.function == "certificate"
    assert not _is_unknown(item)
    labels = _labels(item)
    assert "mldsa" in labels and "87" in labels
    assert "mldsa44" not in labels and "mldsa65" not in labels


# --------------------------------------------------------------------------
# private and public keys: type and size only (D20)
# --------------------------------------------------------------------------

KEY_CASES = [
    # (rel, key name, encoder, family (exact) or None, label token, size or None)
    ("keys/server.key", "rsa2048", _pem_private, "rsa", "rsa", 2048),
    ("keys/legacy.pem", "rsa1024",
     lambda k: _pem_private(k, ser.PrivateFormat.TraditionalOpenSSL), "rsa", "rsa", 1024),
    ("keys/signing.der", "rsa2048", _der_private, "rsa", "rsa", 2048),
    ("deploy/id_rsa.key", "rsa2048", _ssh_private, "rsa", "rsa", 2048),
    ("keys/ec.pem", "p384", _pem_private, None, "p384", None),
    ("deploy/id_ed25519.key", "ed25519", _ssh_private, "eddsa", "eddsa", None),
    ("keys/service.pub", "rsa2048", _pem_public, "rsa", "rsa", 2048),
    ("deploy/id_rsa.pub", "rsa4096", _ssh_public, "rsa", "rsa", 4096),
    ("deploy/id_ed25519.pub", "ed25519", _ssh_public, "eddsa", "eddsa", None),
]


@pytest.mark.parametrize(
    ("rel", "key", "encode", "family", "token", "size"), KEY_CASES,
    ids=[c[0] for c in KEY_CASES],
)
def test_key_file_is_typed_and_sized(
    neutral_dir: Path, keys: dict[str, Any], rel: str, key: str, encode: Any,
    family: str | None, token: str, size: int | None,
) -> None:
    root = _root(neutral_dir)
    _put(root, rel, encode(keys[key]))
    items = _in_file(_scan(root), root, rel)
    assert len(items) == 1, items
    (item,) = items
    assert not _is_unknown(item)
    if family is not None:
        assert item.family == family
    assert token in _labels(item)
    if size is not None:
        assert _has_number(_sizes(item), size)
    if encode in (_der_private, _ssh_public):
        assert not item.line  # not PEM text: line 0, so no code window is read (§5.6)
    else:
        assert item.line == 1  # the -----BEGIN line


@pytest.mark.parametrize(
    ("rel", "encode"),
    [("keys/big.pem", _pem_private), ("keys/big.der", _der_private),
     ("deploy/id_big.key", _ssh_private)],
    ids=["pem", "der", "openssh"],
)
def test_rsa_consistency_check_is_skipped(
    neutral_dir: Path, keys: dict[str, Any], rel: str, encode: Any,
) -> None:
    """D20: loaded with unsafe_skip_rsa_key_validation=True. This key fails the
    RSA consistency check, so a loader without the flag would raise and the item
    would be ``unknown``; with the flag it is RSA-4096."""
    data = encode(_inconsistent_rsa(keys["rsa4096"]))
    with pytest.raises(ValueError):
        if rel.endswith(".der"):
            ser.load_der_private_key(data, None)
        elif "id_" in rel:
            ser.load_ssh_private_key(data, None)
        else:
            ser.load_pem_private_key(data, None)
    root = _root(neutral_dir)
    _put(root, rel, data)
    (item,) = _in_file(_scan(root), root, rel)
    assert item.family == "rsa"
    assert _has_number(_sizes(item), 4096)


# --------------------------------------------------------------------------
# PEM blocks inside other text files (§5.6)
# --------------------------------------------------------------------------


def test_pem_private_key_inside_python_string(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    pem = _pem_private(keys["rsa2048"]).decode()
    _put(root, "app/settings.py", f'DEBUG = False\nKEY = """{pem}"""\nPORT = 8080\n')
    items = [i for i in _in_file(_scan(root), root, "app/settings.py") if i.family == "rsa"]
    assert len(items) == 1
    assert items[0].line == 2
    assert _has_number(_sizes(items[0]), 2048)


def test_pem_inside_a_long_json_line_with_escaped_newlines(
    neutral_dir: Path, keys: dict[str, Any],
) -> None:
    root = _root(neutral_dir)
    pem = _cert_pem(_cert(keys["rsa2048"], ca=True)).decode()
    line = json.dumps({"name": "edge", "tls": {"certificate": pem}})
    assert len(line) > 400 and "\\n" in line and "\n" not in line
    _put(root, "conf/service.json", "{\n" + f'  "svc": {line}\n' + "}\n")
    items = [i for i in _in_file(_scan(root), root, "conf/service.json")
             if i.function == "certificate"]
    assert len(items) == 1
    assert items[0].family == "rsa"
    assert items[0].line == 2


# --------------------------------------------------------------------------
# F9: encrypted or unparseable material is listed as unknown
# --------------------------------------------------------------------------


def test_encrypted_private_key_is_listed_unknown(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    enc = keys["rsa2048"].private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
        ser.BestAvailableEncryption(b"correct horse battery"))
    assert b"ENCRYPTED PRIVATE KEY" in enc
    _put(root, "keys/locked.pem", enc)
    _put(root, "keys/open.pem", _pem_private(keys["rsa2048"]))
    inv = _scan(root)
    (locked,) = _in_file(inv, root, "keys/locked.pem")
    assert _is_unknown(locked)
    # §5.14: an encrypted key is a per-file problem, listed in not_scanned.
    assert [e for e in inv.not_scanned if "keys/locked.pem" in repr(e)]
    assert not [e for e in inv.not_scanned if "keys/open.pem" in repr(e)]
    (opened,) = _in_file(inv, root, "keys/open.pem")
    assert opened.family == "rsa"


def test_garbage_certificate_block_is_listed_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    body = base64.encodebytes(b"not a certificate at all, just bytes" * 4).decode()
    _put(root, "pki/broken.pem",
         f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")
    items = _in_file(_scan(root), root, "pki/broken.pem")
    assert len(items) == 1
    assert _is_unknown(items[0])


def test_garbage_der_file_is_listed_unknown(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    _put(root, "pki/broken.der", b"\x30\x82\x01\x00" + b"\x00" * 64)
    _put(root, "pki/good.der", _cert_der(_cert(keys["rsa2048"])))
    inv = _scan(root)
    (broken,) = _in_file(inv, root, "pki/broken.der")
    assert _is_unknown(broken)
    (good,) = _in_file(inv, root, "pki/good.der")
    assert good.family == "rsa"


# --------------------------------------------------------------------------
# caps: 1 MB per file, 64 KB per PEM block (§5.6)
# --------------------------------------------------------------------------


def test_file_over_one_mebibyte_is_not_parsed(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    pem = _cert_pem(_cert(keys["rsa2048"], ca=True))
    pad = b"# filler line for the bundle\n" * (1_100_000 // 29)
    _put(root, "pki/huge-bundle.pem", pem + pad)
    _put(root, "pki/small-bundle.pem", pem + pad[:100_000])
    inv = _scan(root)
    assert not [i for i in _in_file(inv, root, "pki/huge-bundle.pem") if i.family == "rsa"]
    (small,) = _in_file(inv, root, "pki/small-bundle.pem")
    assert small.function == "certificate" and small.family == "rsa"


def test_pem_block_over_64_kib_is_not_parsed(neutral_dir: Path, keys: dict[str, Any]) -> None:
    root = _root(neutral_dir)
    big = _cert_pem(_cert(keys["rsa2048"], ca=True, cn="big", dns_names=3000))
    small = _cert_pem(_cert(keys["p384"], ca=True, cn="small"))
    assert len(big) > 100 * 1024 and len(small) < 4 * 1024
    _put(root, "pki/chain.pem", big + small)
    small_line = big.count(b"\n") + 1
    items = _in_file(_scan(root), root, "pki/chain.pem")
    assert not [i for i in items if i.family == "rsa"]
    parsed = [i for i in items if i.function == "certificate" and "p384" in _labels(i)]
    assert len(parsed) == 1 and parsed[0].line == small_line


# --------------------------------------------------------------------------
# D20: no key or certificate bytes anywhere in the Inventory or the log
# --------------------------------------------------------------------------


def _strings(obj: Any, seen: set[int] | None = None) -> Iterator[str]:
    """Every string reachable from ``obj``; bytes in raw, hex and base64 form."""
    seen = set() if seen is None else seen
    if id(obj) in seen:
        return
    seen.add(id(obj))
    if isinstance(obj, str):
        yield obj
    elif obj is None or isinstance(obj, (int, float, Path)):
        yield str(obj)
    elif isinstance(obj, (bytes, bytearray, memoryview)):
        raw = bytes(obj)
        yield raw.decode("latin-1")
        yield raw.hex()
        yield base64.b64encode(raw).decode()
    elif isinstance(obj, Mapping):
        for key, value in obj.items():
            yield from _strings(key, seen)
            yield from _strings(value, seen)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for value in obj:
            yield from _strings(value, seen)
    elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        for field in dataclasses.fields(obj):
            yield from _strings(getattr(obj, field.name), seen)
    elif hasattr(obj, "__dict__") and not isinstance(obj, type):
        yield from _strings(vars(obj), seen)
    elif hasattr(obj, "__slots__"):
        for slot in obj.__slots__:
            yield from _strings(getattr(obj, slot, None), seen)
    else:
        yield str(obj)


def _pem_bodies(data: bytes) -> list[str]:
    text = data.decode()
    blocks = re.findall(r"-----BEGIN [^-]+-----\n(.*?)-----END", text, flags=re.DOTALL)
    return ["".join(line for line in b.splitlines() if ":" not in line) for b in blocks]


def _windows(text: str, size: int = 16, step: int = 8) -> list[str]:
    return [text[i:i + size] for i in range(0, max(len(text) - size, 0) + 1, step)]


def test_no_key_or_certificate_bytes_anywhere(
    neutral_dir: Path, keys: dict[str, Any], caplog: pytest.LogCaptureFixture,
) -> None:
    root = _root(neutral_dir)
    pem_key = _pem_private(keys["rsa2048"])
    trad_key = _pem_private(keys["rsa1024"], ser.PrivateFormat.TraditionalOpenSSL)
    ssh_key = _ssh_private(keys["rsa2048b"])
    ec_key = _pem_private(keys["p384"])
    enc_key = keys["rsa2048"].private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"pw-123456"))
    der_key = _der_private(keys["rsa2048b"])
    cert = _cert(keys["rsa2048"], ca=True)
    cert_pem, cert_der = _cert_pem(cert), _cert_der(_cert(keys["p384"], ca=True))
    _put(root, "keys/server.key", pem_key)
    _put(root, "keys/legacy.pem", trad_key)
    _put(root, "deploy/id_rsa.key", ssh_key)
    _put(root, "keys/ec.pem", ec_key)
    _put(root, "keys/locked.pem", enc_key)
    _put(root, "keys/signing.der", der_key)
    _put(root, "pki/root.crt", cert_pem)
    _put(root, "pki/root.der", cert_der)
    _put(root, "app/settings.py", f'KEY = """{_pem_private(keys["p384"]).decode()}"""\n')
    with caplog.at_level(logging.DEBUG):
        inv = _scan(root)
    assert len(inv.items) >= 9  # positive control: every file was inventoried
    blob = "\n".join(_strings(inv)) + "\n" + repr(inv) + "\n" + caplog.text
    pem_sources = (pem_key, trad_key, ssh_key, ec_key, enc_key, cert_pem,
                   _pem_private(keys["p384"]))
    leaks = [w for src in pem_sources for body in _pem_bodies(src)
             for w in _windows(body) if w in blob]
    for der in (der_key, cert_der):
        leaks += [w for w in _windows(base64.b64encode(der).decode()) if w in blob]
        leaks += [w for w in _windows(der.hex(), 32, 16) if w in blob]
        raw = der.decode("latin-1")
        leaks += [w for w in _windows(raw, 16, 8) if w in blob]
    assert not leaks, f"{len(leaks)} key/certificate byte windows leaked, e.g. {leaks[:3]}"
