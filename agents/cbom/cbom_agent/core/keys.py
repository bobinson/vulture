"""Keys and certificates: type and size only (design §5.6, D20, D25).

Private keys are loaded with `password=None` and `unsafe_skip_rsa_key_validation=True` (the
RSA consistency check is slow on large or hostile keys, and the key is never used). No key or
certificate bytes reach an item, a note or a log: evidence is the `-----BEGIN …-----` marker
of a PEM block, and an exception is reduced to its class name.

A key's use is not visible in the key itself, so key items carry `use_seen=False` (D34). A key
file named by a string literal in a source file (`readFileSync('keys/jwt.pub')`) is linked to
that file (`named_keys`), so it can take the use seen there.
"""

from __future__ import annotations

import base64
import binascii
import functools
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cbom_agent.core import vocab
from cbom_agent.core.model import CryptoItem, NotScanned
from cbom_agent.core.policy import UNKNOWN
from shared.crypto.pem import BEGIN, DASHES, END, PemBlock, iter_pem_blocks
from shared.tools.file_scanner import read_bytes_safe

if TYPE_CHECKING:  # pragma: no cover - annotations only; `cryptography` loads on first use
    from cryptography import x509

KEY_SUFFIXES = frozenset({".pem", ".crt", ".cer", ".der", ".key", ".pub"})
MAX_KEY_FILE = 1024 * 1024
CERTIFICATE = "certificate"
CA = "ca"
_SKIP = {"unsafe_skip_rsa_key_validation": True}
_CERT_LABELS = frozenset({"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"})
_PRIVATE_LABELS = frozenset({"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"})
_PUBLIC_LABELS = frozenset({"PUBLIC KEY", "RSA PUBLIC KEY"})
_SSH_PREFIXES = (b"ssh-", b"ecdsa-sha2-")
_PEM_MARKER = BEGIN.encode()
_END_MARKER = END.encode()
_DASHES = DASHES.encode()
_SEQUENCE = 0x30
_LONG_FORM = 0x80
_MAX_LENGTH_BYTES = 4
_INTEGER = 0x02
_CONTENT_TAGS = frozenset({_INTEGER, _SEQUENCE})  # INTEGER (private keys), SEQUENCE (SPKI, X.509)
_EXPLICIT_VERSION = 0xA0  # [0] EXPLICIT: a certificate's version
_SIGN_BIT = 0x80
_POSITIVE_FIRST = 0x7F
_PEM_COLUMNS = 64
# A PEM body counts as encoded material when one of its lines is base64 alone, or when it
# holds a base64 run this long (a key pasted as string literals, one quoted row per line).
# A marker in a string constant, a regex or placeholder text has neither (0110).
_BASE64_LINE = re.compile(rb"^[ \t]*[A-Za-z0-9+/=]+[ \t]*\r?$", re.MULTILINE)
_BASE64_RUN = re.compile(rb"[A-Za-z0-9+/]{16}")
# A legacy (RFC 1421) encrypted key names its family in its label; its size is not visible.
_LEGACY_ENCRYPTED = b"Proc-Type: 4,ENCRYPTED"
_LEGACY_FAMILIES = {"RSA PRIVATE KEY": "rsa", "EC PRIVATE KEY": vocab.EC, "DSA PRIVATE KEY": "dsa"}
# FFDH key algorithms: dhpublicnumber (X9.42) and dhKeyAgreement (PKCS #3), as dotted OIDs and as
# their DER encoding (tag and length included). `cryptography` warns on every FFDH key object it
# builds, so an FFDH key is typed from its bytes and never built (round 3d).
_FFDH_DOTTED = frozenset({"1.2.840.10046.2.1", "1.2.840.113549.1.3.1"})
_FFDH_OIDS = frozenset({bytes.fromhex("06072a8648ce3e0201"), bytes.fromhex("06092a864886f70d010301")})
_TBS_FIELDS_BEFORE_KEY = 5  # serial, signature, issuer, validity, subject
# Signature algorithms of certificates: OID -> (signature family, hash family or None).
_SIGNATURE_OIDS: dict[str, tuple[str, str | None]] = {
    "1.2.840.113549.1.1.4": ("rsa", "md5"), "1.2.840.113549.1.1.5": ("rsa", "sha-1"),
    "1.2.840.113549.1.1.11": ("rsa", "sha-256"), "1.2.840.113549.1.1.12": ("rsa", "sha-384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha-512"), "1.2.840.113549.1.1.10": ("rsa", None),
    "1.2.840.10045.4.1": ("ecdsa", "sha-1"), "1.2.840.10045.4.3.2": ("ecdsa", "sha-256"),
    "1.2.840.10045.4.3.3": ("ecdsa", "sha-384"), "1.2.840.10045.4.3.4": ("ecdsa", "sha-512"),
    "1.3.101.112": ("eddsa", None), "1.3.101.113": ("eddsa", None),
    "1.2.840.10040.4.3": ("dsa", "sha-1"), "2.16.840.1.101.3.4.3.2": ("dsa", "sha-256"),
}

# A quoted path ending in a key suffix (`'./keys/jwt.pub'`, `"server.PEM"`), D34; a text
# without KEY_HINT holds none, so its lines are not searched for one.
_SUFFIX_NAMES = "|".join(sorted(s[1:] for s in KEY_SUFFIXES))
PATH_LITERAL = re.compile(
    r"(?P<q>['\"`])(?P<path>[\w./@+~-]{1,240}\.(?i:" + _SUFFIX_NAMES + r"))(?P=q)")
KEY_HINT = re.compile(r"\.(?i:" + _SUFFIX_NAMES + r")['\"`]")
_HERE = "./"

Describe = Callable[[Any], tuple[str, str | None]]
Place = tuple[str, int]


def _x509() -> Any:
    """`cryptography.x509`, imported on first use (not when the inventory is imported)."""
    from cryptography import x509

    return x509


def _serialization() -> Any:
    from cryptography.hazmat.primitives import serialization

    return serialization


def _size(key: Any) -> str:
    return str(key.key_size)


def _const(family: str, parameter: str | None) -> Describe:
    return lambda _key: (family, parameter)


@functools.cache
def _key_types() -> tuple[tuple[type, Describe], ...]:
    """Public key class -> (family, parameter). Ordered, checked with isinstance (one pass)."""
    from cryptography.hazmat.primitives.asymmetric import (
        dsa,
        ec,
        ed448,
        ed25519,
        mldsa,
        mlkem,
        rsa,
        x448,
        x25519,
    )
    return (
        (rsa.RSAPublicKey, lambda k: ("rsa", _size(k))),
        (ec.EllipticCurvePublicKey, lambda k: (vocab.EC, vocab.curve(k.curve.name))),
        (ed25519.Ed25519PublicKey, _const("eddsa", "Ed25519")),
        (ed448.Ed448PublicKey, _const("eddsa", "Ed448")),
        (x25519.X25519PublicKey, _const("x25519", None)),
        (x448.X448PublicKey, _const("x448", None)),
        (dsa.DSAPublicKey, lambda k: ("dsa", _size(k))),
        (mldsa.MLDSA44PublicKey, _const("ml-dsa", "44")),
        (mldsa.MLDSA65PublicKey, _const("ml-dsa", "65")),
        (mldsa.MLDSA87PublicKey, _const("ml-dsa", "87")),
        (mlkem.MLKEM768PublicKey, _const("ml-kem", "768")),
        (mlkem.MLKEM1024PublicKey, _const("ml-kem", "1024")),
    )


@dataclass(slots=True)
class Found:
    """What one file gave: items and per-file notes (`NotScanned`)."""

    items: list[CryptoItem] = field(default_factory=list)
    notes: list[NotScanned] = field(default_factory=list)

    def extend(self, other: Found) -> None:
        self.items.extend(other.items)
        self.notes.extend(other.notes)


@dataclass(frozen=True, slots=True)
class Site:
    """Where material was seen: root-relative path, line (0 = not text) and evidence."""

    path: str
    line: int
    evidence: str


def is_key_file(path: Path) -> bool:
    """A key or certificate file by name (§5.6); `.pub` covers `id_*.pub`."""
    return path.suffix.lower() in KEY_SUFFIXES


def _names(key_paths: Iterable[str]) -> dict[str, list[str]]:
    """Every spelling a literal may use for a key file: its root-relative path, and each
    suffix of two or more whole segments (`keys/jwt.pub` for `config/keys/jwt.pub`)."""
    names: dict[str, list[str]] = {}
    for key in key_paths:
        parts = key.split("/")
        for start in range(max(len(parts) - 1, 1)):
            names.setdefault("/".join(parts[start:]), []).append(key)
    return names


def named_keys(literals: Iterable[tuple[str, str, int]],
               key_paths: Iterable[str]) -> Mapping[str, tuple[Place, ...]]:
    """Key file -> the places `(source path, line)` of the literals that name it (D34): the
    literal, once `./` is stripped, is the key's root-relative path, or holds a `/` and is a
    whole-segment suffix of it. One dict access per literal."""
    names = _names(key_paths)
    found: dict[str, set[Place]] = {}
    for literal, path, line in literals:
        for key in names.get(literal.removeprefix(_HERE), ()):
            found.setdefault(key, set()).add((path, line))
    return {key: tuple(sorted(places)) for key, places in found.items()}


def key_type(public_key: Any) -> tuple[str, str | None]:
    """(family, parameter) of a public key; `unknown` for a type not in the table."""
    for cls, describe in _key_types():
        if isinstance(public_key, cls):
            return describe(public_key)
    return UNKNOWN, None


def _key_family(family: str, signs: bool) -> str:
    """An `ec` key is ECDSA when it signs, else ECDH; any other family as given."""
    if family != vocab.EC:
        return family
    return "ecdsa" if signs else "ecdh"


def _signing(item: CryptoItem) -> CryptoItem:
    return replace(item, function=vocab.SIG, primitive="signature") if item.family == "rsa" else item


def _key_item(family: str, parameter: str | None, site: Site, kind: str = "key",
              *, signs: bool = False) -> CryptoItem:
    """A key. Its use is not visible (`use_seen=False`), so an `ec` key is ECDH and an RSA key
    establishes keys (§5.5) unless assembly infers its use (D34); a certificate's key signs
    (`signs`), so it is ECDSA or an RSA signature."""
    item = vocab.part(_key_family(family, signs), parameter, kind, site.path, site.line,
                      site.evidence)
    return _signing(item) if signs else replace(item, use_seen=False)


def _unknown(site: Site, function: str | None, reason: str, detail: str | None) -> Found:
    item = CryptoItem(UNKNOWN, None, None, function, "key", site.path, site.line, site.evidence)
    return Found([item], [NotScanned(site.path, reason, detail)])


def _failure(site: Site, exc: Exception, function: str | None = None) -> Found:
    reason = "encrypted" if isinstance(exc, TypeError) else "parse_error"
    return _unknown(site, function, reason, type(exc).__name__)


# ---------------------------------------------------------------- certificates


def _subject_key(cert: x509.Certificate) -> tuple[str, str | None]:
    oid = cert.public_key_algorithm_oid.dotted_string
    if oid in _FFDH_DOTTED:
        return "dh", ffdh_bits(_tbs_key(cert.tbs_certificate_bytes))
    found = vocab.alias(oid)
    return found if found else key_type(cert.public_key())


def _is_ca(cert: x509.Certificate) -> bool:
    """basicConstraints CA. Extensions that do not parse (a duplicate, say) are read as no
    CA, so a leaf with a bad extension is still inventoried by its key."""
    x509 = _x509()
    try:
        constraints = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS)
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        return False
    return bool(constraints.value.ca)


def _signature_algorithm(oid: str) -> tuple[str | None, str | None]:
    """(signature family, hash family) of a certificate's signature algorithm OID."""
    known = _SIGNATURE_OIDS.get(oid)
    if known:
        return known
    found = vocab.alias(oid)
    return (found[0] if found else None), None


def _signature_parts(cert: x509.Certificate, key: CryptoItem, site: Site) -> Iterator[CryptoItem]:
    """The signature algorithm and its hash. The signature is sized only when self-signed (the
    signer's key is then visible); a signature whose signer is not visible is left out rather
    than guessed, so it cannot turn a classified key into `unknown`."""
    family, digest = _signature_algorithm(cert.signature_algorithm_oid.dotted_string)
    if family and cert.issuer == cert.subject:
        yield _key_item(family, key.parameter, site, CERTIFICATE, signs=True)
    if digest:
        yield CryptoItem(digest, None, "hash", "hash", CERTIFICATE, site.path, site.line)


def _details(cert: x509.Certificate, ca: bool) -> tuple[tuple[str, str], ...]:
    """Sorted facts; `ca` only for a CA certificate, so a leaf's asset id is unchanged."""
    marker = ((CA, "true"),) if ca else ()
    return (*marker, ("not_valid_after", cert.not_valid_after_utc.isoformat()),
            ("not_valid_before", cert.not_valid_before_utc.isoformat()),
            ("oid", cert.public_key_algorithm_oid.dotted_string))


def certificate_item(cert: x509.Certificate, site: Site) -> CryptoItem:
    """One certificate: subject key, signature and hash as parts (rule C1); a self-signed CA
    is `ca_root` (rule C2); any CA certificate (basicConstraints CA) has `details["ca"]`."""
    ca = _is_ca(cert)
    kind = "ca_root" if ca and cert.issuer == cert.subject else CERTIFICATE
    key = _key_item(*_subject_key(cert), site, CERTIFICATE, signs=True)
    parts = (key, *_signature_parts(cert, key, site))
    return CryptoItem(key.family, key.parameter, "signature", CERTIFICATE, kind, site.path,
                      site.line, site.evidence, parts=parts, details=_details(cert, ca))


def _content(der: bytes, at: int) -> tuple[int, int]:
    """(start, length) of the contents of the DER element at `at`; IndexError past the data."""
    first = der[at + 1]
    if first < _LONG_FORM:
        return at + 2, first
    start = at + 2 + first - _LONG_FORM
    if first - _LONG_FORM > _MAX_LENGTH_BYTES or start > len(der):
        raise IndexError(at)
    return start, int.from_bytes(der[at + 2:start])


def _after(der: bytes, at: int) -> int:
    """Where the DER element that follows the one at `at` starts."""
    start, length = _content(der, at)
    return start + length


def _past_version(tbs: bytes, at: int) -> int:
    """`at` (a TBSCertificate's first field), stepped past the optional `[0]` version."""
    return _after(tbs, at) if tbs[at] == _EXPLICIT_VERSION else at


def _serial_at(der: bytes) -> tuple[int, int]:
    """(start, length) of a certificate's serial INTEGER: the Certificate SEQUENCE, its
    TBSCertificate SEQUENCE, an optional `[0]` version, then the INTEGER. IndexError or
    ValueError when `der` is not shaped so."""
    tbs, _ = _content(der, 0)
    at = _past_version(der, _content(der, tbs)[0])
    if (der[0], der[tbs], der[at]) != (_SEQUENCE, _SEQUENCE, _INTEGER):
        raise ValueError("not a certificate")
    return _content(der, at)


def _tbs_key(tbs: bytes) -> bytes:
    """The SubjectPublicKeyInfo of a TBSCertificate `cryptography` has parsed (so well formed):
    the field after the optional version and the five before the key."""
    at = _past_version(tbs, _content(tbs, 0)[0])
    for _ in range(_TBS_FIELDS_BEFORE_KEY):
        at = _after(tbs, at)
    return tbs[at:_after(tbs, at)]


def _ffdh_prime_bits(der: bytes) -> str | None:
    """See `ffdh_bits`. Both key forms open with a SEQUENCE; PKCS #8 has a version INTEGER
    first; then the AlgorithmIdentifier (OID, parameters); p is the parameters' first INTEGER."""
    at = _content(der, 0)[0]
    algorithm = _content(der, _after(der, at) if der[at] == _INTEGER else at)[0]
    parameters = _after(der, algorithm)
    if der[algorithm:parameters] not in _FFDH_OIDS:
        return None
    prime = _content(der, _content(der, parameters)[0])
    return str(int.from_bytes(der[prime[0]:prime[0] + prime[1]]).bit_length())


def ffdh_bits(der: bytes) -> str | None:
    """The size of the FFDH key in `der` (a SubjectPublicKeyInfo or a PKCS #8 private key): the
    bit length of its prime p. None when `der` holds no FFDH key or is not DER."""
    try:
        return _ffdh_prime_bits(der)
    except (IndexError, ValueError):
        return None


def _not_positive(der: bytes, start: int, length: int) -> bool:
    """A negative serial (sign bit set) or a zero one (one zero byte)."""
    return length > 0 and (der[start] >= _SIGN_BIT or (der[start] == 0 and length == 1))


def positive_serial(der: bytes) -> bytes:
    """`der` with its serial made positive when it is zero or negative, else `der` itself (also
    when it is not a certificate). Only the serial's first byte changes, to a value below the
    sign bit and above zero, so the length and every other field stay as they are."""
    try:
        start, length = _serial_at(der)
        if not _not_positive(der, start, length):
            return der
    except (IndexError, ValueError):
        return der
    return der[:start] + bytes([der[start] & _POSITIVE_FIRST or 1]) + der[start + 1:]


def _pem_body(pem: bytes) -> tuple[int, int]:
    """(start, end) of a PEM block's body: after its BEGIN marker, before its END marker (the
    markers may share a line with the body: `cryptography` parses that too)."""
    return pem.find(_DASHES, len(_PEM_MARKER)) + len(_DASHES), pem.rfind(_END_MARKER)


def _pem_der(pem: bytes) -> bytes:
    """The DER inside one PEM block: the base64 of its body (RFC 1421 header lines skipped), or
    b"" when that is not base64."""
    start, end = _pem_body(pem)
    body = b"".join(line for line in pem[start:end].splitlines() if b":" not in line)
    try:
        return base64.b64decode(body)
    except binascii.Error:
        return b""


def _pem_with(pem: bytes, der: bytes) -> bytes:
    """`pem` with its body replaced by `der` (64-column base64), its markers kept."""
    start, end = _pem_body(pem)
    body = base64.b64encode(der)
    rows = b"\n".join(body[i:i + _PEM_COLUMNS] for i in range(0, len(body), _PEM_COLUMNS))
    return pem[:start] + b"\n" + rows + b"\n" + pem[end:]


def _as_is(data: bytes) -> bytes:
    return data


def _same(_data: bytes, der: bytes) -> bytes:
    return der


# Loader -> the DER it parses: the data itself, or the body of a PEM block. (The OpenSSH loader
# is not here: an OpenSSH key is never FFDH.)
_TO_DER: dict[str, Callable[[bytes], bytes]] = {
    **dict.fromkeys(("load_der_x509_certificate", "load_der_private_key", "load_der_public_key"),
                    _as_is),
    **dict.fromkeys(("load_pem_x509_certificate", "load_pem_private_key", "load_pem_public_key"),
                    _pem_der),
}
# Certificate loader -> its input rebuilt around another DER.
_REBUILD: dict[str, Callable[[bytes, bytes], bytes]] = {
    "load_der_x509_certificate": _same,
    "load_pem_x509_certificate": _pem_with,
}


def _load_certificate(loader: str, data: bytes) -> Any:
    """The certificate in `data`. `cryptography` raises a deprecation warning on a serial that
    is zero or negative; the inventory never reads the serial, so such a certificate is given
    to the same loader with its serial made positive. No warning is raised and no process-wide
    warning filter is touched, so scans running at the same time cannot race (round 3d)."""
    der = _TO_DER[loader](data)
    fixed = positive_serial(der)
    return getattr(_x509(), loader)(data if fixed is der else _REBUILD[loader](data, fixed))


def _certificate(loader: str, data: bytes, site: Site) -> Found:
    """`loader`: the name of a `cryptography.x509` certificate loader."""
    try:
        return Found([certificate_item(_load_certificate(loader, data), site)])
    except Exception as exc:  # unparseable material is listed, never fatal
        return _failure(site, exc, CERTIFICATE)


# ---------------------------------------------------------------- keys


def _ffdh(loader: str, data: bytes) -> tuple[str, str | None] | None:
    """("dh", size) when `data` holds an FFDH key, read from its bytes (never built)."""
    to_der = _TO_DER.get(loader)
    bits = ffdh_bits(to_der(data)) if to_der else None
    return ("dh", bits) if bits else None


def _private_type(loader: str, data: bytes) -> tuple[str, str | None]:
    key = getattr(_serialization(), loader)(data, None, **_SKIP)
    return key_type(key.public_key())


def _public_type(loader: str, data: bytes) -> tuple[str, str | None]:
    return key_type(getattr(_serialization(), loader)(data))


def _key(read: Callable[[str, bytes], tuple[str, str | None]], loader: str, data: bytes,
         site: Site) -> Found:
    """`loader`: the name of a `cryptography` key loader; `read` types the key it loads."""
    try:
        return Found([_key_item(*(_ffdh(loader, data) or read(loader, data)), site)])
    except Exception as exc:
        return _failure(site, exc)


_private = partial(_key, _private_type)
_public = partial(_key, _public_type)


def _encrypted(_data: bytes, site: Site) -> Found:
    return _unknown(site, None, "encrypted", None)


def _encrypted_of(family: str, _data: bytes, site: Site) -> Found:
    """A legacy encrypted key: typed by its label, its size unread (so still noted)."""
    return Found([_key_item(family, None, site)], [NotScanned(site.path, "encrypted", None)])


# PEM label -> reader: one dict access per block.
_PEM_READERS: dict[str, Callable[[bytes, Site], Found]] = {
    **dict.fromkeys(_CERT_LABELS, partial(_certificate, "load_pem_x509_certificate")),
    **dict.fromkeys(_PRIVATE_LABELS, partial(_private, "load_pem_private_key")),
    **dict.fromkeys(_PUBLIC_LABELS, partial(_public, "load_pem_public_key")),
    "OPENSSH PRIVATE KEY": partial(_private, "load_ssh_private_key"),
}


def _pem_reader(label: str) -> Callable[[bytes, Site], Found] | None:
    """The reader of a PEM label; any `ENCRYPTED` label is listed, never decrypted."""
    return _encrypted if "ENCRYPTED" in label else _PEM_READERS.get(label)


def _legacy_reader(label: str, pem: bytes) -> Callable[[bytes, Site], Found] | None:
    """The reader of a legacy encrypted key whose label names its family, else None."""
    family = _LEGACY_FAMILIES.get(label)
    return partial(_encrypted_of, family) if family and _LEGACY_ENCRYPTED in pem else None


def has_body(pem: bytes) -> bool:
    """Whether a block holds encoded material between its markers (see `_BASE64_LINE`)."""
    start, end = _pem_body(pem)
    body = pem[start:end]
    return bool(_BASE64_LINE.search(body) or _BASE64_RUN.search(body))


def _from_block(block: PemBlock, path: str) -> Found:
    site = Site(path, block.line, block.marker)
    if block.pem is None:
        return Found(notes=[NotScanned(path, "pem_block_too_large", None)])
    if not has_body(block.pem):
        return Found()
    reader = _reader_for(block.label, block.pem)
    return reader(block.pem, site) if reader else Found()


def _reader_for(label: str, pem: bytes) -> Callable[[bytes, Site], Found] | None:
    return _legacy_reader(label, pem) or _pem_reader(label)


def scan_pem_text(text: str, path: str) -> Found:
    """Every key and certificate block in a text (a key file or any scanned text file)."""
    found = Found()
    for block in iter_pem_blocks(text):
        found.extend(_from_block(block, path))
    return found


# ---------------------------------------------------------------- binary and OpenSSH files


def _first_of(readers: Iterable[Callable[[], Found]]) -> Found:
    """The first reader whose result is not unknown; else the last result."""
    found = Found()
    for read in readers:
        found = read()
        if found.items and found.items[0].family != UNKNOWN:
            return found
    return found


def _der(data: bytes, path: str) -> Found:
    site = Site(path, 0, "")
    return _first_of((
        partial(_certificate, "load_der_x509_certificate", data, site),
        partial(_private, "load_der_private_key", data, site),
        partial(_public, "load_der_public_key", data, site),
    ))


def _ssh_public(data: bytes, path: str) -> Found:
    line = data.strip().split(b"\n", 1)[0]
    return _public("load_ssh_public_key", line, Site(path, 0, ""))


def unread_reason(path: Path, max_size: int) -> str:
    """Why a capped read gave nothing: over `max_size`, else unreadable (§5.14)."""
    try:
        return "too_large" if path.stat().st_size > max_size else "unreadable"
    except OSError:
        return "unreadable"


def der_shaped(data: bytes) -> bool:
    """DER structure: a SEQUENCE tag (0x30) and a well-formed length. A long form (1-4 length
    bytes, all present) need not fit the file: a truncated key is still key material (F9). A
    short form, which text starting with `0` also has, must fit the file and open with the
    INTEGER or SEQUENCE every key and certificate starts with."""
    if len(data) < 2 or data[0] != _SEQUENCE:
        return False
    first = data[1]
    if first < _LONG_FORM:
        return _short_form(data, first)
    count = first - _LONG_FORM
    return 0 < count <= _MAX_LENGTH_BYTES and len(data) >= 2 + count


def _short_form(data: bytes, length: int) -> bool:
    return 0 < length <= len(data) - 2 and data[2] in _CONTENT_TAGS


def scan_key_file(path: Path, rel: str) -> Found:
    """One key or certificate file: PEM text, an OpenSSH public key or DER (§5.6). A file
    with none of these structures is not key material (a text secret named `*.key`): it
    gives nothing, not even a note."""
    data = read_bytes_safe(path, MAX_KEY_FILE)
    if data is None:
        return Found(notes=[NotScanned(rel, unread_reason(path, MAX_KEY_FILE), None)])
    if _PEM_MARKER in data:
        return scan_pem_text(data.decode("utf-8", errors="replace"), rel)
    if data.lstrip().startswith(_SSH_PREFIXES):
        return _ssh_public(data, rel)
    return _der(data, rel) if der_shaped(data) else Found()

