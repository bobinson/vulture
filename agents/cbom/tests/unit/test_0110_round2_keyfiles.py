"""0110 round 2, #5 (RED): a key-named file is key material only with key structure (§5.6).

Found by scanning juice-shop: short text secrets named `ctf.key` and `premium.key` became
"UNKNOWN key establishment" items and findings, because a key-suffix file with no PEM marker
and no OpenSSH prefix fell through to the DER readers, which fail on anything.

Pinned here: a `*.key` / `.pem` / `.crt` / `.cer` / `.der` / `.pub` file counts only with
structure: a PEM marker, DER (first byte 0x30, a SEQUENCE), or an OpenSSH prefix. Anything
else gives no item, no finding and no `not_scanned` entry: it is a skipped file. Encrypted
or damaged real keys still give an `unknown` item and a note (F9); those are guards here.

[V] A text file whose first byte is ASCII `0` (0x30) is not pinned either way: whether its
next byte reads as a valid DER length is the builder's call. The negatives below never start
with 0x30.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

ser = serialization
CONTROL = "keys/control.pem"

# Structureless content, the shape found in juice-shop (values written for this test).
TEXT_SECRETS: dict[str, bytes] = {
    "ctf.key": b"TRwzkRJnHOTckssAeyJbysWgP!Qc2T\n",
    "encryptionkeys/premium.key": b"1337133713371337.EA99A61D92D2955B1E9285B55BF2AD42\n",
    "config/notes.pem": b"remember to rotate the staging password next week\n",
    "config/token.pub": b"public token for the ssh-deploy bot: abcdef0123456789\n",
    "config/readme.crt": b"Ask the platform team for the real certificate.\n",
    "config/blob.der": bytes([0x00, 0x01, 0x02]) + bytes(range(3, 200)),
    "config/empty.key": b"",
    "config/spaces.key": b"   \n\t\n",
}

# --------------------------------------------------------------------------- helpers


@pytest.fixture(scope="module")
def rsa_key() -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _put(root: Path, rel: str, data: bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _pem_private(key: Any) -> bytes:
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def _scan(root: Path) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def _items(inv: Any, rel: str) -> list[Any]:
    return [i for i in inv.items if i.path == rel]


def _notes(inv: Any, rel: str) -> list[Any]:
    return [n for n in inv.not_scanned if n.path == rel]


def _control(inv: Any) -> None:
    """The real key beside the text files is inventoried: the keys detector ran."""
    assert [i.family for i in _items(inv, CONTROL)] == ["rsa"], inv.items


# --------------------------------------------------------------------------- not key material


@pytest.mark.parametrize("rel", sorted(TEXT_SECRETS), ids=sorted(TEXT_SECRETS))
def test_structureless_key_named_file_is_skipped(neutral_dir: Path, rsa_key: Any,
                                                 rel: str) -> None:
    root = _root(neutral_dir)
    _put(root, rel, TEXT_SECRETS[rel])
    _put(root, CONTROL, _pem_private(rsa_key))
    inv, out = _scan(root)
    _control(inv)
    assert not _items(inv, rel), [(i.family, i.function) for i in _items(inv, rel)]
    assert not _notes(inv, rel), _notes(inv, rel)
    assert not [f for f in out.findings if f["file_path"] == rel]
    assert rel not in {s["path"] for s in out.pqc_readiness["incomplete_sources"]}


def test_juice_shop_shape_raises_nothing(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    for rel in ("ctf.key", "encryptionkeys/premium.key"):
        _put(root, rel, TEXT_SECRETS[rel])
    inv, out = _scan(root)
    assert inv.items == []
    assert inv.not_scanned == []
    assert out.findings == []
    assert out.pqc_readiness["in_scope_total"] == 0
    assert out.pqc_readiness["counts"]["unknown"] == 0
    assert out.score == 100


# --------------------------------------------------------------------------- key material (guards)


def _damaged_pem() -> bytes:
    body = base64.encodebytes(b"definitely not a PKCS#8 structure" * 3).decode()
    return f"-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n".encode()


def test_damaged_pem_key_stays_unknown(neutral_dir: Path) -> None:
    """F9 guard: a PEM marker is structure; a body that does not parse is an unknown key."""
    root = _root(neutral_dir)
    _put(root, "keys/broken.key", _damaged_pem())
    inv, _ = _scan(root)
    items = _items(inv, "keys/broken.key")
    assert [i.family for i in items] == ["unknown"]
    assert _notes(inv, "keys/broken.key")


def test_damaged_der_key_stays_unknown(neutral_dir: Path) -> None:
    """F9 guard: a SEQUENCE tag with a well-formed length is structure, even when the content
    is not a key."""
    root = _root(neutral_dir)
    _put(root, "keys/broken.key", b"\x30\x82\x01\x00" + b"\x00" * 64)
    inv, _ = _scan(root)
    assert [i.family for i in _items(inv, "keys/broken.key")] == ["unknown"]


def test_encrypted_key_stays_unknown(neutral_dir: Path, rsa_key: Any) -> None:
    root = _root(neutral_dir)
    _put(root, "keys/locked.key", rsa_key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"pw-123456")))
    inv, _ = _scan(root)
    assert [i.family for i in _items(inv, "keys/locked.key")] == ["unknown"]
    assert [n.reason for n in _notes(inv, "keys/locked.key")] == ["encrypted"]


@pytest.mark.parametrize("form", ["der", "pem", "ssh_public", "ssh_private"])
def test_structured_key_files_are_read(neutral_dir: Path, rsa_key: Any, form: str) -> None:
    root = _root(neutral_dir)
    ed = ed25519.Ed25519PrivateKey.generate()
    data = {
        "der": rsa_key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                     ser.NoEncryption()),
        "pem": _pem_private(rsa_key),
        "ssh_public": ed.public_key().public_bytes(ser.Encoding.OpenSSH,
                                                   ser.PublicFormat.OpenSSH),
        "ssh_private": ed.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH,
                                        ser.NoEncryption()),
    }[form]
    rel = {"ssh_public": "deploy/id_ed25519.pub"}.get(form, f"keys/signing.{form[:3]}.key")
    _put(root, rel, data)
    inv, _ = _scan(root)
    items = _items(inv, rel)
    assert len(items) == 1 and items[0].family != "unknown", [(i.family, i.parameter) for i in items]
    assert not _notes(inv, rel)
