"""0110 round 2, #6 (RED): a hash used inside HMAC is a MAC, not that hash (§5.5).

Found by scanning catalyst: `hmac.New(sha1.New, key)` for TOTP was counted as a SHA-1 hash
("broken SHA-1"). Pinned here: a hash match on a line that also holds `hmac.New(` /
`createHmac(` / `hmac.new(` / `hash_hmac(` / `Mac.getInstance("Hmac` / `HMAC(` is an item
with primitive `mac` and function `mac` (out of scope, no finding), family `hmac` or
`hmac-<hash>`, and is not counted as that hash. A hash elsewhere in the file, or on the next
line, is still a hash.

[V] The exact family spelling (`hmac` as the `py-hmac` row, or `hmac-sha-1`) and the class
of a MAC are the builder's call: only the `hmac` prefix, the function and the absence of a
hash item are pinned. Lines that hold a MAC marker but match no hash row today (Node
`createHmac('sha1')`, PHP `hash_hmac('sha1')`, Java `Mac.getInstance("HmacSHA1")`, Python
`hmac.new(..., hashlib.sha1)`) are guards: no hash item, nothing more.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.primitive, i.function) for i in inv.items]


def _hashes(items: list[Any]) -> list[Any]:
    return [i for i in items if i.function == "hash" or i.primitive == "hash"]


def _macs(items: list[Any]) -> list[Any]:
    return [i for i in items if i.function == "mac" and i.primitive == "mac"
            and _norm(i.family).startswith("hmac")]


GO_HEADER = "package mfa\n\nfunc code(key, msg []byte) []byte {\n"  # code from line 4

# --------------------------------------------------------------------------- Go (red)


@pytest.mark.parametrize(("call", "digest"), [
    ("\tmac := hmac.New(sha1.New, key)", "sha1"),
    ("\tmac := hmac.New(sha256.New, key)", "sha256"),
    ("\tmac := hmac.New(md5.New, key)", "md5"),
    ("\tmac := hmac.New(sha512.New, key)", "sha512"),
], ids=["sha1", "sha256", "md5", "sha512"])
def test_go_hmac_is_a_mac_not_a_hash(neutral_dir: Path, call: str, digest: str) -> None:
    root = _root(neutral_dir)
    _write(root, {"internal/auth/mfa/mfa.go": GO_HEADER + call + "\n\treturn nil\n}\n"})
    inv, out = _scan(root)
    items = _at(inv, "internal/auth/mfa/mfa.go", 4)
    assert not _hashes(items), _show(inv)
    macs = _macs(items)
    assert macs, _show(inv)
    assert {_norm(i.family) for i in macs} <= {"hmac", "hmac" + digest}, _show(inv)
    assert not [f for f in out.findings if f["line_start"] == 4]
    assert out.pqc_readiness["counts"]["broken"] == 0
    assert not sum(out.pqc_readiness["by_function"].get("hash", {}).values())


def test_hash_off_the_hmac_line_is_still_a_hash(neutral_dir: Path) -> None:
    """The MAC reading is per line: the plain hash on line 4 and the one on the line after
    the HMAC stay SHA-1 hashes."""
    root = _root(neutral_dir)
    rel = "internal/auth/mfa/mfa.go"
    _write(root, {rel: GO_HEADER + (
        "\tsum := sha1.Sum(msg)\n"
        "\tmac := hmac.New(sha1.New, key)\n"
        "\th := sha1.New()\n"
        "\treturn append(sum[:], mac.Sum(h.Sum(nil))...)\n}\n"
    )})
    inv, out = _scan(root)
    assert [i.family for i in _hashes(_at(inv, rel, 4))] == ["sha-1"], _show(inv)
    assert [i.family for i in _hashes(_at(inv, rel, 6))] == ["sha-1"], _show(inv)
    assert not _hashes(_at(inv, rel, 5)), _show(inv)
    assert _macs(_at(inv, rel, 5)), _show(inv)


def test_catalyst_shaped_totp(neutral_dir: Path) -> None:
    """Synthetic TOTP (RFC 6238 uses HMAC-SHA1): no SHA-1 hash, nothing broken, no finding."""
    root = _root(neutral_dir)
    rel = "internal/auth/mfa/totp.go"
    body = (
        "package mfa\n"
        "\n"
        "// totpCode computes an RFC 6238 code; HMAC-SHA1 is what authenticator apps expect.\n"
        "func totpCode(secret []byte, counter uint64) uint32 {\n"
        "\tvar msg [8]byte\n"
        "\tbinary.BigEndian.PutUint64(msg[:], counter)\n"
        "\tmac := hmac.New(sha1.New, secret)\n"
        "\tmac.Write(msg[:])\n"
        "\tsum := mac.Sum(nil)\n"
        "\toffset := sum[len(sum)-1] & 0x0f\n"
        "\treturn binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff\n"
        "}\n"
    )
    _write(root, {rel: body})
    inv, out = _scan(root)
    assert not _hashes([i for i in inv.items if i.path == rel]), _show(inv)
    assert _macs(_at(inv, rel, 7)), _show(inv)
    assert out.findings == []
    assert out.pqc_readiness["counts"]["broken"] == 0


def test_commented_hmac_line_gives_nothing(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "internal/auth/mfa/mfa.go"
    _write(root, {rel: GO_HEADER + "\t// mac := hmac.New(sha1.New, key)\n"
                                   "\tmac := hmac.New(sha256.New, key)\n\treturn nil\n}\n"})
    inv, _ = _scan(root)
    assert {i.line for i in inv.items if i.path == rel} == {5}, _show(inv)
    assert _macs(_at(inv, rel, 5)), _show(inv)


def test_hmac_in_a_test_file_is_not_inventoried(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    body = GO_HEADER + "\tmac := hmac.New(sha1.New, key)\n}\n"
    _write(root, {"internal/auth/mfa/mfa_test.go": body})
    inv, _ = _scan(root)
    assert inv.items == []


# --------------------------------------------------------------------------- other languages (guards)


@pytest.mark.parametrize(("rel", "code"), [
    ("web/otp.js", "const h = crypto.createHmac('sha1', secret).update(msg).digest();"),
    ("app/otp.py", "sig = hmac.new(secret, msg, hashlib.sha1).digest()"),
    ("app/otp_digestmod.py", "sig = hmac.new(secret, msg, digestmod=hashlib.sha256).hexdigest()"),
    ("src/Otp.php", "<?php $h = hash_hmac('sha1', $msg, $secret);"),
    ("src/main/java/app/Otp.java", 'Mac mac = Mac.getInstance("HmacSHA1");'),
], ids=["node", "python", "python-digestmod", "php", "java"])
def test_mac_marker_lines_are_never_a_hash(neutral_dir: Path, rel: str, code: str) -> None:
    root = _root(neutral_dir)
    _write(root, {rel: code + "\n"})
    inv, out = _scan(root)
    assert not _hashes(inv.items), _show(inv)
    assert out.pqc_readiness["counts"]["broken"] == 0
