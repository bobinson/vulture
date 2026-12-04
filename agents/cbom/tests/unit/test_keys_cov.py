"""0110 coverage: a key file the capped read cannot return is listed with the reason the
text files use (`too_large` / `unreadable`), and importing the inventory leaves
`cryptography` unloaded until a key is read."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from cbom_agent.core import keys
from cbom_agent.core.analyze import CbomConfig, analyze

PEM = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"


@pytest.fixture
def root() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="cbomkeys-") as base:
        path = Path(base).resolve() / "repo"
        path.mkdir()
        yield path


def _write(root: Path, rel: str, data: bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_an_unreadable_key_file_is_listed_unreadable(root: Path, monkeypatch) -> None:
    path = _write(root, "certs/a.pem", PEM.encode())
    monkeypatch.setattr(keys, "read_bytes_safe", lambda _p, _cap: None)
    inv = analyze([path], root, CbomConfig())
    assert inv.items == []
    assert [(n.path, n.reason) for n in inv.not_scanned] == [("certs/a.pem", "unreadable")]


def test_an_oversized_key_file_is_listed_too_large(root: Path) -> None:
    path = _write(root, "certs/big.der", b"\0" * (keys.MAX_KEY_FILE + 1))
    inv = analyze([path], root, CbomConfig())
    assert [(n.path, n.reason) for n in inv.not_scanned] == [("certs/big.der", "too_large")]


def test_importing_the_inventory_does_not_import_cryptography() -> None:
    code = ("import sys, cbom_agent.offline_engine, cbom_agent.core.analyze\n"
            "print(any(m.split('.')[0] == 'cryptography' for m in sys.modules))\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True, timeout=60)
    assert out.stdout.strip() == "False"
