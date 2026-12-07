"""Fixtures for the 0110 shared offline runner tests.

- `neutral_dir`: an empty temp dir whose path holds no `tests` part (D4).
- Every test runs with global and system git config switched off, so the
  developer's git setup never decides a result.
- Every test runs with outbound IP sockets refused AND recorded: `check` makes
  no network calls (D19), and a swallowed refusal still fails the test.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture
def neutral_dir() -> Iterator[Path]:
    base = Path(tempfile.mkdtemp(prefix="vcheck-"))
    assert "tests" not in base.parts
    assert_outside_git(base)
    yield base
    shutil.rmtree(base, ignore_errors=True)


def assert_outside_git(path: Path) -> None:
    """D4 / §10 neutrality: the temp dir must not sit inside a git work tree,
    or every "outside git" test would silently run inside one."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=30,
        )
    except FileNotFoundError:
        return
    assert proc.stdout.strip() != "true", f"{path} is inside a git work tree"


@pytest.fixture(autouse=True)
def _git_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[list]:
    attempts: list = []
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def _guard(real):
        def _connect(self, address):
            if self.family in (socket.AF_INET, socket.AF_INET6):
                attempts.append(address)
                raise OSError("network disabled in the 0110 offline tests")
            return real(self, address)
        return _connect

    def _no_lookup(*args, **kwargs):
        attempts.append(("getaddrinfo", args[:1]))
        raise OSError("name lookup disabled in the 0110 offline tests")

    monkeypatch.setattr(socket.socket, "connect", _guard(real_connect))
    monkeypatch.setattr(socket.socket, "connect_ex", _guard(real_connect_ex))
    monkeypatch.setattr(socket, "getaddrinfo", _no_lookup)
    yield attempts
    assert attempts == [], f"offline check opened a network connection: {attempts}"
