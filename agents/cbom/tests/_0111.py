"""Shared by the 0111 tests (secp256k1 signing through JS/TS blockchain and custody libraries)."""

from __future__ import annotations

import json

from cbom_agent.core import detect

# The 14 rows of plan §3.2.
ROWS_0111 = frozenset({
    "js-ethers-key", "js-viem-key", "js-evm-verify", "js-siwe-verify", "js-polkadot-keyring",
    "js-polkadot-secp256k1", "js-polkadot-secp256k1-key", "js-tsm-ecdsa-key",
    "js-tsm-ecdsa-sign", "js-noble-secp256k1", "js-noble-secp256k1-key", "js-elliptic-ec",
    "js-secp256k1-npm", "js-secp256k1-label",
})


def manifest(deps: dict[str, str]) -> str:
    """A root `package.json` naming `deps` (name -> version)."""
    return json.dumps({"name": "app", "version": "1.0.0", "dependencies": deps})


def row_hits(text: str, language: str) -> list[tuple[str, int]]:
    """(row id, line) of every hit of the line pass over `text`, in order."""
    return [(hit.row.id, hit.line) for hit in detect.scan_text(text, language).hits]
