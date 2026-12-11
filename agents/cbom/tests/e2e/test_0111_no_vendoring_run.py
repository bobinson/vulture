"""Feature 0111, owner 2026-12-11: no folder named after a crypto library is skipped.

`vulture check --types cbom` on a repository with two subfolders whose own `package.json`
names a catalogued library: `lib/elliptic` (a 0111 entry) and `lib/forge` (`node-forge`, an
0110 entry). Both folders are read like the app's own code, and each library is still listed
once with `vulture:vendored_path` (D33 b).
"""

from __future__ import annotations

import json
from pathlib import Path

from e2e.test_check_engine import (  # noqa: F401  (autouse)
    _check,
    _not_scanned,
    _offline_env,
    _scanned,
)

FILES = {
    "app.js": 'const crypto = require("crypto");\ncrypto.createHash("md5");\n',
    "lib/elliptic/package.json": json.dumps({"name": "elliptic", "version": "6.5.7"}),
    "lib/elliptic/hash.js": 'const crypto = require("crypto");\ncrypto.createHash("sha1");\n',
    "lib/forge/package.json": json.dumps({"name": "node-forge", "version": "1.3.1"}),
    "lib/forge/hash.js": 'const crypto = require("crypto");\ncrypto.createHash("sha1");\n',
}


def _vendored(folder: str) -> list[dict]:
    return [{"name": "vulture:vendored_path", "value": folder},
            {"name": "vulture:crypto_library", "value": "true"}]


def test_no_library_folder_is_skipped(capsys, neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    for rel, text in FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    code, report, _ = _check(capsys, root, "--document")
    assert code == 0
    code_files = {p for p in _scanned(report, root) if p.endswith(".js")}
    assert code_files == {"app.js", "lib/elliptic/hash.js", "lib/forge/hash.js"}
    assert not [p for p in _not_scanned(report, root) if p.endswith(".js")], report["not_scanned"]
    names = {c.get("name"): c for c in report["documents"]["cbom"]["cyclonedx"]["components"]
             if c.get("type") == "library"}
    assert names["node-forge"]["properties"] == _vendored("lib/forge")
    assert names["elliptic"]["properties"] == _vendored("lib/elliptic")
