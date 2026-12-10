"""Feature 0111, owner 2026-12-11: the 0111 catalog entries never make a folder a vendored copy.

`vulture check --types cbom` on a repository with two subfolders whose own `package.json`
names a catalogued library: `lib/elliptic` (a 0111 entry, `vendors: false`) is scanned as app
code; `lib/forge` (`node-forge`, an 0110 entry) is still a vendored copy (D33 b), not scanned.
"""

from __future__ import annotations

import json
from pathlib import Path

from e2e.test_check_engine import _check, _offline_env, _scanned  # noqa: F401  (autouse)

FILES = {
    "app.js": 'const crypto = require("crypto");\ncrypto.createHash("md5");\n',
    "lib/elliptic/package.json": json.dumps({"name": "elliptic", "version": "6.5.7"}),
    "lib/elliptic/hash.js": 'const crypto = require("crypto");\ncrypto.createHash("sha1");\n',
    "lib/forge/package.json": json.dumps({"name": "node-forge", "version": "1.3.1"}),
    "lib/forge/hash.js": 'const crypto = require("crypto");\ncrypto.createHash("sha1");\n',
}


def test_a_0111_library_folder_is_scanned_an_0110_one_stays_vendored(capsys, neutral_dir: Path,
                                                                     ) -> None:
    root = neutral_dir / "repo"
    for rel, text in FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    code, report, _ = _check(capsys, root, "--document")
    assert code == 0
    scanned = _scanned(report, root)
    assert "lib/elliptic/hash.js" in scanned
    assert "lib/forge/hash.js" not in scanned
    names = {c.get("name"): c for c in report["documents"]["cbom"]["cyclonedx"]["components"]
             if c.get("type") == "library"}
    assert "elliptic" not in names
    assert names["node-forge"]["properties"] == [
        {"name": "vulture:vendored_path", "value": "lib/forge"},
        {"name": "vulture:crypto_library", "value": "true"}]
