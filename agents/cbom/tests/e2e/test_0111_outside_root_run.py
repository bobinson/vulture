"""Feature 0111: a file outside the scanned root is never read.

Now that no folder is skipped (owner, 2026-12-11), the one file `analyze()` leaves out is a
path handed to it whose real place is outside the root (a symlink pointing out, or a path
elsewhere): it gives no item, while the app's own file still does.
"""

from __future__ import annotations

from pathlib import Path

from cbom_agent.core.analyze import CbomConfig, analyze

APP = 'const crypto = require("crypto");\ncrypto.createHash("sha1");\n'
OUTSIDE = 'const crypto = require("crypto");\ncrypto.createHash("md5");\n'


def test_a_file_outside_the_root_gives_no_item(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.js").write_text(APP, encoding="utf-8")
    outside = tmp_path / "elsewhere.js"
    outside.write_text(OUTSIDE, encoding="utf-8")
    (root / "linked.js").symlink_to(outside)
    files = [root / "app.js", root / "linked.js", outside]
    inv = analyze(files, root.resolve(), CbomConfig())
    assert {(i.path, i.family) for i in inv.items} == {("app.js", "sha-1")}
