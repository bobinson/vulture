"""0108 review: starting ``vulture check`` loads no baseline-only module.

``tempfile`` (and with it ``shutil`` and ``random``) is needed only to write a
baseline, and the v2 fingerprint (``hashlib``) only to read or write one. A
hook with nothing to check paid about 6 ms for them on every start; they are
now imported where they are used.
"""

from __future__ import annotations

import json
import subprocess
import sys

from tests.unit.offline._support import SHARED_DIR, child_env

_PROBE = (
    "import sys, json; sys.path[:0] = [sys.argv[1]]; import shared.offline.check; "
    "print(json.dumps(sorted(sys.modules)))"
)
BASELINE_ONLY = ("tempfile", "shutil", "random", "hashlib", "shared.offline.fingerprint")


def test_importing_check_loads_no_baseline_only_module() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _PROBE, str(SHARED_DIR)],
        env=child_env(), capture_output=True, text=True, timeout=120, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    loaded = set(json.loads(proc.stdout))
    assert sorted(loaded & set(BASELINE_ONLY)) == []
