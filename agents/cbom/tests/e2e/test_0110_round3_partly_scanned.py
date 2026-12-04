"""0110 round 3, R6 (D35) E2E: `vulture check --types cbom` on a file with
long lines, through the real CBOM engine.

The engine skips each line over the 400-character cap and matches the others,
so a finding on a short line of that file is reported. D35 [U]:

- the JSON `not_scanned` entry stays (frozen F10 test,
  `test_check_engine.py:553`: reason `long_lines_skipped`) and gains
  `partial: true` and `lines_skipped: n`, n = the lines skipped in THAT file;
- stderr says `partly scanned: <path> (<n> long lines skipped)`, never
  `not scanned: <path> ...`;
- buckets do not change: the file is in `not_scanned`, not in `scanned`.

The engine records the count as `NotScanned(path, "long_lines_skipped",
str(n))` (`cbom_agent/core/analyze.py`); its `not_scanned` entry hands that
count to the runner as `detail` (the shape the agent result already uses).
[V] `lines_skipped` is an int, `partial` exactly `True`.

Every fixture is written into the neutral temp dir (D4).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

SCHEMA = "vulture-check/1"
RSA_ID = "cbom.key_establishment.rsa"
WIDE, OTHER = "app/wide.py", "app/legacy.py"

RSA_2048 = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "\n"
    "\n"
    "def make_key():\n"
    "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)
RSA_LINE = 5
# A long line carries a use of its own, so a match on it would show as a finding.
_LONG = ("    old = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # "
         + "x" * 420 + "\n")


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _assert_reached(root: Path, rels: set[str]) -> None:
    """§10 pre-scan check (D4): reached by the walker, not a test or generated file."""
    from shared.tools.file_scanner import (
        clear_caches,
        is_generated_file,
        is_test_file,
        walk_reaches,
    )

    for rel in rels:
        assert walk_reaches(root, root / rel), f"the walker does not reach {rel}"
        assert not is_test_file(Path(rel)) and not is_generated_file(Path(rel)), rel
    clear_caches()


def _check(capsys, root: Path) -> tuple[int, dict, list[str]]:
    from shared.offline.check import main

    capsys.readouterr()
    code = main(["--types", "cbom", "--root", str(root)])
    out, err = capsys.readouterr()
    report = json.loads(out)
    assert report["schema"] == SCHEMA
    return code, report, [line.strip() for line in err.splitlines()]


def _rel(raw: str, root: Path) -> str:
    path = Path(raw)
    if path.is_absolute():
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def _entry(report: dict, root: Path, rel: str) -> dict:
    rows = [e for e in report["not_scanned"] if _rel(e["path"], root) == rel]
    assert len(rows) == 1, (rel, report["not_scanned"])
    return rows[0]


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    """`app/wide.py`: an RSA-2048 use on a short line plus 3 long lines;
    `app/legacy.py`: a plain RSA-2048 file (positive control)."""
    root = neutral_dir / "repo"
    _write(root, WIDE, RSA_2048 + _LONG * 3)
    _write(root, OTHER, RSA_2048)
    _assert_reached(root, {WIDE, OTHER})
    return root


def test_long_lines_file_is_partly_scanned_with_its_count(capsys, repo) -> None:
    code, report, _ = _check(capsys, repo)
    assert code == 0
    entry = _entry(report, repo, WIDE)
    assert entry["reason"] == "long_lines_skipped"
    assert entry.get("partial") is True, entry
    assert entry.get("lines_skipped") == 3, entry
    assert type(entry["lines_skipped"]) is int, entry


def test_note_says_partly_scanned(capsys, repo) -> None:
    _, _, err = _check(capsys, repo)
    assert f"partly scanned: {WIDE} (3 long lines skipped)" in err, err
    assert not any(line.startswith(f"not scanned: {WIDE}") for line in err), err


def _rsa_lines(report: dict, root: Path, rel: str) -> list[int]:
    return [f["line_start"] for f in report["findings"]
            if _rel(f["file_path"], root) == rel and f["check_id"] == RSA_ID]


def test_short_lines_are_matched_long_lines_are_not(capsys, repo) -> None:
    """Guard: the file's RSA use on a short line is found; the uses on its long
    lines are not (frozen F10 rule)."""
    _, report, _ = _check(capsys, repo)
    assert _rsa_lines(report, repo, WIDE) == [RSA_LINE], report["findings"]


def test_buckets_unchanged(capsys, repo) -> None:
    """Guard: the partly scanned file stays in `not_scanned` only."""
    _, report, _ = _check(capsys, repo)
    scanned = {_rel(p, repo) for p in report["scanned"]}
    assert OTHER in scanned and WIDE not in scanned, scanned
    assert {_rel(e["path"], repo) for e in report["not_scanned"]} == {WIDE}
