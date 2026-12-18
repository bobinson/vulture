"""0108 S7 E2E: a baseline over the real cwe engine (design §4.9; review focus 1 and 5).

The fixture repository holds one file with two high cwe findings of one check
(certificate validation turned off), 44 lines apart:

1. ``vulture check --types cwe --write-baseline b`` -> exit 1 (cwe blocks at
   high; the verdict is computed as usual) and ``b`` is written;
2. the same run with ``--baseline b`` -> exit 0, every row ``baseline: true``;
3. one line holding a third high of the same check is inserted midway, far
   from both old findings, so only the second one moves, by one line, and the
   moved-row limit cannot apply -> exit 1, and only the new row is
   ``baseline: false``;
4. the untouched fixture copied to a second folder (another checkout path)
   and run with ``--baseline b`` -> exit 0, every old finding matches: the
   fingerprint is over the root-relative path, so a baseline written on a
   laptop matches in CI.

In process (``shared.offline.check.main``). ``b`` lives outside the
repository. Skips only through ``requires_engine("cwe")`` (a fast rollback of
the cwe engine).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine

CHECK = "cwe.plaintext_transmission.certificate_validation_disabled"
FILLER = [f"# filler line {i}" for i in range(40)]
LINES = [
    "import ssl",
    "",
    "",
    "def first():",
    "    return ssl._create_unverified_context()",  # line 5
    *FILLER,
    "",
    "",
    "def second():",
    "    return ssl._create_unverified_context()",  # line 49
    "",
]
FIRST, SECOND = 5, 49
MIDWAY = 26  # the inserted line's number: 21 lines after FIRST, 23 before SECOND
INSERTED = "CTX = ssl._create_unverified_context()"


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """No VULTURE_* setting of the developer's shell changes what runs."""
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def base() -> Iterator[Path]:
    """A temp folder with no ``tests`` part (D4), holding ``repo/app.py``."""
    folder = Path(tempfile.mkdtemp(prefix="vulture-s7-")).resolve()
    assert "tests" not in folder.parts
    (folder / "repo").mkdir()
    (folder / "repo" / "app.py").write_text("\n".join(LINES), encoding="utf-8")
    yield folder
    shutil.rmtree(folder, ignore_errors=True)


def _check(capsys: pytest.CaptureFixture, root: Path, *extra: str) -> tuple[int, dict, str]:
    """``vulture check --types cwe --root <root> <extra>`` in process."""
    from shared.offline.check import main
    from shared.tools.file_scanner import clear_caches

    capsys.readouterr()
    try:
        code = main(["--types", "cwe", "--root", str(root), *extra])
    finally:
        clear_caches()
    out, err = capsys.readouterr()
    text = f"exit {code}\nstdout:\n{out}\nstderr:\n{err}"
    assert out.lstrip().startswith("{"), f"no JSON report on stdout:\n{text}"
    return code, json.loads(out), text


def _ours(report: dict) -> list[dict]:
    """The rows of the fixture's check, in report order."""
    return [f for f in report["findings"] if f.get("check_id") == CHECK]


def _insert_midway(root: Path) -> None:
    path = root / "app.py"
    lines = path.read_text(encoding="utf-8").split("\n")
    lines.insert(MIDWAY - 1, INSERTED)
    path.write_text("\n".join(lines), encoding="utf-8")


def test_a_baseline_lets_only_the_new_finding_block(
    capsys: pytest.CaptureFixture, base: Path
) -> None:
    requires_engine("cwe")
    root, copy = base / "repo", base / "moved" / "checkout"
    target = base / "vulture-baseline.json"

    code, report, text = _check(capsys, root)
    assert code == 1, text
    assert [(f["line_start"], f["severity"]) for f in _ours(report)] == [
        (FIRST, "high"),
        (SECOND, "high"),
    ], text

    code, report, text = _check(capsys, root, "--write-baseline", str(target))
    assert (code, report["verdict"]) == (1, "blocked"), text
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["schema"] == "vulture-baseline/1"
    assert sorted(line for lines in written["fingerprints"].values() for line in lines) == sorted(
        f["line_start"] or 0 for f in report["findings"]
    )
    shutil.copytree(root, copy)

    code, report, text = _check(capsys, root, "--baseline", str(target))
    assert (code, report["verdict"]) == (0, "pass"), text
    assert report["findings"] and all(f["baseline"] is True for f in report["findings"]), text
    assert report["baseline"]["new"] == 0
    assert report["baseline"]["stale"] == 0

    _insert_midway(root)
    code, report, text = _check(capsys, root, "--baseline", str(target))
    assert (code, report["verdict"]) == (1, "blocked"), text
    assert [(f["line_start"], f["baseline"]) for f in _ours(report)] == [
        (FIRST, True),
        (MIDWAY, False),
        (SECOND + 1, True),
    ], text
    assert [f for f in report["findings"] if not f["baseline"]] == [_ours(report)[1]], text
    assert report["baseline"]["new"] == 1

    code, report, text = _check(capsys, copy, "--baseline", str(target))
    assert (code, report["verdict"]) == (0, "pass"), text
    assert report["findings"] and all(f["baseline"] is True for f in report["findings"]), text
    assert report["baseline"] == {
        "path": str(target),
        "matched": len(report["findings"]),
        "new": 0,
        "stale": 0,
    }
