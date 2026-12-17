"""0108 S12 E2E (R11, design §4.12): a file name that is not UTF-8 no longer fails finalize.

The fixture repository holds two files whose names are not UTF-8, written with
``os.fsencode`` names, so Python sees each through ``os.fsdecode`` as a lone
surrogate (byte 0xff -> ``\\udcff``):

- ``bad\\xff.py`` disables certificate validation: one high cwe finding;
- ``key\\xfe.py`` makes a 1024-bit RSA key: a cbom finding (and cwe's own).

At HEAD every path below failed in finalize with ``UnicodeEncodeError``
(``_assign_finding_id`` hashed ``raw.encode("utf-8")``):

- ``vulture check --types cwe,cbom`` (whole repository): exit 1 from cwe's
  gate, never 2, with both rows in the JSON. Calls ``requires_engine("cwe")``.
  It can pass only once the cwe engine (S3) and the per-engine gate (S5) exist.
- ``vulture check --types cbom``: exit 0 (cbom alerts, it does not block),
  engine ``complete``, the cbom row in the JSON.
- the server path, ``run_combined_audit`` with the LLM off on the same tree:
  it finalizes, and the row is in the ``result`` snapshot.

In every report the row keeps its name: the JSON carries the ``\\udcff``
escape, which ``json.loads`` gives back as the lone surrogate.

Skips: through ``requires_engine("cwe")`` (a fast rollback of the cwe engine),
and on a filesystem that refuses such a name (said in the skip reason).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine

BAD = os.fsdecode(b"bad\xff.py")  # "bad\udcff.py"
KEY = os.fsdecode(b"key\xfe.py")  # "key\udcfe.py"

TLS_OFF = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"
RSA_1024 = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "\n"
    "\n"
    "def make_key():\n"
    "    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
)
ID = re.compile(r"[0-9a-f]{32}")


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """No VULTURE_* setting of the developer's shell changes what runs."""
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def repo() -> Iterator[Path]:
    """The two-file repository, in a temp dir with no ``tests`` part (D4)."""
    assert BAD == "bad\udcff.py" and KEY == "key\udcfe.py", (
        "os.fsdecode does not use surrogateescape here"
    )
    base = Path(tempfile.mkdtemp(prefix="vulture-s12-"))
    root = base / "repo"
    root.mkdir()
    try:
        for name, text in ((BAD, TLS_OFF), (KEY, RSA_1024)):
            (root / name).write_text(text, encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        shutil.rmtree(base, ignore_errors=True)
        pytest.skip(f"this filesystem refuses a file name that is not UTF-8 ({exc!r})")
    assert sorted(os.listdir(root)) == sorted([BAD, KEY])
    yield root
    shutil.rmtree(base, ignore_errors=True)


# --- helpers --------------------------------------------------------------------


def _check(capsys: pytest.CaptureFixture, root: Path, types: str) -> tuple[int, dict, str]:
    """Run ``vulture check`` in process; the exit code, the report, and the text."""
    from shared.offline.check import main
    from shared.tools.file_scanner import clear_caches

    capsys.readouterr()
    try:
        code = main(["--types", types, "--root", str(root)])
    finally:
        clear_caches()
    out, err = capsys.readouterr()
    text = f"exit {code}\nstdout:\n{out}\nstderr:\n{err}"
    report = _json(out)
    if report is None:
        pytest.fail(f"no JSON report on stdout:\n{text}")
    return code, report, text


def _json(out: str) -> dict | None:
    try:
        return json.loads(out)
    except ValueError:
        return None


def _rows(findings: list[dict], name: str, engine: str) -> list[dict]:
    """The rows of ``engine`` (by check_id prefix) in the file named ``name``."""
    return [
        f
        for f in findings
        if Path(f.get("file_path", "")).name == name
        and str(f.get("check_id", "")).startswith(f"{engine}.")
    ]


def _engine(report: dict, type: str) -> dict:
    found = [e for e in report["engines"] if e["type"] == type]
    assert len(found) == 1, report["engines"]
    return found[0]


def _assert_kept(row: dict, name: str) -> None:
    """The row keeps its name (not rewritten) and has an id."""
    assert Path(row["file_path"]).name == name, row
    assert ID.fullmatch(str(row.get("id", ""))), row


def _server_result(root: Path) -> dict:
    """The ``result`` snapshot of an LLM-off cwe audit of ``root``; any raise fails."""
    from cwe_agent.config import ALL_CATEGORIES
    from cwe_agent.skills import SKILL_MAP
    from shared.audit_runner import run_combined_audit
    from shared.tools.file_scanner import clear_caches

    try:
        events = list(
            run_combined_audit(
                run_id="run-0108-s12-e2e",
                source_path=str(root),
                categories=list(ALL_CATEGORIES),
                skill_map=SKILL_MAP,
                use_llm=False,
                validate_use_llm=False,
            )
        )
    except Exception as exc:
        pytest.fail(f"run_combined_audit did not finalize: {exc!r}")
    finally:
        clear_caches()
    for event in events:
        lines = event.split("\n")
        if "event: result" in lines:
            return json.loads(next(line for line in lines if line.startswith("data:"))[5:])
    pytest.fail("no result event: " + " | ".join(e.split("\n", 1)[0] for e in events))


# --- vulture check ----------------------------------------------------------------


def test_check_cwe_cbom_blocks_on_the_cwe_row(capsys: pytest.CaptureFixture, repo: Path) -> None:
    requires_engine("cwe")
    code, report, text = _check(capsys, repo, "cwe,cbom")
    for type in ("cwe", "cbom"):
        assert _engine(report, type)["errors"] == [], text
    assert (code, report["verdict"]) == (1, "blocked"), text
    rows = _rows(report["findings"], BAD, "cwe")
    assert [r["severity"] for r in rows] == ["high"], text
    _assert_kept(rows[0], BAD)
    cbom = _rows(report["findings"], KEY, "cbom")
    assert cbom, text
    _assert_kept(cbom[0], KEY)


def test_check_cbom_alerts_on_the_row(capsys: pytest.CaptureFixture, repo: Path) -> None:
    code, report, text = _check(capsys, repo, "cbom")
    engine = _engine(report, "cbom")
    assert (engine["errors"], engine["status"]) == ([], "complete"), text
    assert (code, report["verdict"]) == (0, "pass"), text
    rows = _rows(report["findings"], KEY, "cbom")
    assert rows, text
    _assert_kept(rows[0], KEY)


# --- the server path -------------------------------------------------------------


def test_server_path_finalizes_with_the_row(repo: Path) -> None:
    result = _server_result(repo)
    rows = _rows(result.get("findings", []), BAD, "cwe")
    assert [r["severity"] for r in rows] == ["high"], result.get("findings")
    _assert_kept(rows[0], BAD)
    assert _rows(result["findings"], KEY, "cwe"), result["findings"]
