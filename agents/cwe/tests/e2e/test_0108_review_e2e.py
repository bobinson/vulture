"""0108 review E2E: the review's fixes over the real cwe engine (design §4.2,
§4.9, §4.10, §7).

In process (``shared.offline.check.main``) on scratch trees outside any
repository of this checkout:

- an XML parse with no entity guard gives its CWE-611 row;
- a selected code file this user cannot read is listed ``unreadable``, the
  engine is ``partial`` and ``--write-baseline`` writes nothing;
- a gated full run that an ignore file empties is an error and keeps an
  existing baseline byte for byte;
- a ``--base`` change set that adds a ``pyvenv.cfg`` names it as a file that
  can hide findings;
- a ``--baseline`` that is a symlink is named by its target when the target
  changes.

Skips only through ``requires_engine("cwe")`` (a fast rollback of the cwe
engine).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine

XXE = "import xml.etree.ElementTree\n\n\ndef load(path):\n    return xml.etree.ElementTree.parse(path)\n"
TLS_OFF = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"
PLAIN = "def add(a, b):\n    return a + b\n"


@pytest.fixture(autouse=True)
def _no_vulture_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """No VULTURE_* setting of the developer's shell changes what runs."""
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def base() -> Iterator[Path]:
    """A temp folder with no ``tests`` part, outside any git work tree."""
    folder = Path(tempfile.mkdtemp(prefix="vulture-review-")).resolve()
    assert "tests" not in folder.parts
    yield folder
    for path in folder.rglob("*"):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)
    shutil.rmtree(folder, ignore_errors=True)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, env=env,
                   timeout=60)


def _repo(root: Path) -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    return root


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _check(capsys: pytest.CaptureFixture, root: Path, *extra: str) -> tuple[int, dict, str]:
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


def _cwe(report: dict) -> dict:
    [engine] = [e for e in report["engines"] if e["type"] == "cwe"]
    return engine


def test_an_unguarded_xml_parse_is_a_cwe_611_row(capsys: pytest.CaptureFixture, base: Path) -> None:
    requires_engine("cwe")
    root = base / "repo"
    _write(root, "loader.py", XXE)
    code, report, text = _check(capsys, root, "--exit-on", "none")
    rows = [(f["category"], f["file_path"], f["line_start"]) for f in report["findings"]
            if f.get("check_id") == "cwe.input_validation.xxe"]
    assert rows == [("CWE-611", "loader.py", 5)], text
    assert code == 0, text


def test_an_unreadable_code_file_makes_cwe_partial_and_refuses_the_baseline(
    capsys: pytest.CaptureFixture, base: Path
) -> None:
    requires_engine("cwe")
    root = base / "repo"
    _write(root, "app.py", TLS_OFF)
    hidden = _write(root, "hidden.py", PLAIN)
    hidden.chmod(0)
    assert not os.access(hidden, os.R_OK), "the test needs a file this user cannot read"
    target = base / "b.json"
    code, report, text = _check(capsys, root, "--write-baseline", str(target))
    assert {e["path"]: e["reason"] for e in report["not_scanned"]} == {"hidden.py": "unreadable"}, text
    assert _cwe(report)["status"] == "partial", text
    assert _cwe(report)["inventory"]["outside_file_set"] == 0, text
    assert (code, report["verdict"]) == (2, "error"), text
    assert not target.exists()
    assert "hidden.py (unreadable): make it readable" in text


def test_an_emptied_gated_run_keeps_the_good_baseline(capsys: pytest.CaptureFixture, base: Path) -> None:
    requires_engine("cwe")
    root = base / "repo"
    _write(root, "app.py", TLS_OFF)
    target = base / "b.json"
    code, report, text = _check(capsys, root, "--write-baseline", str(target))
    assert (code, report["verdict"]) == (1, "blocked"), text
    good = target.read_bytes()
    assert json.loads(good)["fingerprints"], text
    _write(root, ".vultureignore", "*\n")
    code, report, text = _check(capsys, root, "--write-baseline", str(target))
    assert (code, report["verdict"]) == (2, "error"), text
    assert target.read_bytes() == good
    assert "not written" in text


def test_a_pyvenv_cfg_added_in_a_change_set_is_named(capsys: pytest.CaptureFixture, base: Path) -> None:
    requires_engine("cwe")
    repo = _repo(base / "repo")
    _write(repo, "src/ok.py", PLAIN)
    _commit(repo, "base")
    _git(repo, "branch", "base")
    _write(repo, "src/app.py", TLS_OFF)
    _write(repo, "src/pyvenv.cfg", "home = /usr/bin\n")
    _commit(repo, "change")
    code, report, text = _check(capsys, repo, "--base", "base", "--exit-on", "medium")
    assert report["suppressors_changed"] == ["src/pyvenv.cfg"], text
    assert "note: this change edits files that can hide findings: src/pyvenv.cfg" in text
    assert report["files_selected"] == 0, text
    assert code == 0, text


def test_a_changed_target_of_a_linked_baseline_is_named(capsys: pytest.CaptureFixture, base: Path) -> None:
    requires_engine("cwe")
    repo = _repo(base / "repo")
    _write(repo, "app.py", TLS_OFF)
    first = base / "first.json"
    code, _report, text = _check(capsys, repo, "--write-baseline", str(first))
    assert code == 1, text
    data = repo / "data" / "base.json"
    data.parent.mkdir()
    shutil.copyfile(first, data)
    (repo / "link.json").symlink_to("data/base.json")
    _commit(repo, "base")
    data.write_text(json.dumps({"schema": "vulture-baseline/1", "tool_version": "x",
                                "fingerprints": {}}), encoding="utf-8")
    _git(repo, "add", "data/base.json")
    code, report, text = _check(capsys, repo, "--changed", "--baseline", str(repo / "link.json"))
    assert report["suppressors_changed"] == ["data/base.json"], text
    assert report["baseline"]["path"] == "link.json", text
