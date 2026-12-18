"""0108 S3: selected files a skill engine did not read (design §4.2 step 7, §4.4; P17).

Measured, not declared: each selected file the engine did not read is

- outside the default scan set (an image, a lock file no skill took) -> counted
  in the engine's ``outside_file_set``, no entry;
- over ``VULTURE_MAX_FILE_SIZE`` -> ``not_scanned`` ``too_large``;
- minified by name or shape -> ``minified`` (``VULTURE_SCAN_MINIFIED=true``
  scans it);
- cut by ``VULTURE_MAX_FILES`` from a listing this engine's own skills
  received -> ``truncated``; the selection's own listing never counts, and a
  cut seen by one engine is never charged to another;
- anything else -> counted.

Each entry makes the engine ``partial``. The fake map's skill reads every file
``scan_code_files(root)`` gives, plus ``package-lock.json`` by name as
``dependency_check`` does. The cap cases run in a ``python -I`` child, because
``VULTURE_MAX_FILES`` is bound at import; one in-process case passes
``max_files`` itself.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.tools import run_scope
from shared.tools.file_scanner import (
    MAX_FILE_SIZE,
    clear_caches,
    read_file_safe,
    record_reads,
    recorded_reads,
    scan_all_files,
    scan_code_files,
)
from tests.support.fake_skills import register
from tests.unit.offline._support import SHARED_DIR, child_env, rels, run_check, write

LOCK = '{"name": "x", "lockfileVersion": 3, "packages": {}}\n'
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 64
MANIFESTS = frozenset({"package-lock.json"})


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


def reads_code_and_lock(source_path: str) -> list:
    """Reads every code file, and ``package-lock.json`` by name."""
    for path in scan_code_files(source_path):
        read_file_safe(path)
    for path in scan_code_files(source_path, frozenset({".json"}), extra_filenames=MANIFESTS):
        if path.name in MANIFESTS:
            read_file_safe(path)
    return []


def _engine(report: dict, kind: str) -> dict:
    found = [e for e in report["engines"] if e["type"] == kind]
    assert len(found) == 1, report["engines"]
    return found[0]


def _reasons(report: dict) -> dict[str, str]:
    return {e["path"]: e["reason"] for e in report["not_scanned"]}


def _argv(kind: str, root: Path, mode: str, rel_files: list[str]) -> list[str]:
    argv = ["--types", kind, "--root", str(root)]
    return argv + [str(root / rel) for rel in rel_files] if mode == "files" else argv


MODES = ["full", "files"]


@pytest.mark.parametrize("mode", MODES)
def test_a_padded_code_file_is_too_large_and_a_big_image_is_counted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    root = neutral_dir / "repo"
    write(root, "ok.py", "def ok():\n    return 1\n")
    write(root, "big.py", "x = 1\n" * (MAX_FILE_SIZE // 6 + 100))
    (root / "huge.png").write_bytes(PNG + b"\0" * (MAX_FILE_SIZE + 10))
    register(monkeypatch, "unread", {"read": reads_code_and_lock})
    run = run_check(_argv("unread", root, mode, ["ok.py", "big.py", "huge.png"]), capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "unread")
    assert engine["errors"] == [], run.text
    assert _reasons(run.report) == {"big.py": "too_large"}
    assert engine["status"] == "partial"
    assert engine["inventory"]["partial"] is True
    assert engine["inventory"]["outside_file_set"] == 1
    assert rels(run.report["scanned"], root) == {"ok.py"}
    assert run.code == 0


@pytest.mark.parametrize("mode", MODES)
def test_minified_files_are_listed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    root = neutral_dir / "repo"
    write(root, "ok.py", "def ok():\n    return 1\n")
    write(root, "app.min.js", "var a=1;\n")
    write(root, "chunk-9f8e7d6c.js", "var b=" + "1+" * 1500 + "1;\n")
    register(monkeypatch, "unread", {"read": reads_code_and_lock})
    run = run_check(
        _argv("unread", root, mode, ["ok.py", "app.min.js", "chunk-9f8e7d6c.js"]), capsys
    )
    assert run.report is not None, run.text
    engine = _engine(run.report, "unread")
    assert _reasons(run.report) == {"app.min.js": "minified", "chunk-9f8e7d6c.js": "minified"}
    assert engine["status"] == "partial"
    assert engine["inventory"]["outside_file_set"] == 0


@pytest.mark.parametrize("mode", MODES)
def test_scan_minified_reads_them_and_lists_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    monkeypatch.setenv("VULTURE_SCAN_MINIFIED", "true")
    root = neutral_dir / "repo"
    write(root, "app.min.js", "var a=1;\n")
    write(root, "chunk-9f8e7d6c.js", "var b=" + "1+" * 1500 + "1;\n")
    register(monkeypatch, "unread", {"read": reads_code_and_lock})
    run = run_check(_argv("unread", root, mode, ["app.min.js", "chunk-9f8e7d6c.js"]), capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "unread")
    assert engine["errors"] == [], run.text
    assert run.report["not_scanned"] == []
    assert engine["status"] == "complete"
    assert rels(run.report["scanned"], root) == {"app.min.js", "chunk-9f8e7d6c.js"}


@pytest.mark.parametrize("mode", MODES)
def test_a_lock_file_read_by_name_is_neither_listed_nor_counted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    root = neutral_dir / "repo"
    write(root, "ok.py", "def ok():\n    return 1\n")
    write(root, "package-lock.json", LOCK)
    (root / "logo.png").write_bytes(PNG)
    register(monkeypatch, "unread", {"read": reads_code_and_lock})
    run = run_check(_argv("unread", root, mode, ["ok.py", "package-lock.json", "logo.png"]), capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "unread")
    assert engine["errors"] == [], run.text
    assert run.report["not_scanned"] == []
    assert engine["inventory"]["outside_file_set"] == 1
    assert engine["status"] == "complete"
    assert rels(run.report["scanned"], root) == {"ok.py", "package-lock.json"}


@pytest.mark.parametrize("mode", MODES)
def test_nothing_unread_is_complete(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    root = neutral_dir / "repo"
    write(root, "a.py", "def a():\n    return 1\n")
    write(root, "b.py", "def b():\n    return 2\n")
    register(monkeypatch, "unread", {"read": reads_code_and_lock})
    run = run_check(_argv("unread", root, mode, ["a.py", "b.py"]), capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "unread")
    assert engine["errors"] == [], run.text
    assert run.report["not_scanned"] == []
    assert engine["inventory"] == {
        "skills": 1,
        "outside_file_set": 0,
        "partial": False,
        "per_skill": {
            "read": {
                "findings": 0,
                "seconds": engine["inventory"]["per_skill"]["read"]["seconds"],
                "status": "ok",
            }
        },
    }
    assert engine["status"] == "complete"


@pytest.mark.parametrize("mode", MODES)
def test_a_cut_listing_in_process_lists_the_files_it_left_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, neutral_dir: Path, mode: str
) -> None:
    root = neutral_dir / "repo"
    names = ["a.py", "b.py", "c.py", "d.py"]
    for name in names:
        write(root, name, "x = 1\n")

    def reads_two(source_path: str) -> list:
        for path in scan_code_files(source_path, max_files=2):
            read_file_safe(path)
        return []

    register(monkeypatch, "cut", {"two": reads_two, "again": reads_two})
    run = run_check(_argv("cut", root, mode, names), capsys)
    assert run.report is not None, run.text
    engine = _engine(run.report, "cut")
    assert engine["errors"] == [], run.text
    assert _reasons(run.report) == {"c.py": "truncated", "d.py": "truncated"}
    assert engine["status"] == "partial"
    assert rels(run.report["scanned"], root) == {"a.py", "b.py"}


def test_recorded_reads_is_a_copy_of_the_open_recorder(neutral_dir: Path) -> None:
    path = write(neutral_dir / "repo", "a.py", "x = 1\n")
    assert recorded_reads() == frozenset()
    with record_reads() as reads:
        assert recorded_reads() == frozenset()
        read_file_safe(path)
        now = recorded_reads()
        assert now == frozenset(reads) == {str(path)}
        assert isinstance(now, frozenset)
    assert recorded_reads() == frozenset()


# --- the cap bound at import: a python -I child ---------------------------------------

_FIRST = """\
from shared.tools.file_scanner import read_file_safe, scan_all_files, scan_code_files


def read_code(source_path):
    for path in scan_code_files(source_path):
        if path.suffix == ".py":
            read_file_safe(path)
    return []


def list_all(source_path):
    scan_all_files(source_path)
    return []


SKILL_MAP = {"read_code": read_code, "list_all": list_all}
"""

_SECOND = "SKILL_MAP = {'idle': lambda source_path: []}\n"

_CHILD = """\
import io, json, sys
from contextlib import redirect_stdout
from pathlib import Path
sys.path[:0] = json.loads(sys.argv[1])
from shared.offline import engines
from shared.offline.check import main
from shared.tools import run_scope
from shared.tools.file_scanner import clear_caches
for kind in ("first", "second"):
    engines.ENGINES[kind] = f"{kind}_agent.offline_engine:ENGINE"
argv = json.loads(sys.argv[2])
root = Path(sys.argv[3])
paths = [root / rel for rel in json.loads(sys.argv[4])]
buf = io.StringIO()
with redirect_stdout(buf):
    code = main(argv)
since = run_scope.truncated_since(root, 0)
cut = [str(p.relative_to(root)) for p in paths if since(p)]
clear_caches()
since = run_scope.truncated_since(root, 0)
after = [str(p.relative_to(root)) for p in paths if since(p)]
print(json.dumps({"code": code, "report": json.loads(buf.getvalue()), "cut": cut,
                  "after_clear": after}))
"""


def _agent_packages(base: Path) -> Path:
    """``first_agent`` (reads every ``.py`` of ``scan_code_files``, lists all files)
    and ``second_agent`` (reads nothing), each with its ``offline_engine.py``."""
    pkgs = base / "pkgs"
    for kind, skills in (("first", _FIRST), ("second", _SECOND)):
        write(pkgs, f"{kind}_agent/__init__.py", "")
        write(pkgs, f"{kind}_agent/skills.py", skills)
        write(
            pkgs,
            f"{kind}_agent/offline_engine.py",
            "from shared.offline.skills_engine import SkillEngine\n"
            f"ENGINE = SkillEngine('{kind}_agent.skills:SKILL_MAP')\n",
        )
    return pkgs


def _child(base: Path, max_files: int, argv: list[str], root: Path, rel: list[str]) -> dict:
    dirs = [str(SHARED_DIR), str(_agent_packages(base))]
    env = {**child_env(), "VULTURE_MAX_FILES": str(max_files)}
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _CHILD,
            json.dumps(dirs),
            json.dumps(argv),
            str(root),
            json.dumps(rel),
        ],
        cwd=str(base),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.splitlines()[-1])


@pytest.mark.parametrize("mode", MODES)
def test_the_cap_lists_the_files_a_skill_listing_lost(neutral_dir: Path, mode: str) -> None:
    root = neutral_dir / "repo"
    names = ["a.py", "b.py", "c.py", "d.py"]
    for name in names:
        write(root, name, "x = 1\n")
    out = _child(neutral_dir, 2, _argv("first", root, mode, names), root, names)
    report = out["report"]
    engine = _engine(report, "first")
    assert engine["errors"] == [], report
    assert _reasons(report) == {"c.py": "truncated", "d.py": "truncated"}
    assert engine["status"] == "partial"
    assert out["cut"] == ["c.py", "d.py"]
    assert out["after_clear"] == []


def test_the_selections_own_listing_charges_no_engine(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    write(root, "x.py", "x = 1\n")
    write(root, "y.py", "y = 2\n")
    for name in ("p1.png", "p2.png", "p3.png", "p4.png", "p5.png"):
        (root / name).write_bytes(PNG)
    out = _child(neutral_dir, 3, ["--types", "second", "--root", str(root)], root, [])
    report = out["report"]
    assert report["files_selected"] == 7
    engine = _engine(report, "second")
    assert engine["errors"] == [], report
    assert "truncated" not in _reasons(report).values()
    assert engine["inventory"]["partial"] is False
    assert engine["inventory"]["outside_file_set"] == 7


def test_the_selections_listing_and_a_short_code_walk_charge_nothing(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    write(root, "x.py", "x = 1\n")
    write(root, "y.py", "y = 2\n")
    for name in ("p1.png", "p2.png", "p3.png", "p4.png", "p5.png"):
        (root / name).write_bytes(PNG)
    pkgs = _agent_packages(neutral_dir)
    write(
        pkgs,
        "first_agent/skills.py",
        _FIRST.replace(
            'SKILL_MAP = {"read_code": read_code, "list_all": list_all}',
            'SKILL_MAP = {"read_code": read_code}',
        ),
    )
    out = _child(neutral_dir, 3, ["--types", "first", "--root", str(root)], root, [])
    report = out["report"]
    engine = _engine(report, "first")
    assert engine["errors"] == [], report
    assert "truncated" not in _reasons(report).values()
    assert engine["inventory"]["partial"] is False
    assert engine["inventory"]["outside_file_set"] == 5
    assert rels(report["scanned"], root) == {"x.py", "y.py"}


def test_a_cut_is_charged_only_to_the_engine_whose_skill_received_it(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    root.mkdir(parents=True)
    for name in ("a.png", "b.png", "c.png", "d.png"):
        (root / name).write_bytes(PNG)
    write(root, "x.py", "x = 1\n")
    write(root, "y.py", "y = 2\n")
    out = _child(
        neutral_dir, 3, ["--types", "first,second", "--root", str(root)], root, ["x.py", "y.py"]
    )
    report = out["report"]
    first, second = _engine(report, "first"), _engine(report, "second")
    assert first["errors"] == [] and second["errors"] == [], report
    assert out["cut"] == ["x.py", "y.py"], (
        "the all-files listing was not cut: the case tests nothing"
    )
    assert report["not_scanned"] == []
    assert rels(report["scanned"], root) == {"x.py", "y.py"}
    assert (first["status"], second["status"]) == ("complete", "complete")
    assert first["inventory"]["outside_file_set"] == 4
    assert second["inventory"]["outside_file_set"] == 6


def test_scan_all_files_in_process_is_the_cut_the_child_sees(neutral_dir: Path) -> None:
    """In-process twin of the per-engine case: ``scan_all_files`` with an explicit
    cap notes its cut, and only a mark taken before it sees it."""
    root = neutral_dir / "repo"
    root.mkdir(parents=True)
    for name in ("a.png", "b.png", "c.png", "d.png"):
        (root / name).write_bytes(PNG)
    write(root, "x.py", "x = 1\n")
    before = run_scope.truncation_mark()
    kept = scan_all_files(str(root), max_files=3)
    assert [p.name for p in kept] == ["a.png", "b.png", "c.png"]
    after = run_scope.truncation_mark()
    assert run_scope.truncated_since(root, before)(root / "x.py") is True
    assert run_scope.truncated_since(root, after)(root / "x.py") is False
