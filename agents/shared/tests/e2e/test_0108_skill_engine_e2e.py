"""0108 S3 E2E: ``vulture check`` over a skill engine, end to end (design §4.2-§4.4,
§4.8, §4.11; F3-F6, F12-F18).

Each case runs ``shared.offline.check.main`` in process on a real tree, with a
``SkillEngine`` over a fake skill map registered in ``ENGINES``
(``tests.support.fake_skills``), and reads the ``vulture-check/1`` report and
stderr as a user would:

- a crashed skill, a map that cannot be imported, an AST context that cannot
  be entered and a failed finalize are exit 2 with an ``ERROR:`` line; a crash
  keeps the other skills' findings, a failed finalize reports none;
- skipped long lines, an AST fault of the pool, an unreadable selected folder
  and an unread file (``too_large``, ``minified``, ``truncated``) make the
  engine ``partial`` with the verdict's exit code; other unread files are a
  count with one stderr line;
- a changed-files run lists from the selected files (``scan_only``) through
  every hooked wrapper, cuts at the cap and charges the cut to its engine only;
- nothing staged returns at once without importing the map; a staged file
  with unstaged changes is named in one note;
- paths come out root-relative.
"""

from __future__ import annotations

import errno
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from shared.tools.file_scanner import (
    MAX_FILE_SIZE,
    clear_caches,
    read_file_safe,
    scan_all_files,
    scan_autorun_files,
    scan_backup_files,
    scan_code_files,
    tree_files,
)
from tests.support.fake_skills import (
    commit_all,
    finalize_as_is,
    git,
    init_repo,
    neutral_root,
    patch_everywhere,
    register,
    write,
)
from tests.unit.offline._support import CheckRun, rels, run_check

TOKEN = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 64
LOCK = '{"name": "x", "lockfileVersion": 3, "packages": {}}\n'


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"):
        monkeypatch.delenv(name, raising=False)
    clear_caches()
    yield
    clear_caches()


@pytest.fixture
def base() -> Iterator[Path]:
    with neutral_root() as folder:
        yield folder


def _row(root: Path, check: str, rel: str, line: int = 1, severity: str = "high") -> dict:
    return {
        "check_id": check,
        "category": "CWE-78",
        "severity": severity,
        "title": check,
        "description": "d",
        "file_path": str(root / rel),
        "line_start": line,
        "line_end": line,
    }


def reads_code(source_path: str) -> list:
    for path in scan_code_files(source_path):
        read_file_safe(path)
    return []


def _check(capsys: pytest.CaptureFixture, *argv: str) -> CheckRun:
    run = run_check(list(argv), capsys)
    assert run.report is not None, run.text
    return run


def _engine(run: CheckRun, kind: str) -> dict:
    found = [e for e in run.report["engines"] if e["type"] == kind]
    assert len(found) == 1, run.text
    return found[0]


def _reasons(run: CheckRun) -> dict[str, str]:
    return {e["path"]: e["reason"] for e in run.report["not_scanned"]}


# --- engine errors: exit 2 ------------------------------------------------------------


def test_a_crashed_skill_is_exit_2_and_the_rest_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "run.py", "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n")

    def boom(_root: str) -> None:
        raise RuntimeError(f"failed near {TOKEN}")

    def finds(source_path: str) -> list:
        reads_code(source_path)
        return [_row(root, "e2e.command", "run.py", 5)]

    register(monkeypatch, "e2ecrash", {"finds": finds, "boom": boom})
    run = _check(capsys, "--types", "e2ecrash", "--root", str(root))
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    engine = _engine(run, "e2ecrash")
    assert engine["status"] == "failed"
    assert [line for line in run.err.splitlines() if line.startswith("ERROR:")] == [
        f"ERROR: {engine['errors'][0]}"
    ]
    assert engine["errors"][0].startswith("e2ecrash skill boom failed: RuntimeError: failed near")
    assert TOKEN not in run.text
    assert [(f["check_id"], f["file_path"]) for f in run.report["findings"]] == [
        ("e2e.command", "run.py")
    ]
    assert engine["inventory"]["per_skill"]["boom"]["status"] == "failed"
    assert rels(run.report["scanned"], root) == {"run.py"}


def test_a_transient_skill_error_is_retried_and_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")
    monkeypatch.setattr("shared.llm.errors.time.sleep", lambda _s: None)
    calls: list[int] = []

    def flaky(source_path: str) -> list:
        calls.append(1)
        if len(calls) == 1:
            raise OSError(errno.EAGAIN, "busy")
        return reads_code(source_path)

    register(monkeypatch, "e2eretry", {"flaky": flaky})
    run = _check(capsys, "--types", "e2eretry", "--root", str(root))
    assert (run.code, _engine(run, "e2eretry")["status"]) == (0, "complete"), run.text


def test_a_skill_may_return_a_list_or_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    finalize_as_is(monkeypatch)
    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def bare(source_path: str) -> list:
        reads_code(source_path)
        return [_row(root, "e2e.bare", "a.py")]

    register(monkeypatch, "e2eshape", {"bare": bare, "nothing": lambda _r: None})
    run = _check(capsys, "--types", "e2eshape", "--root", str(root))
    assert run.code == 0, run.text
    assert [f["check_id"] for f in run.report["findings"]] == ["e2e.bare"]
    per_skill = _engine(run, "e2eshape")["inventory"]["per_skill"]
    assert (per_skill["bare"]["findings"], per_skill["nothing"]["findings"]) == (1, 0)
    assert per_skill["nothing"]["status"] == "ok"


def test_a_map_that_cannot_be_imported_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    from shared.offline import engines
    from shared.offline.skills_engine import SkillEngine

    root = base / "repo"
    write(root, "a.py", "x = 1\n")
    holder = type(sys)("_vulture_0108_e2e_missing")
    holder.ENGINE = SkillEngine("e2emissing_agent.skills:SKILL_MAP")
    monkeypatch.setitem(sys.modules, holder.__name__, holder)
    monkeypatch.setitem(engines.ENGINES, "e2emissing", f"{holder.__name__}:ENGINE")
    run = _check(capsys, "--types", "e2emissing", "--root", str(root))
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    engine = _engine(run, "e2emissing")
    assert len(engine["errors"]) == 1 and "e2emissing" in engine["errors"][0], run.text
    assert not engine["errors"][0].startswith("e2emissing engine failed"), (
        "the skill engine must report the import itself"
    )


def test_an_ast_context_that_cannot_be_entered_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def refuse(_root: object) -> object:
        raise RuntimeError("no audit context")

    patch_everywhere(monkeypatch, "shared.ast.context", "enter", refuse)
    called: list[int] = []
    register(monkeypatch, "e2east", {"a": lambda _r: called.append(1) or []})
    run = _check(capsys, "--types", "e2east", "--root", str(root))
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert _engine(run, "e2east")["errors"][0].startswith("e2east AST context failed:")
    assert called == []


def test_a_failed_finalize_is_exit_2_with_no_findings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def refuse(_rows: list, _root: str, _run_id: str) -> list:
        raise RuntimeError("validate broke")

    patch_everywhere(monkeypatch, "shared.audit_runner", "finalize_skill_findings", refuse)
    register(monkeypatch, "e2efin", {"a": lambda r: reads_code(r) or [_row(root, "e2e.x", "a.py")]})
    run = _check(capsys, "--types", "e2efin", "--root", str(root))
    assert (run.code, run.report["verdict"]) == (2, "error"), run.text
    assert run.report["findings"] == []
    assert _engine(run, "e2efin")["errors"][0].startswith("e2efin finalize failed: RuntimeError")


# --- partial, with the verdict's exit code ----------------------------------------------


def test_skipped_long_lines_are_partial_with_the_skills_note(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def longy(source_path: str) -> dict:
        reads_code(source_path)
        return {"findings": [], "skipped_long_lines": 2, "notes": ["2 line(s) skipped"]}

    register(monkeypatch, "e2elong", {"longy": longy})
    run = _check(capsys, "--types", "e2elong", "--root", str(root))
    assert (run.code, run.report["verdict"]) == (0, "pass"), run.text
    assert _engine(run, "e2elong")["status"] == "partial"
    assert "e2elong skill longy: 2 line(s) skipped" in run.err.splitlines()


@pytest.mark.parametrize(("reason", "partial"), [("worker_crashed", True), ("parse_error", False)])
def test_an_ast_fault_of_the_pool_is_partial(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    base: Path,
    reason: str,
    partial: bool,
) -> None:
    from shared.ast import context

    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def record(source_path: str) -> list:
        context.current().coverage.record_fallback(Path(source_path) / "a.py", reason)
        return reads_code(source_path)

    register(monkeypatch, "e2epool", {"record": record})
    run = _check(capsys, "--types", "e2epool", "--root", str(root))
    assert run.code == 0, run.text
    assert _engine(run, "e2epool")["status"] == ("partial" if partial else "complete")
    line = "e2epool: the AST tier fell back to regex for 1 file(s)"
    assert (line in run.err.splitlines()) is partial


def test_a_tripped_breaker_is_partial(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    from shared.ast import context
    from shared.ast.limits import CIRCUIT_BREAK_AFTER

    root = base / "repo"
    write(root, "a.py", "x = 1\n")

    def trip(source_path: str) -> list:
        for _ in range(CIRCUIT_BREAK_AFTER):
            context.current().breaker.record()
        return reads_code(source_path)

    register(monkeypatch, "e2etrip", {"trip": trip})
    run = _check(capsys, "--types", "e2etrip", "--root", str(root))
    assert (run.code, _engine(run, "e2etrip")["status"]) == (0, "partial"), run.text


def test_unread_files_are_listed_or_counted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "ok.py", "def ok():\n    return 1\n")
    write(root, "big.py", "x = 1\n" * (MAX_FILE_SIZE // 6 + 100))
    write(root, "app.min.js", "var a=1;\n")
    write(root, "chunk-9f8e7d6c.js", "var b=" + "1+" * 1500 + "1;\n")
    write(root, "package-lock.json", LOCK)
    (root / "logo.png").write_bytes(PNG)
    write(root, "notes.md", "# notes\n")

    def reads_py_and_lock(source_path: str) -> list:
        for path in scan_code_files(source_path):
            if path.suffix == ".py":
                read_file_safe(path)
        for path in scan_code_files(
            source_path, frozenset({".json"}), extra_filenames=frozenset({"package-lock.json"})
        ):
            read_file_safe(path)
        return []

    register(monkeypatch, "e2eunread", {"read": reads_py_and_lock})
    run = _check(capsys, "--types", "e2eunread", "--root", str(root))
    assert run.code == 0, run.text
    engine = _engine(run, "e2eunread")
    assert _reasons(run) == {
        "big.py": "too_large",
        "app.min.js": "minified",
        "chunk-9f8e7d6c.js": "minified",
    }
    assert engine["status"] == "partial"
    assert engine["inventory"]["outside_file_set"] == 2
    assert "e2eunread: 2 selected files are outside its file set" in run.err.splitlines()
    assert rels(run.report["scanned"], root) == {"ok.py", "package-lock.json"}


def test_an_unreadable_folder_makes_every_skill_engine_partial(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    from shared.offline import check
    from shared.offline.selection import Selection

    root = base / "repo"
    write(root, "a.py", "x = 1\n")
    real = check.select

    def with_unreadable(*args: Any, **kwargs: Any) -> Selection:
        chosen = real(*args, **kwargs)
        return Selection(
            chosen.root,
            chosen.mode,
            chosen.files,
            not_scanned=({"path": "locked", "reason": "unreadable"},),
        )

    monkeypatch.setattr(check, "select", with_unreadable)
    register(monkeypatch, "e2eunr", {"read": reads_code})
    run = _check(capsys, "--types", "e2eunr", "--root", str(root))
    assert run.code == 0, run.text
    assert _engine(run, "e2eunr")["status"] == "partial"


def test_paths_come_out_root_relative(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    write(root, "pkg/run.py", "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n")

    def finds(source_path: str) -> list:
        reads_code(source_path)
        aggregate = _row(root, "e2e.aggregate", "pkg/run.py", 0, "info")
        aggregate["file_path"] = ""
        return [_row(root, "e2e.command", "pkg/run.py", 5), aggregate]

    register(monkeypatch, "e2epaths", {"finds": finds})
    run = _check(capsys, "--types", "e2epaths", "--root", str(root))
    assert {f["check_id"]: f["file_path"] for f in run.report["findings"]} == {
        "e2e.command": "pkg/run.py",
        "e2e.aggregate": "",
    }


# --- changed-files runs ----------------------------------------------------------------


def _every_wrapper(found: dict[str, list[str]]) -> Any:
    """A skill that calls every hooked wrapper, as the cwe skills do, and reads
    the ``.py`` files of a listing cut at 2; ``found`` gets each wrapper's
    names, root-relative."""

    def skill(source_path: str) -> list:
        root = Path(source_path)
        listings = {
            "code": scan_code_files(source_path),
            "code_again": scan_code_files(source_path),
            "py_two": scan_code_files(source_path, frozenset({".py"}), max_files=2),
            "locks": scan_code_files(
                source_path,
                frozenset({".json"}),
                extra_filenames=frozenset({"package-lock.json", "go.sum"}),
            ),
            "backup": scan_backup_files(source_path),
            "autorun": scan_autorun_files(source_path),
            "all": scan_all_files(source_path),
            "tree": list(tree_files(root)),
            "tree_app": list(tree_files(root, under="app", names=("x.py",))),
            "sub": scan_code_files(str(root / "lib")),
        }
        for path in listings["py_two"]:
            read_file_safe(path)
        for name, listing in listings.items():
            found[name] = [p.relative_to(root).as_posix() for p in listing]
        return []

    return skill


def test_a_files_run_lists_from_the_selection_and_cuts_at_the_cap(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    tree = {
        "app/x.py": "x = 1\n",
        "app/y.py": "y = 1\n",
        "lib/z.py": "z = 1\n",
        "lib/unpicked.py": "u = 1\n",
        "notes.md.bak": "n\n",
        "src/old.js.bak": "o\n",
        ".vscode/tasks.json": "{}\n",
        "package-lock.json": LOCK,
        "go.sum": "x\n",
    }
    for rel, text in tree.items():
        write(root, rel, text)
    picks = [
        "lib/z.py",
        "app/y.py",
        "app/x.py",
        "notes.md.bak",
        ".vscode/tasks.json",
        "package-lock.json",
    ]
    full: dict[str, list[str]] = {}
    _every_wrapper(full)(str(root))
    clear_caches()
    found: dict[str, list[str]] = {}
    register(monkeypatch, "e2efiles", {"every": _every_wrapper(found)})
    run = _check(
        capsys, "--types", "e2efiles", "--root", str(root), *(str(root / rel) for rel in picks)
    )
    assert run.report["selection"]["mode"] == "files"
    assert found, f"the skill never ran:\n{run.text}"
    filtered = {name: [p for p in listing if p in picks] for name, listing in full.items()}
    for name in ("code", "code_again", "locks", "backup", "autorun", "all", "tree", "tree_app"):
        assert filtered[name], f"{name}: the picks hold nothing this wrapper lists"
        assert found[name] == filtered[name], name
    assert found["py_two"] == ["app/x.py", "app/y.py"]
    assert found["sub"] == full["sub"] == ["lib/unpicked.py", "lib/z.py"]
    engine = _engine(run, "e2efiles")
    assert _reasons(run) == {"lib/z.py": "truncated"}
    assert engine["status"] == "partial"
    assert engine["inventory"]["outside_file_set"] == 3
    assert rels(run.report["scanned"], root) == {"app/x.py", "app/y.py"}


def test_a_cut_is_charged_only_to_the_engine_that_received_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, base: Path
) -> None:
    root = base / "repo"
    root.mkdir()
    for name in ("a.png", "b.png", "c.png", "d.png"):
        (root / name).write_bytes(PNG)
    write(root, "x.py", "x = 1\n")
    write(root, "y.py", "y = 1\n")

    def reads_and_lists(source_path: str) -> list:
        reads_code(source_path)
        scan_all_files(source_path, max_files=3)
        return []

    register(monkeypatch, "e2efirst", {"read": reads_and_lists})
    register(monkeypatch, "e2esecond", {"idle": lambda _r: []})
    run = _check(capsys, "--types", "e2efirst,e2esecond", "--root", str(root))
    assert run.report["not_scanned"] == [], run.text
    first, second = _engine(run, "e2efirst"), _engine(run, "e2esecond")
    assert (first["status"], second["status"]) == ("complete", "complete")
    assert first["inventory"]["outside_file_set"] == 4
    assert second["inventory"]["outside_file_set"] == 6
    assert rels(run.report["scanned"], root) == {"x.py", "y.py"}


@pytest.fixture
def repo(base: Path) -> Path:
    root = init_repo(base / "repo")
    write(root, "app/base.py", "def base():\n    return 0\n")
    commit_all(root, "base")
    return root


def test_nothing_staged_returns_at_once_without_the_map(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    from shared.offline import engines
    from shared.offline.skills_engine import SkillEngine

    holder = type(sys)("_vulture_0108_e2e_lazy")
    holder.ENGINE = SkillEngine("e2elazy_agent.skills:SKILL_MAP")
    monkeypatch.setitem(sys.modules, holder.__name__, holder)
    monkeypatch.setitem(engines.ENGINES, "e2elazy", f"{holder.__name__}:ENGINE")
    run = _check(capsys, "--types", "e2elazy", "--changed", "--root", str(repo))
    assert (run.code, run.report["verdict"]) == (0, "no_files"), run.text
    assert _engine(run, "e2elazy")["errors"] == []
    assert "e2elazy_agent.skills" not in sys.modules


def test_a_staged_file_with_unstaged_edits_is_named_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    finalize_as_is(monkeypatch)
    write(repo, "app/x.py", "x = 1\n")
    git(repo, "add", "app/x.py")
    write(repo, "app/x.py", "x = 2\n")

    def finds(source_path: str) -> list:
        reads_code(source_path)
        return [_row(Path(source_path), "e2e.x", "app/x.py")]

    register(monkeypatch, "e2estaged", {"finds": finds})
    run = _check(capsys, "--types", "e2estaged", "--changed", "--root", str(repo))
    assert run.report["selection"]["unstaged"] == ["app/x.py"]
    notes = [ln for ln in run.err.splitlines() if "unstaged changes" in ln]
    assert notes == [
        "note: 1 staged file also has unstaged changes; their working-tree copies were "
        "checked, not the staged ones: app/x.py"
    ]
    assert run.code == 0
    assert [f["file_path"] for f in run.report["findings"]] == ["app/x.py"]


def test_a_failed_unstaged_diff_is_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    from shared.offline import selection
    from shared.offline.selection import GitError

    write(repo, "app/x.py", "x = 1\n")
    git(repo, "add", "app/x.py")
    real = selection.git
    unstaged: list[int] = []

    def failing(cwd: Path, *args: str) -> bytes:
        if args and args[0] == "diff" and "--cached" not in args:
            unstaged.append(1)
            raise GitError("refused")
        return real(cwd, *args)

    monkeypatch.setattr(selection, "git", failing)
    register(monkeypatch, "e2egitfail", {"read": reads_code})
    run = run_check(["--types", "e2egitfail", "--changed", "--root", str(repo)], capsys)
    assert unstaged == [1], run.text
    assert run.code == 2, run.text
