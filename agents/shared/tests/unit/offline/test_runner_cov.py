"""Coverage of `shared.offline` (0110 §5.14) with fake engines only.

The frozen selection and launch tests run the real CBOM engine; these run the
same selection paths through a fake `cbom` engine, plus the error branches of
the runner that no business test reaches.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from tests.unit.offline._support import (
    PLAIN,
    RSA_2048,
    FakeEngine,
    commit_all,
    finding,
    git,
    init_repo,
    install_engine,
    not_scanned_reasons,
    rels,
    result,
    run_check,
    write,
)


@pytest.fixture
def engine(monkeypatch) -> FakeEngine:
    fake = FakeEngine(result())
    install_engine(monkeypatch, "cbom", fake)
    return fake


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    root = init_repo(neutral_dir / "repo")
    write(root, "app/a.py", RSA_2048)
    write(root, "app/b.py", PLAIN)
    commit_all(root, "base")
    write(root, "app/c.py", RSA_2048)
    git(root, "add", "app/c.py")
    return root


def _check(capsys, root: Path, *extra: str):
    return run_check(["--types", "cbom", "--root", str(root), *extra], capsys)


def _files(engine: FakeEngine, root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in engine.selections[-1].files}


# --- selection ----------------------------------------------------------------


def test_full_mode_selects_the_walk(capsys, engine, repo) -> None:
    write(repo, ".vultureignore", "skipme/\n")
    write(repo, "skipme/x.py", RSA_2048)
    run = _check(capsys, repo)
    assert run.code == 0
    assert {"app/a.py", "app/b.py", "app/c.py"} <= _files(engine, repo)
    assert "skipme/x.py" not in _files(engine, repo)
    assert engine.selections[-1].scope == "full"


def test_changed_selects_staged(capsys, engine, repo) -> None:
    write(repo, "app/e.py", PLAIN)
    git(repo, "add", "app/e.py")
    (repo / "app/e.py").unlink()
    write(repo, ".vultureignore", "skipme/\n")
    write(repo, "skipme/x.py", RSA_2048)
    git(repo, "add", "-f", ".vultureignore", "skipme/x.py")
    run = _check(capsys, repo, "--changed")
    assert run.report["selection"] == {"mode": "changed"}
    assert _files(engine, repo) == {"app/c.py", ".vultureignore"}
    assert engine.selections[-1].scope == "changed-files"
    reasons = not_scanned_reasons(run.report, repo)
    assert reasons == {"app/e.py": "deleted", "skipme/x.py": "ignored"}
    assert "not scanned: app/e.py (deleted)" in run.err


def test_changed_root_below_the_top_level(capsys, engine, repo) -> None:
    write(repo, "lib/z.py", PLAIN)
    git(repo, "add", "lib/z.py")
    run = _check(capsys, repo / "app", "--changed")
    assert _files(engine, repo / "app") == {"c.py"}
    assert not_scanned_reasons(run.report, repo / "app") == {
        str(repo / "lib/z.py"): "outside_root"}


def test_base_mode(capsys, engine, repo) -> None:
    git(repo, "checkout", "-q", "-b", "feature")
    commit_all(repo, "feature")
    run = _check(capsys, repo, "--base", "main")
    assert run.report["selection"] == {"mode": "base", "base_ref": "main"}
    assert _files(engine, repo) == {"app/c.py"}


@pytest.mark.parametrize(("args", "needle"), [
    (["--base", "nope"], "unknown --base"),
    (["--base=-x"], "may not start"),
])
def test_base_errors(capsys, engine, repo, args, needle) -> None:
    run = _check(capsys, repo, *args)
    assert run.code == 2
    assert needle in run.err
    assert engine.selections == []


def test_base_without_merge_base(capsys, engine, repo) -> None:
    git(repo, "checkout", "-q", "--orphan", "island")
    commit_all(repo, "unrelated")
    run = _check(capsys, repo, "--base", "main")
    assert run.code == 2
    assert "fetch-depth: 0" in run.err


def test_change_set_outside_git(capsys, engine, neutral_dir) -> None:
    root = neutral_dir / "plain"
    write(root, "one.py", PLAIN)
    run = _check(capsys, root, "--changed")
    assert run.code == 2
    assert "whole repository" in run.err


def test_change_set_without_git(capsys, engine, repo, neutral_dir, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(neutral_dir))
    run = _check(capsys, repo, "--changed")
    assert run.code == 2
    assert "install git" in run.err


def test_root_discovery(capsys, engine, repo, neutral_dir, monkeypatch) -> None:
    monkeypatch.chdir(repo / "app")
    assert run_check(["--types", "cbom"], capsys).code == 0
    assert engine.selections[-1].root == repo.resolve()
    plain = neutral_dir / "plain"
    plain.mkdir()
    monkeypatch.chdir(plain)
    assert run_check(["--types", "cbom"], capsys).code == 0
    assert engine.selections[-1].root == plain.resolve()


def test_named_files(capsys, engine, repo, neutral_dir, monkeypatch) -> None:
    outside = write(neutral_dir / "elsewhere", "x.py", PLAIN)
    monkeypatch.chdir(repo)
    run = _check(capsys, repo, "app/a.py", "app/a.py", "app", "app/missing.py", str(outside))
    assert run.report["selection"] == {"mode": "files"}
    assert _files(engine, repo) == {"app/a.py"}
    assert not_scanned_reasons(run.report, repo) == {
        "app": "ignored", "app/missing.py": "deleted", str(outside): "outside_root"}


def test_root_not_a_directory(capsys, engine, neutral_dir) -> None:
    run = _check(capsys, neutral_dir / "nope")
    assert run.code == 2
    assert "not a directory" in run.err


def test_git_error_without_stderr(monkeypatch, neutral_dir) -> None:
    from shared.offline import selection

    class _Proc:
        returncode, stdout, stderr = 3, b"", b""

    monkeypatch.setattr(selection.subprocess, "run", lambda *a, **k: _Proc())
    with pytest.raises(selection.GitError, match="git exited 3"):
        selection.git(neutral_dir, "status")


# --- arguments ------------------------------------------------------------------


@pytest.mark.parametrize("extra", [["--changed", "--base", "main"], ["--changed", "x.py"]])
def test_one_selection_mode_only(capsys, engine, repo, extra) -> None:
    run = _check(capsys, repo, *extra)
    assert run.code == 2
    assert "only one of" in run.err


def test_duplicate_types_run_once(capsys, engine, repo) -> None:
    run = run_check(["--types", "cbom, cbom", "--root", str(repo)], capsys)
    assert run.code == 0
    assert len(engine.selections) == 1


# --- report ---------------------------------------------------------------------


def _read_python(selection) -> None:
    """What a reader does: read the `.py` files through the scanner (recorded)."""
    from shared.tools.file_scanner import read_file_safe

    for path in (p for p in selection.files if p.suffix == ".py"):
        read_file_safe(path)


def test_measured_coverage_policy_and_paths(capsys, repo, monkeypatch) -> None:
    """Coverage is measured: a.py is read (scanned), b.py is read but listed (not
    scanned), logo.png is never read (skipped). The three buckets are disjoint."""
    policy = {"id": "p", "sha256": "0" * 64}

    def _behave(selection):
        _read_python(selection)
        return result(
            inventory={"pqc_readiness": {"policy": policy}, "score": 1},
            not_scanned=[{"path": str(selection.root / "app/b.py"), "reason": "unreadable"},
                         {"path": "app/b.py", "reason": "too_large"}],
        )(selection)

    fake = FakeEngine(_behave)
    install_engine(monkeypatch, "cbom", fake)
    write(repo, "logo.png", "x")
    run = _check(capsys, repo, str(repo / "app/a.py"), str(repo / "app/b.py"),
                 str(repo / "logo.png"), "--document")
    got = {key: run.report[key] for key in
           ("policy", "files_selected", "files_skipped", "not_scanned", "documents")}
    assert got == {"policy": policy, "files_selected": 3, "files_skipped": 1,
                   "not_scanned": [{"path": "app/b.py", "reason": "unreadable"}], "documents": {}}
    assert rels(run.report["scanned"], repo) == {"app/a.py"}


def test_engine_returning_garbage_is_an_error(capsys, repo, monkeypatch) -> None:
    install_engine(monkeypatch, "cbom", FakeEngine(lambda _s: ("only", "two")))
    run = _check(capsys, repo)
    assert run.code == 2
    assert run.report["scanned"] == []
    assert run.report["files_skipped"] == run.report["files_selected"]
    assert "ERROR: cbom engine failed: TypeError" in run.err


def test_unexpected_error_is_exit_2(capsys, repo, monkeypatch) -> None:
    from shared.offline import check

    def _boom(*_a, **_k):
        raise RuntimeError("selection bug")

    monkeypatch.setattr(check, "select", _boom)
    run = _check(capsys, repo)
    assert run.code == 2
    assert "RuntimeError: selection bug" in run.err


def test_closed_stdout_is_exit_2(repo, engine, monkeypatch) -> None:
    from shared.offline import check

    class _Closed(io.StringIO):
        def write(self, _text: str) -> int:
            raise BrokenPipeError("closed")

    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", _Closed())
    monkeypatch.setattr(sys, "stderr", err)
    assert check.main(["--types", "cbom", "--root", str(repo)]) == 2
    assert "cannot write the report" in err.getvalue()


def test_closed_stderr_is_tolerated(repo, monkeypatch) -> None:
    from shared.offline import check

    install_engine(monkeypatch, "cbom", FakeEngine(result([finding("low")], errors=["boom"])))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", None)
    assert check.main(["--types", "cbom", "--root", str(repo)]) == 2
    assert '"verdict": "error"' in out.getvalue()
