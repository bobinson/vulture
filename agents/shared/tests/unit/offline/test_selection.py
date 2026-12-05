"""0110 §5.14 / D29 file selection of `shared.offline.check.main`, through the
real CBOM engine (the only registered engine), observed in the
`vulture-check/1` JSON (`selection`, `scanned`, `not_scanned`, `verdict`).

- Default: the whole repository the walker reaches (same `.vultureignore` /
  `.gitignore` / default-ignore rules as a server audit); mode `full`.
- `--changed`: the staged files; `--base REF`: files changed between the merge
  base of HEAD and REF, and HEAD; named files: exactly those. Deleted files
  are always dropped. Paths outside the root are refused.
- Root: `--root`, else the git top level of the cwd, else the cwd.
- Git: `-c core.fsmonitor=false`, `-z`, refs starting with `-` refused, every
  exit code checked; failures in a change-set mode exit 2 naming cause and fix
  (F18, F19). A missing git in the default mode only means root = cwd.

Every negative assertion has a positive control in the same run.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from tests.unit.offline._support import (
    PLAIN,
    RSA_2048,
    assert_hidden_only_by_rules,
    assert_reached,
    commit_all,
    git,
    init_repo,
    not_scanned_reasons,
    rels,
    run_check,
    write,
)


def _check(capsys, root: Path, *extra: str):
    return run_check(["--types", "cbom", "--root", str(root), *extra], capsys)


def _scanned(run, root: Path) -> set[str]:
    assert run.report is not None, run.text
    return rels(run.report["scanned"], root)


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    """main: a.py and b.py committed; c.py staged; d.py unstaged, untracked."""
    root = init_repo(neutral_dir / "repo")
    write(root, "app/a.py", RSA_2048)
    write(root, "app/b.py", PLAIN)
    commit_all(root, "base")
    write(root, "app/c.py", RSA_2048)
    git(root, "add", "app/c.py")
    write(root, "app/d.py", RSA_2048)
    assert_reached(root, {"app/a.py", "app/b.py", "app/c.py", "app/d.py"})
    return root


# --- whole repository by default (D29) ------------------------------------------


def test_default_is_the_whole_repository(capsys, repo) -> None:
    run = _check(capsys, repo)
    assert run.code == 0
    assert run.report["selection"]["mode"] == "full"
    assert {"app/a.py", "app/b.py", "app/c.py", "app/d.py"} <= _scanned(run, repo)


def test_default_honours_ignore_files(capsys, repo) -> None:
    write(repo, ".vultureignore", "skipme/\n")
    write(repo, ".gitignore", "generated_keys.py\n")
    write(repo, "skipme/x.py", RSA_2048)
    write(repo, "lib/generated_keys.py", RSA_2048)
    write(repo, "node_modules/pkg/index.py", RSA_2048)  # default ignore file
    hidden = {"skipme/x.py", "lib/generated_keys.py", "node_modules/pkg/index.py"}
    assert_hidden_only_by_rules(repo, hidden)
    run = _check(capsys, repo)
    scanned = _scanned(run, repo)
    assert "app/d.py" in scanned
    assert not hidden & scanned
    paths = {f["file_path"] for f in run.report["findings"]}
    assert not any("skipme" in p or "generated_keys" in p or "node_modules" in p for p in paths)


def test_default_works_outside_git(capsys, neutral_dir) -> None:
    root = neutral_dir / "plain"
    write(root, "app/a.py", RSA_2048)
    write(root, "app/b.py", PLAIN)
    assert_reached(root, {"app/a.py", "app/b.py"})
    run = _check(capsys, root)
    assert run.code == 0
    assert run.report["selection"]["mode"] == "full"
    assert {"app/a.py", "app/b.py"} <= _scanned(run, root)


def test_empty_directory_is_not_an_error(capsys, neutral_dir) -> None:
    root = neutral_dir / "empty"
    root.mkdir()
    run = _check(capsys, root)
    assert run.code == 0
    assert run.report["verdict"] in ("no_files", "pass")
    assert run.report["scanned"] == []


# --- root discovery -------------------------------------------------------------


def test_root_defaults_to_the_git_top_level(capsys, repo, monkeypatch) -> None:
    monkeypatch.chdir(repo / "app")
    write(repo, "top.py", RSA_2048)
    run = run_check(["--types", "cbom"], capsys)
    assert run.code == 0
    assert {"top.py", "app/a.py"} <= _scanned(run, repo)


def test_root_defaults_to_the_cwd_outside_git(capsys, neutral_dir, monkeypatch) -> None:
    root = neutral_dir / "plain"
    write(root, "one.py", RSA_2048)
    write(neutral_dir / "sibling", "two.py", RSA_2048)
    monkeypatch.chdir(root)
    run = run_check(["--types", "cbom"], capsys)
    assert run.code == 0
    assert _scanned(run, root) == {"one.py"}


def test_missing_git_in_default_mode_uses_the_cwd(capsys, neutral_dir, monkeypatch) -> None:
    root = neutral_dir / "plain"
    write(root, "one.py", RSA_2048)
    empty_bin = neutral_dir / "bin_empty"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    monkeypatch.chdir(root)
    run = run_check(["--types", "cbom"], capsys)
    assert run.code == 0
    assert _scanned(run, root) == {"one.py"}


# --- --changed (staged files) ---------------------------------------------------


def test_changed_is_the_staged_files(capsys, repo) -> None:
    run = _check(capsys, repo, "--changed")
    assert run.code == 0
    assert run.report["selection"]["mode"] == "changed"
    assert _scanned(run, repo) == {"app/c.py"}


def test_changed_with_nothing_staged_is_no_files(capsys, repo) -> None:
    git(repo, "reset", "-q")
    run = _check(capsys, repo, "--changed")
    assert run.code == 0
    assert run.report["verdict"] == "no_files"
    assert run.report["scanned"] == []


def test_changed_drops_a_staged_deletion(capsys, repo) -> None:
    git(repo, "rm", "-q", "app/b.py")
    run = _check(capsys, repo, "--changed")
    assert run.code == 0
    assert _scanned(run, repo) == {"app/c.py"}


def test_changed_drops_a_staged_file_deleted_from_disk(capsys, repo) -> None:
    write(repo, "app/e.py", RSA_2048)
    git(repo, "add", "app/e.py")
    (repo / "app/e.py").unlink()
    run = _check(capsys, repo, "--changed")
    assert run.code == 0
    assert _scanned(run, repo) == {"app/c.py"}
    reasons = not_scanned_reasons(run.report, repo)
    assert reasons.get("app/e.py") in (None, "deleted")


def test_changed_keeps_ignore_rules(capsys, repo) -> None:
    write(repo, ".vultureignore", "skipme/\n")
    write(repo, "skipme/x.py", RSA_2048)
    git(repo, "add", "-f", ".vultureignore", "skipme/x.py")
    assert_hidden_only_by_rules(repo, {"skipme/x.py"})
    run = _check(capsys, repo, "--changed")
    assert "app/c.py" in _scanned(run, repo)
    assert "skipme/x.py" not in _scanned(run, repo)
    assert not_scanned_reasons(run.report, repo).get("skipme/x.py") == "ignored"


@pytest.mark.parametrize("name", ["app/with space.py", "app/ünïcode.py"])
def test_changed_handles_unusual_names(capsys, repo, name: str) -> None:
    """`-z` output: a space or a non-ASCII byte must not mangle the path."""
    write(repo, name, RSA_2048)
    git(repo, "add", name)
    run = _check(capsys, repo, "--changed")
    assert _scanned(run, repo) == {"app/c.py", name}


def test_changed_runs_no_fsmonitor_hook(capsys, repo, neutral_dir) -> None:
    """Every git call runs with `-c core.fsmonitor=false`."""
    marker = neutral_dir / "fsmonitor-ran"
    hook = neutral_dir / "hook.sh"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
    git(repo, "config", "core.fsmonitor", str(hook))
    # Control: the design's own diff command, without the override, does run
    # the hook -- so the assertion below is not vacuous.
    git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=d",
        "--no-ext-diff", "--no-textconv")
    assert marker.exists(), "control: git did not run the fsmonitor hook"
    marker.unlink()
    run = _check(capsys, repo, "--changed")
    assert _scanned(run, repo) == {"app/c.py"}
    assert not marker.exists()


def test_changed_outside_git_is_an_error(capsys, neutral_dir) -> None:
    """F18: usage message naming the default whole-repository mode."""
    root = neutral_dir / "plain"
    write(root, "one.py", RSA_2048)
    run = _check(capsys, root, "--changed")
    assert run.code == 2
    assert "whole" in run.text.lower()


def test_changed_without_git_binary_is_an_error(capsys, repo, neutral_dir, monkeypatch) -> None:
    """F19: git missing in a change-set mode -> exit 2 naming the cause."""
    empty_bin = neutral_dir / "bin_empty"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    run = _check(capsys, repo, "--changed")
    assert run.code == 2
    assert "git" in run.text.lower()


# --- --base REF -----------------------------------------------------------------


@pytest.fixture
def branched(neutral_dir: Path) -> Path:
    """main: a, b, c, gone. feature (HEAD) changes a, adds n, deletes gone.
    main then moves on (changes c) -- outside the merge-base diff."""
    root = init_repo(neutral_dir / "repo")
    for name in ("a", "b", "c", "gone"):
        write(root, f"app/{name}.py", PLAIN)
    commit_all(root, "base")
    git(root, "checkout", "-q", "-b", "feature")
    write(root, "app/a.py", RSA_2048)
    write(root, "app/n.py", RSA_2048)
    (root / "app/gone.py").unlink()
    commit_all(root, "feature")
    git(root, "checkout", "-q", "main")
    write(root, "app/c.py", RSA_2048)
    commit_all(root, "main moves on")
    git(root, "checkout", "-q", "feature")
    return root


def test_base_is_the_merge_base_diff(capsys, branched) -> None:
    run = _check(capsys, branched, "--base", "main")
    assert run.code == 0
    assert run.report["selection"]["mode"] == "base"
    assert run.report["selection"]["base_ref"] == "main"
    assert _scanned(run, branched) == {"app/a.py", "app/n.py"}


def test_base_unknown_ref_is_an_error(capsys, branched) -> None:
    run = _check(capsys, branched, "--base", "no-such-branch")
    assert run.code == 2


@pytest.mark.parametrize("ref", ["-x", "--output=leak.txt"])
def test_base_ref_starting_with_dash_is_refused(capsys, branched, ref: str) -> None:
    """The ref EXISTS (git accepts `refs/heads/-x`), so only the leading-dash
    rule can refuse it; an option-shaped ref must never reach git as an option."""
    made = git(branched, "update-ref", f"refs/heads/{ref}", "HEAD", check=False)
    if ref == "-x":
        assert made.returncode == 0, made.stderr
    run = run_check(["--types", "cbom", "--root", str(branched), f"--base={ref}"], capsys)
    assert run.code == 2
    assert not (branched / "leak.txt").exists()


def test_base_without_merge_base_names_the_fix(capsys, branched) -> None:
    """F19: no merge base (shallow clone, unrelated history) -> exit 2, fix named."""
    git(branched, "checkout", "-q", "--orphan", "island")
    commit_all(branched, "unrelated")
    run = _check(capsys, branched, "--base", "main")
    assert run.code == 2
    assert "fetch" in run.text.lower()


def test_base_outside_git_is_an_error(capsys, neutral_dir) -> None:
    root = neutral_dir / "plain"
    write(root, "one.py", RSA_2048)
    run = _check(capsys, root, "--base", "main")
    assert run.code == 2
    assert "whole" in run.text.lower()


# --- named files ----------------------------------------------------------------


def test_named_files_are_exactly_those(capsys, repo) -> None:
    run = _check(capsys, repo, str(repo / "app/a.py"), str(repo / "app/d.py"))
    assert run.code == 0
    assert run.report["selection"]["mode"] == "files"
    assert _scanned(run, repo) == {"app/a.py", "app/d.py"}


def test_named_file_outside_the_root_is_refused(capsys, repo, neutral_dir) -> None:
    """Refused: either a usage error (2) or listed as `outside_root`; never
    scanned, and never a silent pass that claims it was checked."""
    outside = write(neutral_dir / "elsewhere", "x.py", RSA_2048)
    run = _check(capsys, repo, str(repo / "app/a.py"), str(outside))
    assert run.code in (0, 2)
    if run.code == 2:
        return
    assert _scanned(run, repo) == {"app/a.py"}
    reasons = {e.get("reason") for e in run.report["not_scanned"]
               if str(e.get("path", "")).endswith("x.py")}
    assert reasons == {"outside_root"}


def test_named_ignored_file_is_not_scanned(capsys, repo) -> None:
    write(repo, ".vultureignore", "skipme/\n")
    write(repo, "skipme/x.py", RSA_2048)
    assert_hidden_only_by_rules(repo, {"skipme/x.py"})
    run = _check(capsys, repo, str(repo / "app/a.py"), str(repo / "skipme/x.py"))
    assert _scanned(run, repo) == {"app/a.py"}
    assert not_scanned_reasons(run.report, repo).get("skipme/x.py") == "ignored"


def test_named_missing_file_is_dropped(capsys, repo) -> None:
    """Deleted files are always dropped (§5.14): a named file that is not on
    disk is never scanned; the named file that exists still is (or the run is a
    usage error -- the design leaves that choice open)."""
    run = _check(capsys, repo, str(repo / "app/a.py"), str(repo / "app/missing.py"))
    assert run.code in (0, 2)
    if run.code == 2:
        return
    assert _scanned(run, repo) == {"app/a.py"}
    assert not_scanned_reasons(run.report, repo).get("app/missing.py") in (None, "deleted")
