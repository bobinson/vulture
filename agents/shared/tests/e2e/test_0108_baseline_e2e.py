"""0108 S7 E2E: the baseline of ``vulture check`` as a user meets it (design
§4.8, §4.9, §4.10, §6, §7; F7, F8, F9, F14, F19, F20, F21).

In process (``shared.offline.check.main``) with fake engines, in temp folders
and git repositories:

- a CI job adopts a baseline: a full run writes it; the next run passes; a
  new finding between two old ones blocks alone; a fixed one counts as stale;
  the documented limits of nearest-line pairing hold;
- a pull-request job reads the base branch's copy outside the checkout: it is
  named as given and never as a file that can hide findings, while a staged
  copy passed to ``--baseline`` is; ``stale`` is null in a change set;
- a broken baseline stops the job (usage error naming the file and cause);
  ``--baseline`` with ``--write-baseline``, and ``--write-baseline`` outside a
  full run, are refused;
- a write is refused when an engine failed or is partial, and names every
  cause with its remedy; a write that fails, or whose target is a symlink or a
  folder, leaves the old file and no temp file;
- a baseline written by Python holds Go's v2 values: every row of the shared
  vector file (``backend/pkg/findingid/testdata/v2_vectors.json``), a file name
  that is not UTF-8 included.

The wording each case asserts is the one pinned in
``tests/unit/offline/test_0108_baseline.py``. Nothing here is green at RED.
"""

from __future__ import annotations

import json
import os
import random
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.offline import fingerprint
from tests.support.baseline_runs import (
    AST_NOTE,
    BAD_FILES,
    LONG_NOTE,
    REMEDIES,
    all_pairs_rule,
    bad_file,
    baseline_file,
    both_flags_line,
    document,
    engine,
    entries,
    fp,
    lines_naming,
    new_lines,
    one_usage_line,
    raw_file,
    row,
    rows_at,
    run,
)
from tests.support.fake_skills import commit_all, engine_block, git, init_repo, neutral_root
from tests.support.gate_engines import CHANGE_NOTE, hide_lines, the_note
from tests.unit.offline._support import AGENTS_DIR, write

CODE = "def a():\n    return 1\n"
VECTORS = AGENTS_DIR.parent / "backend" / "pkg" / "findingid" / "testdata" / "v2_vectors.json"


@pytest.fixture
def base() -> Iterator[Path]:
    with neutral_root() as folder:
        (folder / "out").mkdir()
        yield folder


@pytest.fixture
def root(base: Path) -> Path:
    write(base / "repo", "app/a.py", CODE)
    return base / "repo"


@pytest.fixture
def out(base: Path) -> Path:
    return base / "out"


@pytest.fixture
def repo(base: Path) -> Path:
    repo = init_repo(base / "git")
    write(repo, "app/a.py", CODE)
    commit_all(repo, "base")
    return repo


def _flags(report: dict) -> list[bool]:
    return [f["baseline"] for f in report["findings"]]


# --- a CI job adopts a baseline -----------------------------------------------------------------


def test_a_ci_job_adopts_a_baseline_and_then_only_new_findings_block(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    other = row(7, "medium", check_id="fake.other")
    noline = row(None, check_id="fake.noline")
    rollup = row(3, is_rollup=True)
    target = out / "base.json"

    engine(monkeypatch, "gate", [row(50), row(10), other, noline, rollup])
    first = run(capsys, root, "gate", "--write-baseline", str(target), "--tool-version", "1.0.0")
    assert first.report is not None, first.text
    assert (first.code, first.report["verdict"]) == (1, "blocked"), first.text
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written == document({fp(row(10)): [10, 50], fp(other): [7], fp(noline): [0]}, "1.0.0")
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert entries(out) == ["base.json"]

    again = run(capsys, root, "gate", "--baseline", str(target))
    assert (again.code, again.report["verdict"]) == (0, "pass"), again.text
    assert _flags(again.report) == [True, True, True, True]
    assert again.report["baseline"] == {"path": str(target), "matched": 4, "new": 0, "stale": 0}
    assert again.report["blocking_rows"] == []

    engine(monkeypatch, "gate", [row(10), row(30), row(50), other, noline])
    added = run(capsys, root, "gate", "--baseline", str(target))
    assert (added.code, added.report["verdict"]) == (1, "blocked"), added.text
    assert _flags(added.report) == [True, False, True, True, True]
    assert added.report["blocking_rows"] == [1]
    assert engine_block(added.report, "gate")["summary"]["blocking"] == 1

    engine(monkeypatch, "gate", [row(10), noline])
    fixed = run(capsys, root, "gate", "--baseline", str(target))
    assert (fixed.code, fixed.report["verdict"]) == (0, "pass"), fixed.text
    assert fixed.report["baseline"] == {"path": str(target), "matched": 2, "new": 0, "stale": 2}


@pytest.mark.parametrize(
    ("known", "current", "new"),
    [
        ([10, 50], [15, 55], []),  # an edit above them: every line shifts, nothing new
        ([20], [10, 30], [30]),  # a tie goes to the lower line
        ([10], [10, 10], [10]),  # the list length caps the matches
        ([10, 10], [10, 10, 10], [10]),  # repeated lines pair one by one, in report order
        ([10, 50], [50, 80], []),  # fix one, add one: looks unchanged (documented)
        ([10, 50], [10, 12, 95], [95]),  # the moved row is reported (documented)
        ([10, 50], [15, 52, 55], [55]),  # the moved row is reported (documented)
    ],
)
def test_the_documented_pairing_holds_through_check(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    known: list[int],
    current: list[int],
    new: list[int],
) -> None:
    given = baseline_file(out / "base.json", [(row(0), known)])
    engine(monkeypatch, "gate", rows_at(*current))
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert [f["line_start"] for f in done.report["findings"] if not f["baseline"]] == new
    assert done.code == (1 if new else 0), done.text


def test_a_generated_file_with_hundreds_of_rows_of_one_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    """One check can have hundreds of rows in one generated file: a baseline of
    300 rows on 121 lines, then 10% fixed, the lower half shifted, 25 added."""
    rng = random.Random(1080)
    old = [rng.randint(0, 120) for _ in range(300)]
    target = out / "base.json"
    engine(monkeypatch, "gate", rows_at(*old))
    first = run(capsys, root, "gate", "--write-baseline", str(target))
    assert first.code == 1, first.text
    current = [line + 3 * (line > 60) for line in old if rng.random() > 0.1]
    current += [rng.randint(0, 130) for _ in range(25)]
    rng.shuffle(current)
    engine(monkeypatch, "gate", rows_at(*current))
    done = run(capsys, root, "gate", "--baseline", str(target))
    assert done.report is not None, done.text
    paired = {i for i, f in enumerate(done.report["findings"]) if f["baseline"]}
    assert paired == all_pairs_rule(current, old)
    assert done.report["baseline"] == {
        "path": str(target),
        "matched": len(paired),
        "new": len(current) - len(paired),
        "stale": len(old) - len(paired),
    }
    assert done.report["blocking_rows"] == sorted(set(range(len(current))) - paired)


# --- a pull-request job ----------------------------------------------------------------------------


def test_a_pull_request_reads_the_base_branch_copy_outside_the_checkout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path
) -> None:
    raw_file(repo / ".vulture-baseline.json", document({}))
    write(repo, "app/b.py", CODE)
    git(repo, "add", "-A")
    base_copy = baseline_file(out / "runner-temp" / "base.json", [(row(0), [10, 90])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(base_copy))
    assert done.report is not None, done.text
    assert done.report["baseline"] == {
        "path": str(base_copy),
        "matched": 1,
        "new": 0,
        "stale": None,
    }
    assert "suppressors_changed" not in done.report
    assert hide_lines(done.err) == []
    assert (done.code, done.report["verdict"]) == (0, "pass"), done.text


def test_a_pull_request_that_edits_the_baseline_it_reads_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    own = baseline_file(repo / "ci" / ".vulture-baseline.json", [(row(0), [10])])
    git(repo, "add", "-A")
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(own))
    assert done.report is not None, done.text
    assert done.report["baseline"]["path"] == "ci/.vulture-baseline.json"
    assert done.report["suppressors_changed"] == ["ci/.vulture-baseline.json"]
    assert "ci/.vulture-baseline.json" in the_note(done.err, CHANGE_NOTE)


# --- a baseline the job cannot use ---------------------------------------------------------------


@pytest.mark.parametrize("case", sorted(BAD_FILES))
def test_a_broken_baseline_stops_the_job(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    case: str,
) -> None:
    content, causes = BAD_FILES[case]
    path = bad_file(out, content)
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(path))
    assert (done.code, done.report) == (2, None), done.text
    line = one_usage_line(done.err, path)
    assert all(cause in line for cause in causes), (causes, line)


@pytest.mark.parametrize("kind", ["folder", "not utf-8"])
def test_a_baseline_that_cannot_be_read_stops_the_job(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    kind: str,
) -> None:
    path = out / "base.json"
    if kind == "folder":
        path.mkdir()
    else:
        path.write_bytes(b'{"schema": "vulture-baseline/1\xff"}')
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(path))
    assert (done.code, done.report) == (2, None), done.text
    line = one_usage_line(done.err, path)
    assert "cannot read" in line or "not valid JSON" in line, line


def test_reading_and_writing_a_baseline_at_once_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = raw_file(out / "base.json", document({}))
    engine(monkeypatch, "gate", [row(1)])
    done = run(
        capsys, root, "gate", "--baseline", str(given), "--write-baseline", str(out / "n.json")
    )
    assert (done.code, done.report) == (2, None), done.text
    assert "together" in both_flags_line(done.err)
    assert entries(out) == ["base.json"]


@pytest.mark.parametrize("mode", ["changed", "base", "files"])
def test_a_baseline_is_written_only_by_a_full_run(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    repo: Path,
    out: Path,
    mode: str,
) -> None:
    write(repo, "app/b.py", CODE)
    git(repo, "add", "app/b.py")
    picks = {
        "changed": ["--changed"],
        "base": ["--base", "main"],
        "files": [str(repo / "app/b.py")],
    }
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, repo, "gate", "--write-baseline", str(out / "n.json"), *picks[mode])
    assert (done.code, done.report) == (2, None), done.text
    assert "unrecognized arguments" not in done.err, done.err
    named = lines_naming(done.err, "--write-baseline")
    assert len(named) == 1 and "full run" in named[0], done.err
    assert entries(out) == []


# --- a write that is refused or fails ----------------------------------------------------------------


REFUSALS = {
    "engine error": ({"errors": ["partly skill x failed: boom"]}, ["boom"]),
    "long lines": (
        {"inventory": {"partial": True}, "say": LONG_NOTE},
        ["VULTURE_CWE778_MAX_LINE_CHARS", "run again"],
    ),
    "ast fallback": (
        {"inventory": {"partial": True}, "say": AST_NOTE},
        ["VULTURE_CWE778_MAX_LINE_CHARS", "run again"],
    ),
    **{
        reason: (
            {
                "inventory": {"partial": True},
                "not_scanned": [{"path": "app/a.py", "reason": reason}],
            },
            ["app/a.py", remedy],
        )
        for reason, remedy in REMEDIES.items()
    },
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_a_refused_write_keeps_the_old_baseline_and_says_why(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    case: str,
) -> None:
    kw, words = REFUSALS[case]
    target = out / "base.json"
    target.write_bytes(b"old baseline bytes\n")
    engine(monkeypatch, "partly", [row(1)], **kw)
    plain = run(capsys, root, "partly")
    done = run(capsys, root, "partly", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    added = new_lines(plain.err, done.err)
    assert all(w in added for w in [str(target), "partly", *words]), added
    assert target.read_bytes() == b"old baseline bytes\n"
    assert entries(out) == ["base.json"]


def test_a_write_that_fails_keeps_the_old_baseline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    target = out / "base.json"
    target.write_bytes(b"old baseline bytes\n")
    real = os.replace

    def refuse(src, dst, *args, **kwargs):
        if os.fspath(dst) == str(target):
            raise OSError(28, "no space left (test)")
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", refuse)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert any("no space left (test)" in line for line in lines_naming(done.err, str(target)))
    assert target.read_bytes() == b"old baseline bytes\n"
    assert entries(out) == ["base.json"]


@pytest.mark.parametrize("kind", ["live symlink", "dangling symlink", "folder", "missing folder"])
def test_a_target_that_cannot_take_the_baseline(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    base: Path,
    kind: str,
) -> None:
    victim = base / "victim.txt"
    target = out / "base.json"
    if kind == "live symlink":
        victim.write_text("victim\n", encoding="utf-8")
    if kind.endswith("symlink"):
        target.symlink_to(victim)
    elif kind == "folder":
        target.mkdir()
    else:
        target = out / "gone" / "base.json"
    before = entries(out)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert lines_naming(done.err, str(target)), done.err
    assert entries(out) == before
    assert victim.exists() == (kind == "live symlink")
    if kind == "live symlink":
        assert victim.read_text(encoding="utf-8") == "victim\n"


def test_a_symlink_swapped_in_after_the_check_is_replaced(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    base: Path,
) -> None:
    victim = base / "victim.txt"
    victim.write_text("victim\n", encoding="utf-8")
    regular = base / "regular.txt"
    regular.write_text("x\n", encoding="utf-8")
    target = out / "base.json"
    target.symlink_to(victim)
    real = os.lstat

    def as_if_regular(path, *args, **kwargs):
        if os.fspath(path) == str(target):
            return real(regular)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", as_if_regular)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    monkeypatch.setattr(os, "lstat", real)
    assert done.report is not None, done.text
    assert done.code == 1, done.text
    assert not target.is_symlink()
    assert json.loads(target.read_text(encoding="utf-8"))["fingerprints"] == {fp(row(10)): [10]}
    assert victim.read_text(encoding="utf-8") == "victim\n"
    assert entries(out) == ["base.json"]


# --- the baseline holds Go's v2 ---------------------------------------------------------------------


def test_a_written_baseline_holds_go_s_v2_for_every_vector(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert len(vectors) == 26
    assert any(v["file_path"] == "a\udcff.py" for v in vectors)
    for v in vectors:
        assert fingerprint.v2(v) == v["v2"], v["name"]
    findings = [
        {
            **{k: v[k] for k in ("check_id", "title", "file_path", "category", "agent_type")},
            "severity": "low",
            "line_start": i,
        }
        for i, v in enumerate(vectors)
        if not v["is_rollup"]
    ]
    target = out / "base.json"
    engine(monkeypatch, "gate", findings)
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (0, "pass"), done.text
    written = json.loads(target.read_text(encoding="utf-8"))["fingerprints"]
    assert set(written) == {v["v2"] for v in vectors if not v["is_rollup"]}
    again = run(capsys, root, "gate", "--baseline", str(target))
    assert again.report is not None, again.text
    assert again.report["baseline"]["new"] == 0, again.text
    assert again.report["baseline"]["matched"] == len(findings)


def test_a_surrogate_pair_built_in_code_matches_the_joined_character() -> None:
    known = {"check_id": "cwe.x.y", "title": "t", "category": "CWE-1", "agent_type": "cwe"}
    split = fingerprint.v2({**known, "file_path": "f" + chr(0xD83D) + chr(0xDE00) + ".py"})
    assert split == fingerprint.v2({**known, "file_path": "f\U0001f600.py"})
