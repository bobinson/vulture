"""0108 S7: the baseline of ``vulture check`` (design §4.8, §4.9, §4.10, §6, §7;
F7, F8, F9, F14, F19, F20, F21).

``--write-baseline FILE`` writes ``vulture-baseline/1``: per v2 fingerprint, the
sorted ``line_start`` values of the non-rollup findings of one complete full
run (0 for a row with no line), keys sorted, ``json.dumps(indent=1,
sort_keys=True)``; no path and no code. ``--baseline FILE`` pairs each current
row with a baseline line of its fingerprint by nearest line (ties: lower
baseline line, then lower row line, then report order); a paired row is
``baseline: true``, never blocks, and is left out of ``blocking_rows`` and
``summary.blocking``. The report gains ``baseline: {path, matched, new,
stale}``; ``stale`` is ``null`` unless the run is full.

Wording pinned here (each line also names the file; text only the new code
prints, so an unknown-flag error cannot pass a case):

- a baseline that cannot be loaded: one ``vulture check: error:`` line naming
  the file and its cause: ``cannot read`` (missing file, a directory), ``not
  valid JSON``, ``vulture-baseline/1`` (not an object, no or another schema;
  another schema also names the value found), ``fingerprints`` (missing or not
  an object), the bad key itself (not 32 lowercase hex), the key and
  ``non-negative integers`` (a bad value);
- ``--baseline`` with ``--write-baseline``: one line naming both flags and
  ``together``; ``--write-baseline`` outside a full run: one line naming
  ``--write-baseline`` and ``full run``;
- a refused write (an engine ``failed`` or ``partial``): the lines it adds name
  the target, each such engine and each cause with its remedy: the error;
  each ``not_scanned`` entry's path with ``VULTURE_MAX_FILE_SIZE``
  (``too_large``), ``VULTURE_SCAN_MINIFIED`` (``minified``),
  ``VULTURE_MAX_FILES`` (``truncated``) or ``readable`` (``unreadable``);
  and, for a ``partial`` engine, ``VULTURE_CWE778_MAX_LINE_CHARS`` and ``run
  again`` (skipped long lines and an AST fallback have no entry);
- a failed write: a line naming the target and the OS error's text.

The write goes through ``os.lstat``, ``tempfile.mkstemp`` in the target's
folder, mode 0644, fsync and ``os.replace`` (P24): the tests patch
``os.replace`` and ``os.lstat`` by those names.

Green at RED (guard): ``test_without_baseline_flags_no_row_is_marked``.
"""

from __future__ import annotations

import json
import os
import random
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.offline import baseline
from tests.support.baseline_runs import (
    AST_NOTE,
    BAD_FILES,
    CHECK_ID,
    CODE,
    KEY,
    LONG_NOTE,
    REMEDIES,
    all_pairs_rule,
    bad_file,
    baseline_file,
    baseline_flags,
    both_flags_line,
    change_set_args,
    document,
    engine,
    entries,
    fp,
    lines_naming,
    lstat_as_regular,
    new_at,
    new_lines,
    one_usage_line,
    raw_file,
    refuse_rename,
    row,
    rows_at,
    run,
)
from tests.support.fake_skills import engine_block
from tests.support.gate_engines import CHANGE_NOTE, FILES_NOTE, hide_lines, the_note
from tests.unit.offline._support import commit_all, git, init_repo, write


@pytest.fixture
def root(neutral_dir: Path) -> Path:
    root = neutral_dir / "repo"
    write(root, "app/a.py", CODE)
    return root


@pytest.fixture
def out(neutral_dir: Path) -> Path:
    """A folder outside the root for baseline files."""
    folder = neutral_dir / "out"
    folder.mkdir()
    return folder


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    repo = init_repo(neutral_dir / "git")
    write(repo, "app/a.py", CODE)
    commit_all(repo, "base")
    write(repo, "app/b.py", CODE)
    git(repo, "add", "app/b.py")
    return repo


@pytest.fixture
def umask_077() -> Iterator[None]:
    old = os.umask(0o077)
    yield
    os.umask(old)


# --- the file: write, then load -------------------------------------------------------------


def test_write_then_load_round_trips_sorted_lines(out: Path) -> None:
    other = row(7, check_id="fake.other")
    found = [
        row(50),
        row(10),
        other,
        row(None, check_id="fake.noline"),
    ]
    target = out / "base.json"
    baseline.write(target, found, "1.2.3")
    expected = {fp(row(10)): [10, 50], fp(other): [7], fp(row(None, check_id="fake.noline")): [0]}
    text = target.read_text(encoding="utf-8")
    assert json.loads(text) == document(expected, "1.2.3")
    assert text.rstrip("\n") == json.dumps(document(expected, "1.2.3"), indent=1, sort_keys=True)
    assert baseline.load(target) == expected
    assert list(baseline.load(target)) == sorted(expected)


def test_the_file_holds_no_path_and_no_code(out: Path) -> None:
    found = [row(4, file_path="src/secret_place.py", code_snippet="password = 'hunter2'")]
    target = out / "base.json"
    baseline.write(target, found, "dev")
    text = target.read_text(encoding="utf-8")
    assert "secret_place" not in text and "hunter2" not in text
    assert set(json.loads(text)) == {"schema", "tool_version", "fingerprints"}


def test_load_sorts_each_list(out: Path) -> None:
    target = raw_file(out / "base.json", document({KEY: [50, 10, 10]}))
    assert baseline.load(target) == {KEY: [10, 10, 50]}


def test_an_empty_baseline_loads(out: Path) -> None:
    assert baseline.load(raw_file(out / "base.json", document({}))) == {}


def test_load_raises_check_error_on_a_bad_file(out: Path) -> None:
    from shared.offline.selection import CheckError

    with pytest.raises(CheckError):
        baseline.load(raw_file(out / "base.json", {"schema": "other"}))
    with pytest.raises(CheckError):
        baseline.load(out / "missing.json")


# --- a baseline that cannot be loaded: usage error, exit 2 ----------------------------------


@pytest.mark.parametrize("case", sorted(BAD_FILES))
def test_a_bad_baseline_is_a_usage_error_naming_the_file_and_cause(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path, case: str
) -> None:
    content, causes = BAD_FILES[case]
    path = bad_file(out, content)
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(path))
    assert (done.code, done.report) == (2, None), done.text
    line = one_usage_line(done.err, path)
    assert all(cause in line for cause in causes), (causes, line)


def test_a_folder_as_baseline_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(out))
    assert (done.code, done.report) == (2, None), done.text
    assert "cannot read" in one_usage_line(done.err, out)


def test_a_baseline_that_is_not_utf8_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    path = out / "base.json"
    path.write_bytes(b'{"schema": "vulture-baseline/1\xff"}')
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(path))
    assert (done.code, done.report) == (2, None), done.text
    line = one_usage_line(done.err, path)
    assert "not valid JSON" in line or "cannot read" in line, line


# --- flags that do not go together ---------------------------------------------------------


def test_baseline_and_write_baseline_together_are_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = raw_file(out / "base.json", document({}))
    target = out / "new.json"
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate", "--baseline", str(given), "--write-baseline", str(target))
    assert (done.code, done.report) == (2, None), done.text
    assert "together" in both_flags_line(done.err), done.err
    assert not target.exists()


@pytest.mark.parametrize("mode", ["changed", "base", "files"])
def test_write_baseline_needs_a_full_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path, mode: str
) -> None:
    target = out / "new.json"
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, repo, "gate", "--write-baseline", str(target), *change_set_args(repo, mode))
    assert (done.code, done.report) == (2, None), done.text
    assert "unrecognized arguments" not in done.err, done.err
    named = lines_naming(done.err, "--write-baseline")
    assert len(named) == 1 and "full run" in named[0], done.err
    assert not target.exists()


# --- pairing (mark), fake rows of one fingerprint ------------------------------------------


def _mark(base: list[int], current: list[int], full: bool = True) -> tuple[list[dict], dict]:
    found = rows_at(*current)
    known = {fp(row(0)): sorted(base)} if base else {}
    counts = baseline.mark(found, known, full)
    return found, counts


@pytest.mark.parametrize(
    ("base", "current", "new", "stale"),
    [
        ([10, 50], [10, 30, 50], [30], 0),  # a finding added between two old ones
        ([10, 50], [15, 55], [], 0),  # an edit above them shifts every line
        ([20], [10, 30], [30], 0),  # a tie: the lower line takes the pair
        ([10], [10, 10], [10], 0),  # the list length caps the matches
        ([10, 50], [50, 80], [], 0),  # documented limit: fix one, add one, looks unchanged
        ([10, 50], [10, 12, 95], [95], 0),  # documented limit: the moved row is reported
        ([10, 50], [15, 52, 55], [55], 0),  # documented limit: the moved row is reported
        ([10, 50, 90], [10], [], 2),  # two fixed: stale
        ([], [5, 6], [5, 6], 0),  # nothing known
    ],
)
def test_nearest_line_pairing(
    base: list[int], current: list[int], new: list[int], stale: int
) -> None:
    found, counts = _mark(base, current)
    assert new_at(found) == new
    assert counts == {"matched": len(current) - len(new), "new": len(new), "stale": stale}


def test_two_rows_on_one_line_the_earlier_row_takes_the_pair() -> None:
    found = [row(10, "high"), row(10, "low")]
    baseline.mark(found, {fp(row(10)): [10]}, True)
    assert baseline_flags(found) == [True, False]
    found = [row(10, "low"), row(10, "high")]
    baseline.mark(found, {fp(row(10)): [10]}, True)
    assert baseline_flags(found) == [True, False]


def test_stale_is_null_unless_full() -> None:
    _, counts = _mark([10, 50, 90], [10], full=False)
    assert counts == {"matched": 1, "new": 0, "stale": None}


def test_a_fingerprint_with_no_current_row_is_all_stale() -> None:
    found = rows_at(10)
    counts = baseline.mark(found, {fp(row(0)): [10], KEY: [1, 2, 3]}, True)
    assert counts == {"matched": 1, "new": 0, "stale": 3}


def test_rows_of_other_fingerprints_do_not_pair() -> None:
    found = [row(10), row(10, check_id="fake.other")]
    counts = baseline.mark(found, {fp(row(10)): [10]}, True)
    assert baseline_flags(found) == [True, False]
    assert counts == {"matched": 1, "new": 1, "stale": 0}


def test_a_row_with_no_line_pairs_with_line_0() -> None:
    found = [row(None), row(None, line_start=None, check_id="fake.x")]
    del found[1]["line_start"]
    counts = baseline.mark(found, {fp(row(None)): [0], fp(found[1]): [0]}, True)
    assert baseline_flags(found) == [True, True]
    assert counts == {"matched": 2, "new": 0, "stale": 0}


def test_the_heap_pairs_as_the_all_pairs_rule_on_200_random_groups() -> None:
    rng = random.Random(108)
    checked = 0
    for _ in range(200):
        current = [rng.randint(0, 30) for _ in range(rng.randint(0, 9))]
        base = [rng.randint(0, 30) for _ in range(rng.randint(1, 9))]
        found = [row(line, rng.choice(["low", "high"])) for line in current]
        counts = baseline.mark(found, {fp(row(0)): sorted(base)}, True)
        paired = {i for i, f in enumerate(found) if f["baseline"]}
        want = all_pairs_rule(current, base)
        assert paired == want, (current, base)
        assert counts == {
            "matched": len(want),
            "new": len(current) - len(want),
            "stale": len(base) - len(want),
        }
        checked += 1
    assert checked == 200


# --- the report: findings[].baseline and the baseline block ---------------------------------


def test_without_baseline_flags_no_row_is_marked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    """Green at RED (guard): the frozen equality tests never pass --baseline."""
    engine(monkeypatch, "gate", [row(1)])
    done = run(capsys, root, "gate")
    assert done.report is not None, done.text
    assert "baseline" not in done.report
    assert all("baseline" not in f for f in done.report["findings"])


def test_the_baseline_block_in_a_full_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = baseline_file(out / "base.json", [(row(0), [10, 50, 90])])
    engine(monkeypatch, "gate", [row(10, "low"), row(20, "low"), row(30, "low", is_rollup=True)])
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert [f["baseline"] for f in done.report["findings"]] == [True, True]
    assert done.report["baseline"] == {"path": str(given), "matched": 2, "new": 0, "stale": 1}


def test_rows_are_marked_in_place_on_the_engine_s_own_dicts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    """Each non-rollup row gains ``baseline``; a rollup row gains nothing."""
    given = baseline_file(out / "base.json", [(row(0), [10])])
    own = [row(10), row(40), row(10, is_rollup=True)]
    engine(monkeypatch, "gate", own, shared=True)
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert baseline_flags(own) == [True, False, None]


def test_matched_and_new_add_up_over_every_engine(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    other = row(5, check_id="fake.alert")
    given = baseline_file(out / "base.json", [(row(0), [10]), (other, [5])])
    engine(monkeypatch, "gate", [row(10), row(70)])
    engine(monkeypatch, "alert", [other], gate=None)
    done = run(capsys, root, "gate,alert", "--baseline", str(given))
    assert done.report is not None, done.text
    assert [f["baseline"] for f in done.report["findings"]] == [True, False, True]
    block = done.report["baseline"]
    assert (block["matched"], block["new"]) == (2, 1)
    assert block["matched"] + block["new"] == len(done.report["findings"])


def test_stale_is_null_in_a_changed_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path
) -> None:
    given = baseline_file(out / "base.json", [(row(0), [10, 50])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(given))
    assert done.report is not None, done.text
    assert done.report["baseline"] == {"path": str(given), "matched": 1, "new": 0, "stale": None}


def test_a_baseline_under_the_root_is_named_root_relative(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    given = baseline_file(root / "ci/.vulture-baseline.json", [(row(0), [10])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert done.report["baseline"]["path"] == "ci/.vulture-baseline.json"


def test_a_baseline_outside_the_root_is_named_as_given(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = baseline_file(out / "runner-temp" / "base.json", [(row(0), [10])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert done.report["baseline"]["path"] == str(given)


# --- the gate: only new rows block ------------------------------------------------------------


def test_a_paired_high_row_does_not_block(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = baseline_file(out / "base.json", [(row(0), [10])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (0, "pass"), done.text
    assert engine_block(done.report, "gate")["summary"]["blocking"] == 0
    assert done.report["blocking_rows"] == []
    assert done.report["findings"][0]["baseline"] is True


def test_the_same_row_unpaired_blocks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = baseline_file(out / "base.json", [(row(0, check_id="fake.other"), [10])])
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (1, "blocked"), done.text
    assert engine_block(done.report, "gate")["summary"]["blocking"] == 1
    assert done.report["blocking_rows"] == [0]
    assert done.report["findings"][0]["baseline"] is False
    assert done.report["baseline"]["stale"] == 1


def test_only_the_new_row_is_in_blocking_rows(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    given = baseline_file(out / "base.json", [(row(0), [10, 50])])
    engine(monkeypatch, "gate", rows_at(10, 30, 50))
    done = run(capsys, root, "gate", "--baseline", str(given), "--exit-on", "medium")
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (1, "blocked"), done.text
    assert done.report["blocking_rows"] == [1]
    assert engine_block(done.report, "gate")["summary"]["blocking"] == 1


# --- --write-baseline through check -----------------------------------------------------------


def test_a_full_run_writes_the_baseline_and_keeps_its_verdict(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    umask_077: None,
) -> None:
    other = row(3, "medium", check_id="fake.alert", validation_status="likely_fp")
    engine(
        monkeypatch,
        "gate",
        [row(50), row(10), row(2, is_rollup=True), row(None, check_id="fake.n")],
    )
    engine(monkeypatch, "alert", [other], gate=None)
    target = out / "base.json"
    done = run(
        capsys, root, "gate,alert", "--write-baseline", str(target), "--tool-version", "9.9.9"
    )
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (1, "blocked"), done.text
    expected = {fp(row(10)): [10, 50], fp(row(None, check_id="fake.n")): [0], fp(other): [3]}
    assert json.loads(target.read_text(encoding="utf-8")) == document(expected, "9.9.9")
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert entries(out) == ["base.json"]
    assert "baseline" not in done.report
    assert all("baseline" not in f for f in done.report["findings"])


def test_a_written_baseline_passes_the_same_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    engine(monkeypatch, "gate", rows_at(10, 50))
    target = out / "base.json"
    first = run(capsys, root, "gate", "--write-baseline", str(target))
    assert first.code == 1, first.text
    again = run(capsys, root, "gate", "--baseline", str(target))
    assert again.report is not None, again.text
    assert (again.code, again.report["verdict"]) == (0, "pass"), again.text
    assert again.report["baseline"] == {"path": str(target), "matched": 2, "new": 0, "stale": 0}


def test_an_existing_regular_target_is_replaced(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    target = out / "base.json"
    target.write_text("old\n", encoding="utf-8")
    target.chmod(0o600)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.code == 1, done.text
    assert json.loads(target.read_text(encoding="utf-8"))["fingerprints"] == {fp(row(10)): [10]}
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert entries(out) == ["base.json"]


# --- a refused write (P24, F19): nothing written, verdict error ----------------------------------


def _refused(
    capsys: pytest.CaptureFixture, root: Path, target: Path, types: str = "partly"
) -> tuple[object, str]:
    """The run without and with ``--write-baseline target``; the second run and
    the stderr lines the flag added. The flag must give exit 2, verdict error."""
    plain = run(capsys, root, types)
    done = run(capsys, root, types, "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    added = new_lines(plain.err, done.err)
    assert str(target) in added, added
    return done, added


@pytest.mark.parametrize("existed", [False, True])
@pytest.mark.parametrize("cause", ["error", "partial"])
def test_a_failed_or_partial_engine_refuses_the_write(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    cause: str,
    existed: bool,
) -> None:
    if cause == "error":
        engine(monkeypatch, "partly", [row(1)], errors=["partly skill x failed: boom"])
    else:
        engine(monkeypatch, "partly", [row(1)], inventory={"partial": True})
    target = out / "base.json"
    if existed:
        target.write_bytes(b"old baseline bytes\n")
    _, added = _refused(capsys, root, target)
    assert "partly" in added, added
    if existed:
        assert target.read_bytes() == b"old baseline bytes\n"
        assert entries(out) == ["base.json"]
    else:
        assert entries(out) == []


def test_the_refusal_names_the_engine_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    engine(monkeypatch, "partly", [row(1)], errors=["partly skill x failed: boom"])
    _, added = _refused(capsys, root, out / "base.json")
    assert "partly" in added and "boom" in added, added


def test_every_refused_engine_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    engine(monkeypatch, "partly", [row(1)], errors=["partly skill x failed: boom"])
    engine(monkeypatch, "halfway", [], inventory={"partial": True})
    _, added = _refused(capsys, root, out / "base.json", "partly,halfway")
    assert "partly" in added and "halfway" in added, added


@pytest.mark.parametrize("say", [LONG_NOTE, AST_NOTE], ids=["long_lines", "ast_fallback"])
def test_a_partial_engine_with_no_entry_names_both_causes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path, say: str
) -> None:
    engine(monkeypatch, "partly", [row(1)], inventory={"partial": True}, say=say)
    target = out / "base.json"
    done, added = _refused(capsys, root, target)
    assert say in done.err
    assert done.report["not_scanned"] == []
    assert "partly" in added, added
    assert "VULTURE_CWE778_MAX_LINE_CHARS" in added and "run again" in added, added
    assert not target.exists()


@pytest.mark.parametrize("reason", sorted(REMEDIES))
def test_each_not_scanned_entry_is_named_with_its_remedy(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    reason: str,
) -> None:
    remedy = REMEDIES[reason]
    write(root, "big/odd_name.py", CODE)
    engine(
        monkeypatch,
        "partly",
        [row(1)],
        inventory={"partial": True},
        not_scanned=[{"path": "big/odd_name.py", "reason": reason}],
    )
    target = out / "base.json"
    _, added = _refused(capsys, root, target)
    assert "partly" in added and "big/odd_name.py" in added and remedy in added, added
    assert not target.exists()


# --- a failed write (F20) and the target checks (F9) --------------------------------------------


def test_a_failed_rename_leaves_the_old_file_and_no_temp_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    target = out / "base.json"
    target.write_bytes(b"old baseline bytes\n")
    refuse_rename(monkeypatch, target, "rename refused by the test")
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    named = lines_naming(done.err, str(target))
    assert named and any("rename refused by the test" in line for line in named), done.err
    assert target.read_bytes() == b"old baseline bytes\n"
    assert entries(out) == ["base.json"]


def test_a_missing_folder_fails_the_write(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    target = out / "no_such_dir" / "base.json"
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert lines_naming(done.err, str(target)), done.err
    assert entries(out) == []


@pytest.mark.parametrize("dangling", [False, True])
def test_a_symlink_target_is_refused_and_its_target_untouched(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    neutral_dir: Path,
    dangling: bool,
) -> None:
    elsewhere = neutral_dir / "elsewhere"
    elsewhere.mkdir()
    pointed = elsewhere / "victim.txt"
    if not dangling:
        pointed.write_text("victim\n", encoding="utf-8")
    target = out / "base.json"
    target.symlink_to(pointed)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert lines_naming(done.err, str(target)), done.err
    assert target.is_symlink() and os.readlink(target) == str(pointed)
    assert entries(elsewhere) == ([] if dangling else ["victim.txt"])
    if not dangling:
        assert pointed.read_text(encoding="utf-8") == "victim\n"
    assert entries(out) == ["base.json"]


def test_a_folder_target_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path, out: Path
) -> None:
    target = out / "base.json"
    target.mkdir()
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (2, "error"), done.text
    assert lines_naming(done.err, str(target)), done.err
    assert target.is_dir() and entries(target) == []


def test_a_symlink_made_after_the_check_is_replaced_not_written_through(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    root: Path,
    out: Path,
    neutral_dir: Path,
) -> None:
    elsewhere = neutral_dir / "elsewhere"
    elsewhere.mkdir()
    pointed = elsewhere / "victim.txt"
    pointed.write_text("victim\n", encoding="utf-8")
    regular = elsewhere / "regular.txt"
    regular.write_text("x\n", encoding="utf-8")
    target = out / "base.json"
    target.symlink_to(pointed)
    engine(monkeypatch, "gate", [])
    with lstat_as_regular(target, regular):
        done = run(capsys, root, "gate", "--write-baseline", str(target))
    assert done.report is not None, done.text
    assert (done.code, done.report["verdict"]) == (0, "pass"), done.text
    assert not target.is_symlink()
    assert json.loads(target.read_text(encoding="utf-8")) == document({})
    assert pointed.read_text(encoding="utf-8") == "victim\n"
    assert entries(out) == ["base.json"]


def test_a_successful_write_leaves_mode_0644_and_no_temp_file(out: Path, umask_077: None) -> None:
    target = out / "base.json"
    baseline.write(target, [row(10)], "dev")
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert entries(out) == ["base.json"]


def test_write_raises_os_error_and_removes_its_temp_file(
    monkeypatch: pytest.MonkeyPatch, out: Path
) -> None:
    target = out / "base.json"
    refuse_rename(monkeypatch, target, "rename refused by the test")
    with pytest.raises(OSError, match="rename refused by the test"):
        baseline.write(target, [row(10)], "dev")
    assert entries(out) == []


def test_write_refuses_a_target_that_is_not_a_regular_file(out: Path) -> None:
    target = out / "base.json"
    target.symlink_to(out / "victim.txt")
    with pytest.raises(OSError):
        baseline.write(target, [row(10)], "dev")
    assert entries(out) == ["base.json"]
    assert not (out / "victim.txt").exists()


# --- a big tree writes: the selection's own cut makes no engine partial ------------------------


def test_a_big_tree_still_writes(neutral_dir: Path) -> None:
    from tests.support.fake_skills import PNG
    from tests.unit.offline.test_0108_unread import _child

    root = neutral_dir / "repo"
    write(root, "x.py", "x = 1\n")
    write(root, "y.py", "y = 2\n")
    for name in ("p1.png", "p2.png", "p3.png", "p4.png", "p5.png"):
        (root / name).write_bytes(PNG)
    target = neutral_dir / "base.json"
    argv = ["--types", "second", "--root", str(root), "--write-baseline", str(target)]
    got = _child(neutral_dir, 3, argv, root, [])
    report = got["report"]
    assert report["files_selected"] == 7
    assert engine_block(report, "second")["status"] == "complete"
    assert (got["code"], report["verdict"]) == (0, "pass"), report
    assert json.loads(target.read_text(encoding="utf-8"))["fingerprints"] == {}


# --- the baseline file can hide findings (§4.10, F21) ---------------------------------------------


def _staged_baseline(repo: Path) -> Path:
    given = raw_file(repo / ".vulture-baseline.json", document({}))
    git(repo, "add", ".vulture-baseline.json")
    return given


def test_a_staged_baseline_file_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    given = _staged_baseline(repo)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(given))
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == [".vulture-baseline.json"]
    assert ".vulture-baseline.json" in the_note(done.err, CHANGE_NOTE)
    assert (done.code, done.report["verdict"]) == (1, "blocked"), done.text


def test_a_named_baseline_file_is_named_in_files_mode(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    given = _staged_baseline(repo)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--baseline", str(given), str(given), str(repo / "app/b.py"))
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == [".vulture-baseline.json"]
    assert ".vulture-baseline.json" in the_note(done.err, FILES_NOTE)


def test_an_outside_copy_of_the_baseline_is_not_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path
) -> None:
    _staged_baseline(repo)
    copy = raw_file(out / ".vulture-baseline.json", document({}))
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--changed", "--baseline", str(copy))
    assert done.report is not None, done.text
    assert done.report["baseline"]["path"] == str(copy)
    assert "suppressors_changed" not in done.report
    assert hide_lines(done.err) == []


def test_a_full_run_never_names_the_baseline_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path
) -> None:
    """A full run cannot know what changed, so it names nothing (§4.10), even
    when the ``--baseline`` file is staged under the root."""
    given = _staged_baseline(repo)
    engine(monkeypatch, "gate", [row(10)])
    done = run(capsys, repo, "gate", "--baseline", str(given))
    assert done.report is not None, done.text
    assert done.report["baseline"]["path"] == ".vulture-baseline.json"
    assert hide_lines(done.err) == []
    assert "suppressors_changed" not in done.report
    assert (done.code, done.report["verdict"]) == (1, "blocked"), done.text


def test_a_baseline_spelled_through_a_folder_link_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, repo: Path, out: Path
) -> None:
    """The ``--baseline`` file is compared after ``real_path`` (§4.10): a path
    through a linked folder that resolves to the staged file is named."""
    _staged_baseline(repo)
    link = out / "checkout"
    link.symlink_to(repo, target_is_directory=True)
    engine(monkeypatch, "gate", [row(10)])
    done = run(
        capsys, repo, "gate", "--changed", "--baseline", str(link / ".vulture-baseline.json")
    )
    assert done.report is not None, done.text
    assert done.report["suppressors_changed"] == [".vulture-baseline.json"]
    assert ".vulture-baseline.json" in the_note(done.err, CHANGE_NOTE)


def test_check_id_constant_is_the_pairing_fingerprint() -> None:
    """The helpers' rows share one fingerprint whatever their line or severity."""
    assert row(1)["check_id"] == CHECK_ID
    assert fp(row(1, "low")) == fp(row(99, "critical"))
