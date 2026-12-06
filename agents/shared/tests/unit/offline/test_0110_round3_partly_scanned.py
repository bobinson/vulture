"""0110 round 3, R6 (D35): a file with lines over the cap is PARTLY scanned.

The CBOM engine skips each line over 400 characters and still reads the
others, so findings on the short lines of that file are reported. The runner
used to print such a file as "not scanned". D35 [U]:

- the JSON `not_scanned` entry stays (frozen F10 E2E,
  `agents/cbom/tests/e2e/test_check_engine.py:553`) with its `path` and
  `reason` (`long_lines_skipped`), and gains `partial: true` and
  `lines_skipped: n`;
- `n` comes from the engine's entry: `{"path", "reason", "detail": "<n>"}`,
  the `NotScanned(path, "long_lines_skipped", str(n))` the CBOM engine records
  (`cbom_agent/core/analyze.py`) and the agent already sends as `detail`;
- an entry with any other reason gets neither key;
- the stderr note reads `partly scanned: <path> (<n> long lines skipped)`;
  every other reason keeps `not scanned: <path> (<reason>)`;
- the three buckets (scanned, not_scanned, files_skipped) do not change: a
  partly scanned file stays in `not_scanned` only.

[V] not stated by D35: `partial` is exactly `True` and `lines_skipped` an int
(the detail string parsed); a path two engines list keeps its first reason
(the existing rule), and is partial only when that reason is
`long_lines_skipped`; a numeric detail of another reason is never a count.
Open, not pinned: an entry with no detail or a non-numeric one, and n = 1.

The engine is a fake registered through the public `ENGINES` table (as in
`test_check_cli.py`); it reads every selected file through the scanner, so
coverage is measured and only the listed entries leave `scanned`. The real
CBOM engine is covered by
`agents/cbom/tests/e2e/test_0110_round3_partly_scanned.py`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.offline._support import (
    PLAIN,
    FakeEngine,
    FakeResult,
    install_engine,
    rels,
    run_check,
    write,
)

WIDE = "app/wide.py"
OTHER = "package-lock.json"
FILES = ("app/a.py", WIDE, OTHER, "CODEOWNERS")


def _long_lines(path: str, n: int) -> dict:
    """The CBOM engine's hand-over for a file with `n` long lines skipped."""
    return {"path": path, "reason": "long_lines_skipped", "detail": str(n)}


@pytest.fixture
def repo(neutral_dir):
    root = neutral_dir / "repo"
    for rel in FILES:
        write(root, rel, PLAIN)
    return root


def _reading_engine(not_scanned: list[dict]):
    """An engine that reads every selected file (so each one counts as read)
    and lists `not_scanned`."""
    from shared.tools.file_scanner import read_file_safe

    def _behave(selection) -> FakeResult:
        for path in selection.files:
            read_file_safe(Path(path))
        return FakeResult([], {}, {}, [], list(not_scanned))

    return FakeEngine(_behave)


def _run(capsys, monkeypatch, repo, not_scanned: list[dict], *extra: str):
    install_engine(monkeypatch, "cbom", _reading_engine(not_scanned))
    run = run_check(["--types", "cbom", "--root", str(repo), *extra], capsys)
    assert run.report is not None, run.text
    return run


def _entry(report: dict, root: Path, rel: str) -> dict:
    rows = [e for e in report["not_scanned"] if rels([e], root) == {rel}]
    assert len(rows) == 1, (rel, report["not_scanned"])
    return rows[0]


def _err_lines(run) -> list[str]:
    return [line.strip() for line in run.err.splitlines()]


# --- the JSON entry --------------------------------------------------------------


def test_long_lines_entry_stays_and_is_marked_partial(capsys, monkeypatch, repo) -> None:
    run = _run(capsys, monkeypatch, repo, [_long_lines(WIDE, 3)])
    assert run.code == 0
    entry = _entry(run.report, repo, WIDE)
    assert entry["reason"] == "long_lines_skipped"
    assert entry.get("partial") is True, entry
    assert entry.get("lines_skipped") == 3, entry
    assert type(entry["lines_skipped"]) is int, entry


def test_each_file_carries_its_own_count(capsys, monkeypatch, repo) -> None:
    """The count is per file (the entry's own detail), never the run's total."""
    run = _run(capsys, monkeypatch, repo, [_long_lines(WIDE, 3), _long_lines("app/a.py", 12)])
    assert _entry(run.report, repo, WIDE).get("lines_skipped") == 3
    assert _entry(run.report, repo, "app/a.py").get("lines_skipped") == 12


@pytest.mark.parametrize("entry", [
    {"path": OTHER, "reason": "unreadable"},
    {"path": OTHER, "reason": "too_large"},
    {"path": OTHER, "reason": "deleted"},
    {"path": OTHER, "reason": "parse_error", "detail": "ValueError"},
    {"path": "CODEOWNERS", "reason": "codeowners_bad_lines", "detail": "2"},
], ids=lambda e: e["reason"])
def test_other_reasons_get_no_partial_keys(capsys, monkeypatch, repo, entry) -> None:
    """Only `long_lines_skipped` is a partial scan; a numeric detail of another
    reason (bad CODEOWNERS lines) is not a skipped-lines count."""
    run = _run(capsys, monkeypatch, repo, [_long_lines(WIDE, 3), entry])
    row = _entry(run.report, repo, entry["path"])
    assert row["reason"] == entry["reason"]
    assert "partial" not in row, row
    assert "lines_skipped" not in row, row


def test_partial_follows_the_winning_reason(capsys, monkeypatch, repo) -> None:
    """A path two engines list keeps the first reason (unchanged rule); the
    entry is partial exactly when that reason is `long_lines_skipped`."""
    install_engine(monkeypatch, "cbom", _reading_engine([{"path": WIDE, "reason": "unreadable"}]))
    install_engine(monkeypatch, "second", _reading_engine([_long_lines(WIDE, 3)]))
    run = run_check(["--types", "cbom,second", "--root", str(repo)], capsys)
    assert run.report is not None, run.text
    entry = _entry(run.report, repo, WIDE)
    assert entry["reason"] == "unreadable"
    assert "partial" not in entry and "lines_skipped" not in entry, entry
    assert f"not scanned: {WIDE} (unreadable)" in _err_lines(run)
    assert not any(line.startswith("partly scanned:") for line in _err_lines(run)), run.err


# --- the stderr note -------------------------------------------------------------


def test_note_says_partly_scanned_with_the_count(capsys, monkeypatch, repo) -> None:
    run = _run(capsys, monkeypatch, repo, [_long_lines(WIDE, 3)])
    lines = _err_lines(run)
    assert f"partly scanned: {WIDE} (3 long lines skipped)" in lines, run.err
    assert not any(line.startswith(f"not scanned: {WIDE}") for line in lines), run.err


def test_note_for_other_reasons_is_unchanged(capsys, monkeypatch, repo) -> None:
    run = _run(capsys, monkeypatch, repo,
               [_long_lines(WIDE, 3), {"path": OTHER, "reason": "unreadable"}])
    lines = _err_lines(run)
    assert f"not scanned: {OTHER} (unreadable)" in lines, run.err
    assert not any(line.startswith(f"partly scanned: {OTHER}") for line in lines), run.err


# --- buckets and exit code (guards: unchanged by R6) -----------------------------


@pytest.mark.parametrize("exit_on", [[], ["--exit-on", "critical"]])
def test_buckets_and_exit_unchanged(capsys, monkeypatch, repo, exit_on) -> None:
    run = _run(capsys, monkeypatch, repo,
               [_long_lines(WIDE, 3), {"path": OTHER, "reason": "unreadable"}], *exit_on)
    assert run.code == 0
    assert run.report["verdict"] == "pass"
    assert rels(run.report["not_scanned"], repo) == {WIDE, OTHER}
    scanned = rels(run.report["scanned"], repo)
    assert "app/a.py" in scanned and not scanned & {WIDE, OTHER}, scanned
    assert run.report["files_skipped"] == 0
