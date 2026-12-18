"""Helpers for the 0108 S7 baseline tests (design §4.9, §4.10; F7, F8, F9, F14, F19, F20).

The engines here are the frozen 0110 ``FakeEngine``, registered through the
public ``ENGINES`` registry, so every run goes through ``check.main``. Each run
of an engine gets fresh copies of its rows (``--baseline`` marks rows in
place), unless the test asks for the very dicts back (``shared=True``).

A baseline file is written by hand from fake rows: ``baseline_file`` keys each
line list by ``fingerprint.v2`` of its row, the port the tests of
``test_0108_fingerprint.py`` pin to the Go vectors.
"""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from tests.support.gate_engines import gated
from tests.unit.offline._support import AGENTS_DIR, PLAIN, FakeResult, run_check

SCHEMA = "vulture-baseline/1"

# The shared v2 vector file, read by the Go and the Python tests.
VECTORS = AGENTS_DIR.parent / "backend" / "pkg" / "findingid" / "testdata" / "v2_vectors.json"
# The body of every fixture source file (the fake engines never read it).
CODE = PLAIN

# The one fingerprint of the pairing cases: every row of ``rows_at`` shares it.
CHECK_ID = "fake.baseline.check"
# A well-formed fingerprint (32 lowercase hex characters) no fake row has.
KEY = "0123456789abcdef0123456789abcdef"


def row(line: int | None, severity: str = "high", **extra: Any) -> dict:
    """One finding of the pairing check at ``line`` (``None``: no line)."""
    found = {
        "check_id": CHECK_ID,
        "category": "CWE-1",
        "severity": severity,
        "title": "Fake baseline finding",
        "file_path": "app/a.py",
        "line_start": line,
        "line_end": line,
    }
    found.update(extra)
    return found


def rows_at(*lines: int, severity: str = "high") -> list[dict]:
    """Rows of the one pairing fingerprint, in report order."""
    return [row(line, severity) for line in lines]


def fp(found: dict) -> str:
    """The v2 fingerprint of ``found`` (the port under test)."""
    from shared.offline.fingerprint import v2

    return v2(found)


def document(lines: dict[str, list[int]], tool_version: str = "dev") -> dict:
    return {"schema": SCHEMA, "tool_version": tool_version, "fingerprints": lines}


def baseline_file(path: Path, pairs: list[tuple[dict, list[int]]]) -> Path:
    """A valid baseline at ``path``: for each ``(row, lines)`` the row's
    fingerprint maps to ``lines``."""
    lines = {fp(found): sorted(at) for found, at in pairs}
    return raw_file(path, document(lines))


def raw_file(path: Path, value: Any) -> Path:
    """``value`` as JSON at ``path`` (any shape: the tests feed bad files too)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, sort_keys=True), encoding="utf-8")
    return path


def behave(
    rows: list[dict],
    *,
    shared: bool = False,
    inventory: dict | None = None,
    errors: list | None = None,
    not_scanned: list | None = None,
    say: str | None = None,
) -> Callable[[Any], FakeResult]:
    """An engine's ``run``: prints ``say`` on stderr (as a skill note), then
    returns ``rows`` (fresh copies unless ``shared``) with the other fields."""

    def run(_selection: Any) -> FakeResult:
        if say is not None:
            from shared.offline.output import note

            note(say)
        found = rows if shared else copy.deepcopy(rows)
        return FakeResult(
            found, dict(inventory or {}), {}, list(errors or []), list(not_scanned or [])
        )

    return run


def engine(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    rows: list[dict],
    gate: str | None = "high",
    **kw: Any,
) -> None:
    """Register type ``name`` returning ``rows``; gated at ``gate`` (None: alert-only)."""
    gated(monkeypatch, name, behave(rows, **kw), gate=gate)


def run(capsys: pytest.CaptureFixture, root: Path, types: str, *extra: str):
    """``vulture check --types <types> --root <root> <extra>`` in process (a
    usage error gives no report)."""
    return run_check(["--types", types, "--root", str(root), *extra], capsys)


def change_set_args(repo: Path, mode: str) -> list[str]:
    """The arguments of a run that is not full: ``--changed``, ``--base main``
    or files mode naming the staged ``app/b.py``."""
    return {
        "changed": ["--changed"],
        "base": ["--base", "main"],
        "files": [str(repo / "app/b.py")],
    }[mode]


def refuse_rename(monkeypatch: pytest.MonkeyPatch, target: Path, message: str) -> None:
    """``os.replace`` onto ``target`` raises ``OSError(message)``; every other
    rename goes through."""
    real = os.replace

    def refuse(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if os.fspath(dst) == str(target):
            raise OSError(28, message)
        real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", refuse)


@contextmanager
def lstat_as_regular(target: Path, regular: Path) -> Iterator[None]:
    """Within the block, ``os.lstat(target)`` reports the regular file
    ``regular``: a symlink put at ``target`` after Python's check."""
    real = os.lstat

    def as_if_regular(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fspath(path) == str(target):
            return real(regular)
        return real(path, *args, **kwargs)

    os.lstat = as_if_regular
    try:
        yield
    finally:
        os.lstat = real


def new_lines(before: str, after: str) -> str:
    """The stderr lines of ``after`` that ``before`` did not print, joined: what
    ``--write-baseline`` added to the same run."""
    seen = set(before.splitlines())
    return "\n".join(line for line in after.splitlines() if line not in seen)


def lines_naming(err: str, text: str) -> list[str]:
    return [line for line in err.splitlines() if text in line]


def baseline_flags(row_lines: list[dict]) -> list[bool | None]:
    """Each row's ``baseline`` mark (``None`` when it has none)."""
    return [found.get("baseline") for found in row_lines]


def new_at(found: list[dict]) -> list[int]:
    """The lines of the rows ``mark`` left new."""
    return [f["line_start"] for f in found if f["baseline"] is False]


def entries(folder: Path) -> list[str]:
    """The names in ``folder``, sorted (a temp file left behind shows here)."""
    return sorted(p.name for p in folder.iterdir())


# Baseline files that cannot be loaded, and the words the one usage line must
# hold besides the file's path (``None``: no file at all).
BAD_FILES: dict[str, tuple[Any, list[str]]] = {
    "missing file": (None, ["cannot read"]),
    "not JSON": ("{", ["not valid JSON"]),
    "not an object": ([1, 2], ["vulture-baseline/1"]),
    "no schema": ({"tool_version": "dev", "fingerprints": {}}, ["vulture-baseline/1"]),
    "another schema": (
        {"schema": "vulture-baseline/9", "tool_version": "dev", "fingerprints": {}},
        ["vulture-baseline/1", "vulture-baseline/9"],
    ),
    "no fingerprints": ({"schema": SCHEMA, "tool_version": "dev"}, ["fingerprints"]),
    "fingerprints not an object": (
        {"schema": SCHEMA, "tool_version": "dev", "fingerprints": [[KEY, [1]]]},
        ["fingerprints"],
    ),
    "key of 31 hex": (document({KEY[:31]: [1]}), [KEY[:31]]),
    "key in upper case": (document({KEY.upper(): [1]}), [KEY.upper()]),
    "key not hex": (document({"g" * 32: [1]}), ["g" * 32]),
    "value not a list": (document({KEY: 5}), [KEY, "non-negative integers"]),
    "negative line": (document({KEY: [3, -1]}), [KEY, "non-negative integers"]),
    "fractional line": (document({KEY: [1.5]}), [KEY, "non-negative integers"]),
    "boolean line": (document({KEY: [True]}), [KEY, "non-negative integers"]),
    "string line": (document({KEY: ["3"]}), [KEY, "non-negative integers"]),
}


def bad_file(folder: Path, content: Any) -> Path:
    """``folder/base.json`` holding ``content`` (text as is, else JSON; ``None``:
    not created)."""
    path = folder / "base.json"
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    elif content is not None:
        raw_file(path, content)
    return path


def one_usage_line(err: str, path: Path) -> str:
    """The one stderr line naming ``path``: a ``vulture check: error:`` line, not
    the unknown-flag error of a runner that lacks the flag."""
    assert "unrecognized arguments" not in err, err
    named = lines_naming(err, str(path))
    assert len(named) == 1, err
    assert named[0].startswith("vulture check: error:"), named[0]
    return named[0]


def both_flags_line(err: str) -> str:
    """The one stderr line naming ``--baseline`` and ``--write-baseline``."""
    assert "unrecognized arguments" not in err, err
    named = [
        line
        for line in err.splitlines()
        if "--write-baseline" in line and "--baseline" in line.replace("--write-baseline", "")
    ]
    assert len(named) == 1, err
    return named[0]


# The not_scanned reasons a refused write names, each with the words of its remedy.
REMEDIES = {
    "too_large": "VULTURE_MAX_FILE_SIZE",
    "minified": "VULTURE_SCAN_MINIFIED",
    "truncated": "VULTURE_MAX_FILES",
    "unreadable": "readable",
}

# The two stderr notes of a partial engine with no not_scanned entry (F18, F12).
LONG_NOTE = (
    "partly skill insufficient_logging: 3 line(s) exceeded the 2000-character per-line "
    "guard and were not scanned; coverage of those lines is partial "
    "(raise VULTURE_CWE778_MAX_LINE_CHARS, or 0 to disable)"
)
AST_NOTE = "partly: the AST tier fell back to regex for 2 file(s)"


def all_pairs_rule(rows_lines: list[int], base: list[int]) -> set[int]:
    """The plain rule over every candidate pair (design §4.9): by distance, then
    baseline line, then row line, then report order; a pair is taken when both
    sides are free. The positions of the rows it pairs. ``mark`` must give the
    same pairs with its heap of adjacent pairs."""
    pairs = sorted(
        (abs(r - b), b, r, i, j) for i, r in enumerate(rows_lines) for j, b in enumerate(base)
    )
    rows_taken: set[int] = set()
    base_taken: set[int] = set()
    for _, _, _, i, j in pairs:
        if i not in rows_taken and j not in base_taken:
            rows_taken.add(i)
            base_taken.add(j)
    return rows_taken
