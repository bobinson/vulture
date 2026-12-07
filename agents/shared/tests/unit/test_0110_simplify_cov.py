"""0110 /simplify follow-ups: the shared helpers that replaced per-module copies.

- `shared.offline.output`: the advisory stderr writer the CWE and shared runners share.
- `shared.offline.selection.real_path` / `root_relative`: one path helper each.
- `shared.offline.check`: rollup parents are dropped for every engine, once.
- `shared.sbom.component.read_manifest` / `jar.parse_jar`: read through the scanner, so the
  read is recorded, with the same refusals.
- `shared.tools.codeowners`: precompiled rules match exactly as `PathSpec.match_file`.
- `shared.text_safety`: `escape_unprintable` moved out of `shared.llm.errors`, re-exported.
"""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pathspec
import pytest

from shared.offline import output
from shared.offline.selection import real_path, root_relative
from shared.sbom import jar, pypi
from shared.sbom.component import ManifestRefused, read_manifest
from shared.tools import codeowners
from shared.tools.file_scanner import record_reads

# --- shared.offline.output --------------------------------------------------------


class _Broken(io.StringIO):
    """A stream whose write fails, with a real descriptor behind it."""

    def __init__(self, fd: int) -> None:
        super().__init__()
        self._fd = fd

    def write(self, _text: str) -> int:
        raise BrokenPipeError("closed")

    def fileno(self) -> int:
        return self._fd


def test_a_failed_write_silences_the_descriptor() -> None:
    read_end, write_end = os.pipe()
    try:
        output.write_quietly(_Broken(write_end), "x")
        os.write(write_end, b"after")  # now devnull: nothing reaches the pipe
        assert os.read(read_end, 16) == b""  # the pipe's only writer was replaced: EOF
    finally:
        os.close(read_end)
        os.close(write_end)


def test_a_stream_without_a_descriptor_is_dropped_quietly() -> None:
    class _NoFd(io.StringIO):
        def write(self, _text: str) -> int:
            raise ValueError("closed")

    output.write_quietly(_NoFd(), "x")  # fileno() raises UnsupportedOperation: tolerated


def test_note_escapes_and_skips_a_missing_stderr(monkeypatch) -> None:
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    output.note("a\x1b[2Jb")
    assert err.getvalue() == "a\\x1b[2Jb\n"
    monkeypatch.setattr(sys, "stderr", None)
    output.note("nowhere")  # no stderr: nothing, never stdout


# --- path helpers -------------------------------------------------------------------


def test_real_path_resolves_directories_and_keeps_the_name(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    (tmp_path / "real" / "f.py").write_text("x", encoding="utf-8")
    (tmp_path / "real" / "ln.py").symlink_to(tmp_path / "real" / "f.py")
    root = tmp_path.resolve()
    assert real_path(tmp_path / "link" / "ln.py") == root / "real" / "ln.py"
    monkeypatch.chdir(tmp_path / "link")
    assert real_path("f.py") == root / "real" / "f.py"


@pytest.mark.parametrize(("raw", "shown"), [
    ("/r/app/a.py", "app/a.py"), ("/other/a.py", "/other/a.py"), ("app/a.py", "app/a.py"),
])
def test_root_relative(raw: str, shown: str) -> None:
    assert root_relative(raw, Path("/r")) == shown
    assert root_relative(Path(raw), Path("/r")) == shown


# --- rollups dropped once, by the runner -------------------------------------------------


def test_rollup_parents_are_dropped_for_every_engine() -> None:
    from shared.offline import check
    from shared.offline.engines import EngineResult, EngineRun

    member = {"severity": "high", "title": "t", "file_path": "a.py"}
    parent = {**member, "is_rollup": True}
    runs = [EngineRun(name, EngineResult([member, parent], {}, {}, [], []))
            for name in ("one", "two")]
    assert check._findings(runs) == [member, member]


# --- sbom reads go through the scanner -----------------------------------------------------


def test_read_manifest_is_recorded_and_refuses_like_before(tmp_path: Path) -> None:
    lock = tmp_path / "poetry.lock"
    lock.write_text('[[package]]\nname = "Six"\nversion = "1.0"\n', encoding="utf-8")
    with record_reads() as reads:
        assert [c.name for c in pypi.parse_uv_lock(lock)] == ["six"]
    assert reads == {str(lock)}
    assert pypi.parse_poetry_lock is pypi.parse_uv_lock is pypi.parse_toml_lock
    with pytest.raises(ManifestRefused, match="too_large"):
        read_manifest(lock, cap=4)
    with pytest.raises(ManifestRefused, match="unreadable"):
        read_manifest(tmp_path)  # a directory: stat works, the read does not
    with pytest.raises(ManifestRefused, match="unreadable"):
        read_manifest(tmp_path / "missing.lock")


def test_jar_refusals_and_recorded_read(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(ManifestRefused, match="unreadable"):
        jar.parse_jar(tmp_path / "missing.jar")
    big = tmp_path / "big.jar"
    big.write_bytes(b"x" * 8)
    monkeypatch.setattr(jar, "MAX_MANIFEST_SIZE", 4)
    with record_reads() as reads, pytest.raises(ManifestRefused, match="too_large"):
        jar.parse_jar(big)
    assert reads == set()


# --- codeowners: precompiled rules == PathSpec.match_file ------------------------------------

_PATTERNS = ("*", "*.py", "/app/", "app/", "docs/**", "**/sign.py", "/a/*.py", "!app/x.py",
             "payments/", "a/**/b", "\\#lit", "*.min.js")
_PATHS = ("app/x.py", "app/sub/y.py", "a/b", "a/q/r/b", "a/z.py", "docs/a/b.md", "payments/sign.py",
          "x/payments/sign.py", "./app/x.py", "/a/z.py", "#lit", "vendor.min.js", "README")


@pytest.mark.parametrize("pattern", _PATTERNS)
def test_each_rule_matches_as_pathspec_does(pattern: str) -> None:
    rules = codeowners.parse(f"{pattern} @team")
    spec = pathspec.PathSpec.from_lines("gitignore", [pattern])
    for path in _PATHS:
        assert bool(rules.owners_of(path)) == spec.match_file(path), (pattern, path)


def _pathspec_owner(path: str) -> tuple[str, ...]:
    """The reference answer: the last pattern whose own PathSpec matches `path`."""
    hits = [i for i, p in enumerate(_PATTERNS)
            if pathspec.PathSpec.from_lines("gitignore", [p]).match_file(path)]
    return (f"@o{hits[-1]}",) if hits else ()


def test_last_match_wins_across_rules() -> None:
    rules = codeowners.parse("\n".join(f"{p} @o{i}" for i, p in enumerate(_PATTERNS)))
    assert [rules.owners_of(path) for path in _PATHS] == [_pathspec_owner(path) for path in _PATHS]


# --- escape_unprintable moved -------------------------------------------------------------


def test_escape_unprintable_is_re_exported() -> None:
    from shared.llm import errors
    from shared.text_safety import escape_unprintable

    assert errors.escape_unprintable is escape_unprintable
    assert escape_unprintable("ok‮\x00") == "ok\\u202e\\x00"
