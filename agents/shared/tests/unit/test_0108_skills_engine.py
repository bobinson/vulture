"""0108 S3: the generic skill engine (design §4.2, §4.8, F3-F5, F12, F18).

``SkillEngine("<pkg>_agent.skills:SKILL_MAP", default_gate=None)`` runs each
skill of an agent's map, in map order, on the selected files, finalizes the
rows as the server does with the LLM off, makes each path root-relative, and
reports what it could not do:

- an empty selection returns at once, importing nothing;
- a map that cannot be imported, an AST context that cannot be entered, a skill
  that raises (after ``retry_skill``) and a finalize that raises are engine
  errors with a fixed prefix and a redacted, one-line detail of at most 200
  characters; the other skills' rows stay, except after a failed finalize,
  which reports no rows at all;
- ``inventory`` = ``{skills, outside_file_set, partial, per_skill}``;
  ``partial`` comes from an unreadable selected folder, skipped long lines and
  an AST fault of the pool, never from a file's own bytes.

The fake maps come from ``tests.support.fake_skills``; each test runs the
engine inside ``record_reads()``, as ``run_engine`` does.
"""

from __future__ import annotations

import errno
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from shared.offline.engines import EngineResult
from shared.offline.skills_engine import SkillEngine, extract
from shared.tools.file_scanner import (
    MAX_FILE_SIZE,
    clear_caches,
    read_file_safe,
    record_reads,
    scan_code_files,
)
from tests.support.fake_skills import (
    TOKEN,
    engine_for,
    finalize_as_is,
    neutral_root,
    patch_everywhere,
    selection_of,
    stderr_lines,
)
from tests.unit.offline._support import write

POOL_FAULTS = ("worker_crashed", "timeout", "spawn_failed", "circuit_open")
FILE_REASONS = (
    "parse_error",
    "too_deep",
    "unsupported",
    "too_large",
    "worker_error",
    "ir_too_large",
    "bad_model",
)


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


@pytest.fixture
def root() -> Iterator[Path]:
    with neutral_root() as base:
        tree = base / "repo"
        write(tree, "a.py", "def a():\n    return 1\n")
        write(tree, "b.py", "def b():\n    return 2\n")
        yield tree


def _files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file())


def _run(engine: SkillEngine, selection: Any) -> EngineResult:
    """Run as ``run_engine`` does: inside the run's read recorder."""
    with record_reads():
        return engine.run(selection)


def _row(root: Path, check: str, rel: str = "a.py", line: int = 1, **extra: Any) -> dict:
    row = {
        "check_id": check,
        "category": "CWE-78",
        "severity": "high",
        "title": f"{check} title",
        "description": "d",
        "file_path": str(root / rel),
        "line_start": line,
        "line_end": line,
    }
    row.update(extra)
    return row


def _reader(rows: list[dict] | None = None) -> Any:
    """A skill that reads every code file of the root and returns ``rows``."""

    def skill(source_path: str) -> dict:
        for path in scan_code_files(source_path):
            read_file_safe(path)
        return {"findings": [dict(r) for r in rows or []]}

    return skill


# --- type, extract -------------------------------------------------------------


class TestType:
    @pytest.mark.parametrize(
        ("spec", "kind"),
        [
            ("cwe_agent.skills:SKILL_MAP", "cwe"),
            ("xss_agent.skills:SKILL_MAP", "xss"),
            ("chaos_agent.skills:SKILL_MAP", "chaos"),
        ],
    )
    def test_the_type_is_the_package_without_agent(self, spec: str, kind: str) -> None:
        assert SkillEngine(spec).type == kind

    def test_the_type_imports_nothing(self) -> None:
        engine = SkillEngine("nosuchpkg0108_agent.skills:SKILL_MAP")
        assert engine.type == "nosuchpkg0108"
        assert "nosuchpkg0108_agent" not in sys.modules
        assert "nosuchpkg0108_agent.skills" not in sys.modules

    def test_the_gate_defaults_to_none(self) -> None:
        assert SkillEngine("cwe_agent.skills:SKILL_MAP").default_gate is None
        assert SkillEngine("cwe_agent.skills:SKILL_MAP", default_gate="high").default_gate == "high"


class TestExtract:
    def test_a_dict_gives_its_findings(self) -> None:
        rows = [{"check_id": "x"}]
        assert extract({"findings": rows, "notes": ["n"]}) == rows

    def test_a_dict_without_findings_gives_none(self) -> None:
        assert extract({"notes": ["n"]}) == []

    def test_a_list_is_the_rows(self) -> None:
        rows = [{"check_id": "x"}, {"check_id": "y"}]
        assert extract(rows) == rows

    @pytest.mark.parametrize("output", [None, "text", 3, ("tuple",)])
    def test_anything_else_gives_none(self, output: object) -> None:
        assert extract(output) == []


# --- step 1: an empty selection -------------------------------------------------


def test_an_empty_selection_returns_at_once_and_imports_nothing(root: Path) -> None:
    engine = SkillEngine("emptysel0108_agent.skills:SKILL_MAP")
    result = _run(engine, selection_of(root, []))
    assert (result.findings, result.errors, result.not_scanned, result.documents) == (
        [],
        [],
        [],
        {},
    )
    assert not result.inventory.get("partial")
    assert "emptysel0108_agent.skills" not in sys.modules


# --- step 3: the map import ------------------------------------------------------


class TestMapImport:
    def test_a_missing_module_is_one_engine_error(self, root: Path) -> None:
        engine = SkillEngine("missing0108_agent.skills:SKILL_MAP")
        result = _run(engine, selection_of(root, _files(root)))
        assert result.findings == []
        assert len(result.errors) == 1, result.errors
        assert "missing0108" in result.errors[0]

    def test_a_missing_attribute_is_one_engine_error(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        engine = engine_for(monkeypatch, "noattr0108", {"a": _reader()})
        broken = SkillEngine(engine.skills.replace(":SKILL_MAP", ":NO_SUCH_MAP"))
        result = _run(broken, selection_of(root, _files(root)))
        assert result.findings == []
        assert len(result.errors) == 1, result.errors
        assert "noattr0108" in result.errors[0]


# --- step 5: the skills -----------------------------------------------------------


class TestSkills:
    def test_rows_and_per_skill_keep_map_order(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        finalize_as_is(monkeypatch)
        names = ["zeta", "alpha", "mid"]
        engine = engine_for(
            monkeypatch, "order0108", {n: _reader([_row(root, f"t.{n}")]) for n in names}
        )
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == []
        assert [r["check_id"] for r in result.findings] == ["t.zeta", "t.alpha", "t.mid"]
        assert list(result.inventory["per_skill"]) == names
        assert result.inventory["skills"] == 3

    def test_each_skill_is_called_with_the_root(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        seen: list[str] = []
        engine = engine_for(monkeypatch, "rootarg0108", {"a": lambda r: seen.append(r) or []})
        _run(engine, selection_of(root, _files(root)))
        assert seen == [str(root)]

    def test_a_raising_skill_is_one_redacted_error_and_the_rest_stay(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        finalize_as_is(monkeypatch)

        def boom(_root: str) -> dict:
            raise RuntimeError(f"token {TOKEN} broke\nsecond line " + "x" * 500)

        engine = engine_for(
            monkeypatch,
            "crash0108",
            {
                "first": _reader([_row(root, "t.first")]),
                "boom": boom,
                "last": _reader([_row(root, "t.last")]),
            },
        )
        result = _run(engine, selection_of(root, _files(root)))
        prefix = "crash0108 skill boom failed: "
        assert len(result.errors) == 1, result.errors
        error = result.errors[0]
        assert error.startswith(prefix), error
        detail = error[len(prefix) :]
        assert detail.startswith("RuntimeError:"), detail
        assert TOKEN not in error
        assert "\n" not in error
        assert len(detail) <= 200
        assert [r["check_id"] for r in result.findings] == ["t.first", "t.last"]
        per_skill = result.inventory["per_skill"]
        assert per_skill["boom"]["status"] == "failed"
        assert per_skill["boom"]["findings"] == 0
        assert (per_skill["first"]["status"], per_skill["last"]["status"]) == ("ok", "ok")

    def test_a_transient_error_is_retried(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        finalize_as_is(monkeypatch)
        sleeps: list[float] = []
        monkeypatch.setattr("shared.llm.errors.time.sleep", sleeps.append)
        calls: list[int] = []

        def flaky(_root: str) -> list[dict]:
            calls.append(1)
            if len(calls) == 1:
                raise OSError(errno.EAGAIN, "try again")
            return [_row(root, "t.flaky")]

        engine = engine_for(monkeypatch, "retry0108", {"flaky": flaky})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == []
        assert len(calls) == 2 and len(sleeps) == 1
        assert [r["check_id"] for r in result.findings] == ["t.flaky"]
        assert result.inventory["per_skill"]["flaky"]["status"] == "ok"

    def test_per_skill_counts_the_rows_each_skill_returned(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        patch_everywhere(
            monkeypatch,
            "shared.audit_runner",
            "finalize_skill_findings",
            lambda _rows, _root, _run_id: [],
        )
        engine = engine_for(
            monkeypatch,
            "count0108",
            {"two": _reader([_row(root, "t.a"), _row(root, "t.b", line=2)]), "none": _reader()},
        )
        result = _run(engine, selection_of(root, _files(root)))
        per_skill = result.inventory["per_skill"]
        assert result.findings == []
        assert (per_skill["two"]["findings"], per_skill["none"]["findings"]) == (2, 0)
        for entry in per_skill.values():
            assert isinstance(entry["seconds"], float)
            assert entry["seconds"] >= 0
            assert round(entry["seconds"], 2) == entry["seconds"]
            assert entry["status"] == "ok"


# --- step 4 and 6 (a): the AST audit context ----------------------------------------


class TestAstContext:
    def test_a_failed_enter_is_an_error_and_no_skill_runs(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        def refuse(_root: object) -> object:
            raise RuntimeError("no context")

        patch_everywhere(monkeypatch, "shared.ast.context", "enter", refuse)
        called: list[int] = []
        engine = engine_for(
            monkeypatch, "astfail0108", {"a": lambda _r: called.append(1) or [_row(root, "t")]}
        )
        result = _run(engine, selection_of(root, _files(root)))
        assert called == []
        assert result.findings == []
        assert len(result.errors) == 1, result.errors
        assert result.errors[0].startswith("astfail0108 AST context failed: RuntimeError")

    def test_the_skills_run_inside_an_audit_of_the_root_and_it_is_left(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        from shared.ast import context

        before = context.current()
        seen: list[Any] = []
        engine = engine_for(
            monkeypatch, "astroot0108", {"a": lambda _r: seen.append(context.current()) or []}
        )
        _run(engine, selection_of(root, _files(root)))
        assert len(seen) == 1
        assert seen[0] is not before
        assert seen[0].root == root
        assert context.current() is before

    def test_the_audit_is_left_after_a_skill_raises(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        from shared.ast import context

        before = context.current()

        def boom(_root: str) -> None:
            raise ValueError("bad")

        engine = engine_for(monkeypatch, "astleave0108", {"boom": boom})
        result = _run(engine, selection_of(root, _files(root)))
        assert len(result.errors) == 1
        assert context.current() is before

    @pytest.mark.parametrize("reason", POOL_FAULTS)
    def test_a_fault_of_the_pool_makes_it_partial_with_one_line(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
        root: Path,
        reason: str,
    ) -> None:
        result = self._fall_back(monkeypatch, root, "pool0108", [(root / "a.py", reason)])
        assert result.errors == []
        assert result.inventory["partial"] is True
        lines = [ln for ln in stderr_lines(capsys.readouterr().err) if "AST tier" in ln]
        assert lines == ["pool0108: the AST tier fell back to regex for 1 file(s)"]

    def test_the_line_counts_every_file_of_a_pool_fault(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
    ) -> None:
        write(root, "c.py", "def c():\n    return 3\n")
        faults = [
            (root / "a.py", "worker_crashed"),
            (root / "b.py", "worker_crashed"),
            (root / "c.py", "spawn_failed"),
        ]
        result = self._fall_back(monkeypatch, root, "pool3x0108", faults)
        assert result.inventory["partial"] is True
        lines = [ln for ln in stderr_lines(capsys.readouterr().err) if "AST tier" in ln]
        assert lines == ["pool3x0108: the AST tier fell back to regex for 3 file(s)"]

    @pytest.mark.parametrize("reason", FILE_REASONS)
    def test_a_reason_of_the_file_is_not_partial(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
        root: Path,
        reason: str,
    ) -> None:
        result = self._fall_back(monkeypatch, root, "file0108", [(root / "a.py", reason)])
        assert result.errors == []
        assert result.inventory["partial"] is False
        assert "AST tier" not in capsys.readouterr().err

    def test_a_tripped_breaker_makes_it_partial(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        from shared.ast import context
        from shared.ast.limits import CIRCUIT_BREAK_AFTER

        def trip(_root: str) -> list:
            for _ in range(CIRCUIT_BREAK_AFTER):
                context.current().breaker.record()
            return []

        engine = engine_for(monkeypatch, "breaker0108", {"trip": trip, "read": _reader()})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == []
        assert result.inventory["partial"] is True

    def test_a_healthy_run_is_complete(self, monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
        engine = engine_for(monkeypatch, "healthy0108", {"read": _reader()})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == [] and result.not_scanned == []
        assert result.inventory["partial"] is False
        assert result.inventory["outside_file_set"] == 0

    @staticmethod
    def _fall_back(
        monkeypatch: pytest.MonkeyPatch, root: Path, kind: str, faults: list[tuple[Path, str]]
    ) -> EngineResult:
        from shared.ast import context

        def record(_root: str) -> list:
            for path, reason in faults:
                context.current().coverage.record_fallback(path, reason)
            return []

        engine = engine_for(monkeypatch, kind, {"record": record, "read": _reader()})
        return _run(engine, selection_of(root, _files(root)))


# --- step 6 (b): finalize -----------------------------------------------------------


class TestFinalize:
    def test_a_failed_finalize_reports_no_rows_and_one_error(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        def refuse(_rows: list, _root: str, _run_id: str) -> list:
            raise RuntimeError("validate broke")

        patch_everywhere(monkeypatch, "shared.audit_runner", "finalize_skill_findings", refuse)
        write(root, "big.py", "x = 1\n" * (MAX_FILE_SIZE // 6 + 100))
        raw = "RAW-ROW-MARKER-0108"
        engine = engine_for(
            monkeypatch, "final0108", {"a": _reader([_row(root, "t.a", description=raw)])}
        )
        result = _run(engine, selection_of(root, _files(root)))
        assert result.findings == []
        assert len(result.errors) == 1, result.errors
        assert result.errors[0].startswith("final0108 finalize failed: RuntimeError")
        assert raw not in repr(result)
        # Steps 7 and 8 still run after a failed finalize (design §4.2 step 9).
        assert result.inventory["per_skill"]["a"]["findings"] == 1
        assert result.not_scanned == [{"path": "big.py", "reason": "too_large"}]
        assert result.inventory["partial"] is True

    def test_finalize_gets_the_rows_the_root_and_the_run_id(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        calls: list[tuple] = []

        def spy(rows: list, source: str, run_id: str) -> list:
            calls.append(([r["check_id"] for r in rows], source, run_id))
            return rows

        patch_everywhere(monkeypatch, "shared.audit_runner", "finalize_skill_findings", spy)
        engine = engine_for(
            monkeypatch,
            "finargs0108",
            {"a": _reader([_row(root, "t.a")]), "b": _reader([_row(root, "t.b")])},
        )
        _run(engine, selection_of(root, _files(root)))
        assert calls == [(["t.a", "t.b"], str(root), "vulture-check-finargs0108")]

    def test_the_real_finalize_gives_ids_and_relative_paths(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        write(root, "run.py", "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n")
        row = _row(root, "t.command", rel="run.py", line=5, title="Command injection")
        engine = engine_for(monkeypatch, "realfin0108", {"a": _reader([row])})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == []
        assert [r["file_path"] for r in result.findings] == ["run.py"]
        assert re.fullmatch(r"[0-9a-f]{32}", str(result.findings[0].get("id", "")))


# --- step 6 (c): paths ----------------------------------------------------------------


def test_only_an_absolute_path_under_the_root_is_made_relative(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    finalize_as_is(monkeypatch)
    write(root, "sub/c.py", "def c():\n    return 3\n")
    no_key = _row(root, "t.nokey")
    del no_key["file_path"]
    rows = [
        _row(root, "t.under", rel="sub/c.py"),
        _row(root, "t.empty", file_path=""),
        _row(root, "t.none", file_path=None),
        no_key,
        _row(root, "t.dot", file_path="."),
        _row(root, "t.outside", file_path="/elsewhere/x.py"),
        _row(root, "t.relative", file_path="rel/x.py"),
    ]
    engine = engine_for(monkeypatch, "paths0108", {"a": _reader(rows)})
    result = _run(engine, selection_of(root, _files(root)))
    got = {r["check_id"]: r.get("file_path", "<missing>") for r in result.findings}
    assert got == {
        "t.under": "sub/c.py",
        "t.empty": "",
        "t.none": None,
        "t.nokey": "<missing>",
        "t.dot": ".",
        "t.outside": "/elsewhere/x.py",
        "t.relative": "rel/x.py",
    }
    assert "file_path" not in next(r for r in result.findings if r["check_id"] == "t.nokey")


# --- step 8: partial from the selection, and from a skill's skipped lines -------------


class TestPartial:
    def test_an_unreadable_selected_folder_makes_it_partial(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        engine = engine_for(monkeypatch, "unread0108", {"read": _reader()})
        selection = selection_of(
            root, _files(root), not_scanned=({"path": "locked", "reason": "unreadable"},)
        )
        result = _run(engine, selection)
        assert result.errors == []
        assert result.inventory["partial"] is True
        assert result.not_scanned == []

    @pytest.mark.parametrize("reason", ["ignored", "deleted", "outside_root"])
    def test_another_selection_reason_is_not_partial(
        self, monkeypatch: pytest.MonkeyPatch, root: Path, reason: str
    ) -> None:
        engine = engine_for(monkeypatch, "other0108", {"read": _reader()})
        selection = selection_of(
            root, _files(root), not_scanned=({"path": "x.py", "reason": reason},)
        )
        result = _run(engine, selection)
        assert result.inventory["partial"] is False

    def test_skipped_long_lines_make_it_partial_and_print_the_notes(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
    ) -> None:
        note = "3 line(s) exceeded the guard and were not scanned"

        def longy(source_path: str) -> dict:
            _reader()(source_path)
            return {"findings": [], "skipped_long_lines": 3, "notes": [note]}

        engine = engine_for(monkeypatch, "long0108", {"longy": longy})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.errors == []
        assert result.inventory["partial"] is True
        assert f"long0108 skill longy: {note}" in stderr_lines(capsys.readouterr().err)

    def test_no_skipped_lines_is_not_partial(
        self, monkeypatch: pytest.MonkeyPatch, root: Path
    ) -> None:
        def clean(source_path: str) -> dict:
            _reader()(source_path)
            return {"findings": [], "skipped_long_lines": 0}

        engine = engine_for(monkeypatch, "nolong0108", {"clean": clean})
        result = _run(engine, selection_of(root, _files(root)))
        assert result.inventory["partial"] is False
