"""0110 §5.14 `shared.offline.check.main(argv)`: arguments, the engine
registry, combining, the verdict and exit codes, and the `vulture-check/1` JSON.

Engine behaviour that the real CBOM engine cannot be made to show on demand
(a crash, an engine-fatal error, a dropped document) comes from fake engines
registered through the public `shared.offline.engines.ENGINES` table, under the
`cbom` type so that its alert-only default (D9) applies. Selection itself is
tested in `test_selection.py`; the real CBOM engine in
`agents/cbom/tests/e2e/test_check_engine.py`.

Rows of design §8 covered here (Python side): F1, F2 (engine-fatal error ->
exit 2), F6-F11 (a per-file problem in `not_scanned` never changes the exit
code), F13 (a dropped document never changes the exit code), F17 (engine crash
-> exit 2), F20 (`--types` missing or unknown), F21 (no network flags), F26
(`--exit-on` blocks). F16, F22, F23, F24 and the Go exit mapping are Go rows.
"""

from __future__ import annotations

import pytest

from tests.unit.offline._support import (
    PLAIN,
    SCHEMA,
    FakeEngine,
    finding,
    install_engine,
    not_scanned_reasons,
    result,
    run_check,
    write,
)

REQUIRED_KEYS = {
    "schema", "tool_version", "policy", "verdict", "exit_on", "selection",
    "files_selected", "scanned", "not_scanned", "engines", "files_skipped", "findings",
}


@pytest.fixture
def repo(neutral_dir):
    root = neutral_dir / "repo"
    write(root, "app/a.py", PLAIN)
    return root


def _fake(monkeypatch, behave, name: str = "cbom") -> FakeEngine:
    engine = FakeEngine(behave)
    install_engine(monkeypatch, name, engine)
    return engine


def _check(capsys, repo, *extra: str):
    return run_check(["--types", "cbom", "--root", str(repo), *extra], capsys)


# --- engine registry -----------------------------------------------------------


def test_engine_registry_names_cbom_lazily() -> None:
    """§5.14: the registry maps a type to a `module:attr` string (loaded with
    importlib only when selected). Only the cbom entry is pinned: 0108 adds
    more engines to the same table."""
    from shared.offline import engines

    assert engines.ENGINES["cbom"] == "cbom_agent.offline_engine:ENGINE"
    assert all(isinstance(v, str) and ":" in v for v in engines.ENGINES.values())


def test_registered_cbom_engine_resolves() -> None:
    import importlib

    from shared.offline import engines

    module_name, _, attr = engines.ENGINES["cbom"].partition(":")
    engine = getattr(importlib.import_module(module_name), attr)
    assert callable(getattr(engine, "run", None)) or callable(engine)


# --- usage errors (F20, F21) ----------------------------------------------------


def test_types_is_required(capsys, repo) -> None:
    run = run_check(["--root", str(repo)], capsys)
    assert run.code == 2
    # F20 wording "pass --types (available: cbom)"; the list grows with 0108.
    assert "pass --types (available: " in run.text
    assert "cbom" in run.text.split("pass --types (available: ", 1)[1]


@pytest.mark.parametrize("types", ["bogus", "cbom,bogus", ""])
def test_unknown_types_is_a_usage_error(capsys, repo, types: str) -> None:
    run = run_check(["--types", types, "--root", str(repo)], capsys)
    assert run.code == 2


@pytest.mark.parametrize("flag", [
    ["--server", "http://127.0.0.1:9"],
    ["--api-key", "vk_dummy"],
    ["--publish"],
])
def test_network_flags_are_refused(capsys, repo, monkeypatch, flag) -> None:
    """D19 / F21: `check` makes no network call in 0110 and has no such flags."""
    engine = _fake(monkeypatch, result([finding("high")]))
    run = _check(capsys, repo, *flag)
    assert run.code == 2
    assert engine.selections == []


@pytest.mark.parametrize("severity", ["severe", "HIGHEST", "blocker"])
def test_unknown_exit_on_is_a_usage_error(capsys, repo, monkeypatch, severity) -> None:
    _fake(monkeypatch, result([finding("high")]))
    assert _check(capsys, repo, "--exit-on", severity).code == 2


# --- verdict and exit codes (D9, F26) -------------------------------------------


@pytest.mark.parametrize("severity", ["info", "low", "medium", "high", "critical"])
def test_cbom_alerts_without_exit_on(capsys, repo, monkeypatch, severity) -> None:
    """D9: with no `--exit-on`, findings are reported and the exit code is 0."""
    _fake(monkeypatch, result([finding(severity)]))
    run = _check(capsys, repo)
    assert run.code == 0
    assert run.report["verdict"] == "pass"
    assert [f["severity"] for f in run.report["findings"]] == [severity]


# (gate, finding severities, exit code, verdict)
EXIT_ON_CASES = [
    ("high", ["high"], 1, "blocked"),
    ("high", ["critical", "low"], 1, "blocked"),
    ("high", ["medium", "low"], 0, "pass"),
    ("medium", ["medium"], 1, "blocked"),
    ("medium", ["low", "info"], 0, "pass"),
    ("info", ["info"], 1, "blocked"),
    ("critical", ["high"], 0, "pass"),
    ("low", [], 0, "pass"),
]


@pytest.mark.parametrize(("gate", "severities", "code", "verdict"), EXIT_ON_CASES)
def test_explicit_exit_on(capsys, repo, monkeypatch, gate, severities, code, verdict) -> None:
    """F26: findings at or above an explicit `--exit-on` -> verdict blocked, 1."""
    rows = [finding(s, line=i + 1) for i, s in enumerate(severities)]
    _fake(monkeypatch, result(rows))
    run = _check(capsys, repo, "--exit-on", gate)
    assert (run.code, run.report["verdict"]) == (code, verdict)
    assert run.report["exit_on"] == gate


def test_dismissed_finding_does_not_block(capsys, repo, monkeypatch) -> None:
    _fake(monkeypatch, result([finding("high", validation_status="likely_fp")]))
    run = _check(capsys, repo, "--exit-on", "high")
    assert run.code == 0
    assert len(run.report["findings"]) == 1


# --- engine errors (F1, F2, F17) ------------------------------------------------


@pytest.mark.parametrize("message", [
    "cbom inventory failed: RuntimeError",
    "cbom inventory failed: PolicyError",
])
def test_engine_error_exits_2(capsys, repo, monkeypatch, message) -> None:
    """F1 / F2: an engine-fatal error makes the exit code 2 (never a pass)."""
    inventory = {"pqc_readiness": {"status": "failed"}, "score": 0}
    _fake(monkeypatch, result(inventory=inventory, errors=[message]))
    run = _check(capsys, repo)
    assert run.code == 2
    assert run.report["verdict"] == "error"
    (engine,) = run.report["engines"]
    assert engine["type"] == "cbom"
    assert engine["errors"]
    assert engine["inventory"] == inventory


def test_engine_error_wins_over_blocking(capsys, repo, monkeypatch) -> None:
    _fake(monkeypatch, result([finding("critical")], errors=["cbom inventory failed: X"]))
    run = _check(capsys, repo, "--exit-on", "high")
    assert run.code == 2
    assert run.report["verdict"] == "error"


def test_engine_crash_exits_2(capsys, repo, monkeypatch) -> None:
    """F17: an engine that raises is an error, exit 2, never a pass."""

    def _boom(_selection):
        raise RuntimeError("engine exploded")

    _fake(monkeypatch, _boom)
    run = _check(capsys, repo)
    assert run.code == 2
    if run.report is not None:
        assert run.report["schema"] == SCHEMA
        assert run.report["verdict"] == "error"
        assert any(e["errors"] for e in run.report["engines"])


# --- per-file problems never change the exit code (F6-F11, F13) -----------------


@pytest.mark.parametrize("reason", ["unreadable", "too_large", "long_lines_skipped"])
@pytest.mark.parametrize("exit_on", [[], ["--exit-on", "critical"]])
def test_not_scanned_does_not_change_exit(capsys, repo, monkeypatch, reason, exit_on) -> None:
    entry = {"path": "package-lock.json", "reason": reason}
    _fake(monkeypatch, result([finding("low")], not_scanned=[entry]))
    run = _check(capsys, repo, *exit_on)
    assert run.code == 0
    assert run.report["verdict"] == "pass"
    assert not_scanned_reasons(run.report, repo) == {"package-lock.json": reason}


def test_dropped_document_does_not_change_exit(capsys, repo, monkeypatch) -> None:
    """F13: a document over the size budget is dropped; findings kept; exit 0."""
    inventory = {"pqc_readiness": {"status": "complete", "document": "dropped_for_size"},
                 "score": 0}
    rows = [finding("high")]
    _fake(monkeypatch, result(rows, inventory=inventory))
    run = _check(capsys, repo, "--document")
    assert run.code == 0
    assert run.report["findings"] == rows
    assert run.report["engines"][0]["inventory"] == inventory
    assert "cyclonedx" not in ((run.report.get("documents") or {}).get("cbom") or {})


# --- the vulture-check/1 JSON ---------------------------------------------------


def test_report_has_every_required_key(capsys, repo, monkeypatch) -> None:
    _fake(monkeypatch, result([finding("low")]))
    run = _check(capsys, repo)
    assert run.report is not None, run.out
    assert run.report["schema"] == SCHEMA
    assert REQUIRED_KEYS <= set(run.report)
    assert isinstance(run.report["scanned"], list)
    assert isinstance(run.report["not_scanned"], list)
    assert isinstance(run.report["findings"], list)


def test_stdout_is_one_json_document(capsys, repo, monkeypatch) -> None:
    """Go parses the child's stdout as JSON (§5.14 exit mapping)."""
    import json

    _fake(monkeypatch, result([finding("low")]))
    run = _check(capsys, repo)
    assert json.loads(run.out)["schema"] == SCHEMA


def test_engines_block(capsys, repo, monkeypatch) -> None:
    inventory = {"pqc_readiness": {"status": "complete", "scope": "full"}, "score": 100}
    _fake(monkeypatch, result(inventory=inventory))
    run = _check(capsys, repo)
    (engine,) = run.report["engines"]
    assert engine["type"] == "cbom"
    assert engine["errors"] == []
    assert engine["inventory"] == inventory
    assert {"type", "status", "errors", "inventory"} <= set(engine)


def test_tool_version_comes_from_the_flag(capsys, repo, monkeypatch) -> None:
    """§5.14 Release: Go passes `--tool-version`, which fills `tool_version`."""
    _fake(monkeypatch, result())
    run = _check(capsys, repo, "--tool-version", "9.8.7-test")
    assert run.code == 0
    assert run.report["tool_version"] == "9.8.7-test"


def test_document_only_when_asked(capsys, repo, monkeypatch) -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
    _fake(monkeypatch, result(documents={"cyclonedx": doc}))
    run = _check(capsys, repo, "--document")
    assert run.code == 0
    assert run.report["documents"] == {"cbom": {"cyclonedx": doc}}


# --- combining ------------------------------------------------------------------


def test_one_engine_combining_is_identity(capsys, repo, monkeypatch) -> None:
    """§5.14: with one engine, combining is the identity (order and content)."""
    rows = [
        finding("high", line=3),
        finding("medium", line=1, check_id="cbom.signature.ecdsa", category="pqc.signature"),
        finding("low", line=2, file_path="app/b.py"),
    ]
    _fake(monkeypatch, result(rows))
    run = _check(capsys, repo)
    assert run.report["findings"] == rows


def test_two_engines_are_concatenated(capsys, repo, monkeypatch) -> None:
    """§5.14: findings of all selected engines are concatenated; no cross-engine
    merge in 0110, so two rows with the same key from two engines both stay."""
    first = [finding("info", line=1)]
    second = [finding("info", line=1), finding("info", line=2)]
    _fake(monkeypatch, result(first), name="cbom")
    _fake(monkeypatch, result(second), name="fake2")
    run = run_check(
        ["--types", "cbom,fake2", "--root", str(repo), "--exit-on", "critical"], capsys,
    )
    assert run.code == 0
    assert run.report["findings"] == first + second
    assert [e["type"] for e in run.report["engines"]] == ["cbom", "fake2"]


def test_engine_loaded_only_when_selected(capsys, repo, monkeypatch) -> None:
    """§5.14: an engine is imported only when its type is selected. The
    unselected entry names a module that does not exist, so an eager import
    of every registry entry fails this test."""
    from shared.offline import engines

    cbom = _fake(monkeypatch, result(), name="cbom")
    monkeypatch.setitem(engines.ENGINES, "fake2", "_vulture_no_such_engine_module:ENGINE")
    assert _check(capsys, repo).code == 0
    assert len(cbom.selections) == 1


# --- no network, no writes (D19) ------------------------------------------------


def test_check_writes_nothing_under_the_root(capsys, repo, monkeypatch) -> None:
    _fake(monkeypatch, result([finding("high")]))
    before = sorted((p.relative_to(repo), p.stat().st_mtime_ns) for p in repo.rglob("*"))
    assert _check(capsys, repo).code == 0
    after = sorted((p.relative_to(repo), p.stat().st_mtime_ns) for p in repo.rglob("*"))
    assert after == before
