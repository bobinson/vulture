"""Coverage tests for the 0110 S7 agent service (config check, collector, wrapper, skill).

Not business tests: they pin the paths the frozen E2E and failure-mode tests do not reach
(the categories key, the policy literals, an over-budget final finding list, a generator
closed from another context, the stop time).
"""

from __future__ import annotations

import contextvars
import importlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from cbom_agent import agent, config
from cbom_agent.core.analyze import DETECTORS, CbomConfig, analyze
from cbom_agent.core.assemble import COMPLETE, assemble
from cbom_agent.core.model import Inventory, NotScanned
from cbom_agent.core.policy import DEFAULT_POLICY, load_policy
from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

# The package binds the skill function under the module's own name, so import the module itself.
skill = importlib.import_module("cbom_agent.skills.crypto_inventory")

RSA = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
       "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")


@dataclass(frozen=True)
class Output:
    status: str
    value: dict[str, Any] | None = None
    error_class: str | None = None


# --------------------------------------------------------------------------- config


def test_policy_literals_match_the_policy_file() -> None:
    doc = json.loads(Path(DEFAULT_POLICY).read_text(encoding="utf-8"))
    assert config.CLASSES == tuple(c["id"] for c in doc["classes"])
    assert config.FUNCTIONS == tuple(doc["functions"]["ids"])


@pytest.mark.parametrize(("value", "expected", "invalid"), [
    (["crypto_inventory"], ["crypto_inventory"], []),
    ([], ["crypto_inventory"], []),
    (["nope"], ["crypto_inventory"], ["categories"]),
])
def test_categories_key(value: Any, expected: list[str], invalid: list[str]) -> None:
    categories, _settings, bad = config.parse_config({"categories": value})
    assert categories == expected and bad == invalid


def test_empty_lists_mean_all_and_other_keys_are_ignored() -> None:
    _cats, settings, bad = config.parse_config(
        {"detectors": [], "ecosystems": [], "use_llm": True, "validate": {"llm": True}})
    assert settings.detectors == DETECTORS and settings.ecosystems is None and bad == []


def test_valid_values_parse() -> None:
    _cats, settings, bad = config.parse_config({
        "ecosystems": ["npm"], "finding_functions": ["hash"],
        "severity_overrides": {"broken.hash": "none"}})
    assert bad == []
    assert settings == CbomConfig(ecosystems=frozenset({"npm"}), finding_functions=("hash",),
                                  severity_overrides={"broken.hash": "none"})


def test_unhashable_items_are_invalid_not_a_crash() -> None:
    _cats, _settings, bad = config.parse_config(
        {"detectors": [{"x": 1}], "severity_overrides": ["broken.hash"]})
    assert bad == ["detectors", "severity_overrides"]


# --------------------------------------------------------------------------- skill


def test_stop_time() -> None:
    assert skill.stop_time(None, 10.0) is None
    assert skill.stop_time(110.0, 10.0) == pytest.approx(100.0)
    assert skill.stop_time(30.0, 10.0) == pytest.approx(25.0)


def test_skill_called_without_a_run_uses_the_defaults(neutral_dir: Path) -> None:
    (neutral_dir / "k.py").write_text(RSA, encoding="utf-8")
    out = contextvars.Context().run(skill.crypto_inventory, str(neutral_dir))
    assert [f["check_id"] for f in out["findings"]] == ["cbom.key_establishment.rsa"]
    assert out["inventory"].complete is True


# --------------------------------------------------------------------------- collector


def _ok_run(root: Path) -> tuple[skill.SkillRun, Inventory]:
    (root / "k.py").write_text(RSA, encoding="utf-8")
    run = skill.SkillRun(policy=load_policy())
    inv = analyze([root / "k.py"], root, run.config)
    run.assembled = assemble(inv, run.policy, scope="full", status=COMPLETE, with_document=False)
    return run, inv


def test_final_findings_over_budget_drop_the_document(neutral_dir: Path) -> None:
    # §5.11: the budget is measured with the runner's final findings (`score_override`).
    run, inv = _ok_run(neutral_dir)
    collector = agent.InventoryCollector(run)
    collector.sink("crypto_inventory", Output("ok", {"findings": [], "inventory": inv}))
    huge = [{"description": "x" * MAX_RESULT_FRAME_BYTES}]
    assert collector.score(huge) == 0  # one not-ready item
    extra = collector.extra()
    assert extra["cbom_document"] is None
    assert extra["pqc_readiness"]["document"] == "dropped_for_size"
    assert "scan_truncated" not in extra and "degraded_reason" not in extra
    notes = collector.drain_notes()
    assert notes[-1] == agent.DROPPED_NOTE and len(notes) == 3
    assert collector.drain_notes() == []


def test_no_sink_call_is_partial_with_a_note() -> None:
    collector = agent.InventoryCollector(skill.SkillRun())
    assert collector.score([]) == 0
    extra = collector.extra()
    assert extra["pqc_readiness"]["status"] == "partial"
    assert extra["scan_truncated"] is True
    assert extra["degraded_reason"] == "cbom inventory incomplete: no result"


def test_failed_policy_keeps_the_partial_status(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> None:
        raise ValueError("bad policy")

    monkeypatch.setattr(agent, "load_policy", broken)
    collector = agent.InventoryCollector(skill.SkillRun())
    collector.sink("crypto_inventory", Output("timeout"))
    extra = collector.extra()
    assert extra["pqc_readiness"]["status"] == "partial"
    assert extra["cbom_document"] is None


def test_error_class_is_shortened() -> None:
    collector = agent.InventoryCollector(skill.SkillRun())
    collector.sink("crypto_inventory", Output("error", None, "pkg.mod.Boom"))
    assert collector.error_text() == "cbom inventory failed: Boom"
    collector.sink("crypto_inventory", Output("error"))
    assert collector.error_text() == "cbom inventory failed: Exception"


def test_source_note_is_capped() -> None:
    sources = [NotScanned(f"f{i}.py", "parse_error") for i in range(agent.MAX_NOTED_SOURCES + 3)]
    (note,) = agent._source_note(sources)
    assert note.endswith(" and 3 more.") and "f19.py" in note and "f20.py" not in note
    assert agent._source_note([]) == []


# --------------------------------------------------------------------------- run_audit


def test_generator_closed_from_another_context_unbinds_the_run(neutral_dir: Path) -> None:
    (neutral_dir / "k.py").write_text(RSA, encoding="utf-8")
    first, second = contextvars.Context(), contextvars.Context()
    gen = agent.run_audit("cov-close", str(neutral_dir), {}, None)
    assert first.run(next, gen).startswith("event: agent_start")
    second.run(gen.close)
    assert second.run(skill.CURRENT_RUN.get) is None
    assert first.run(skill.CURRENT_RUN.get) is not None
