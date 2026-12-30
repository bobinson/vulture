"""0108 S3: a skill engine is named by its ``ENGINES`` key (design §4.2).

``SkillEngine.type`` names ``RUN_ID`` and the skill error prefix, while
``run_engine`` names the run by its ``ENGINES`` key, so the two must agree for
every skill engine registered. The cwe engine is checked by name, behind
``requires_engine("cwe")``: ``"cwe" in ENGINES`` is the assertion that fails
before the engine exists.
"""

from __future__ import annotations

import pytest

from shared.offline import engines
from shared.offline.engines import load
from shared.offline.skills_engine import SkillEngine
from shared.testing.offline_engines import requires_engine
from tests.support.fake_skills import register


def _skill_engine_types() -> dict[str, str]:
    return {
        key: engine.type for key in engines.ENGINES if isinstance(engine := load(key), SkillEngine)
    }


def test_every_registered_skill_engine_is_named_by_its_key() -> None:
    """Green at RED (guard): every entry loads; the skill engines among them
    (none before the cwe engine) are named by their key."""
    named = _skill_engine_types()
    assert named == {key: key for key in named}


def test_a_new_skill_engine_is_named_by_its_key(monkeypatch: pytest.MonkeyPatch) -> None:
    register(monkeypatch, "newkind0108", {"noop": lambda _root: []})
    named = _skill_engine_types()
    assert "newkind0108" in named
    assert named == {key: key for key in named}


def test_the_cwe_engine_is_registered_and_named_cwe() -> None:
    requires_engine("cwe")
    assert "cwe" in engines.ENGINES
    engine = load("cwe")
    assert isinstance(engine, SkillEngine)
    assert engine.type == "cwe"
    assert engine.skills == "cwe_agent.skills:SKILL_MAP"
    assert engine.default_gate == "high"
