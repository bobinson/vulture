"""The cwe engine of `vulture check`: the agent's skills, run offline (design §4.2)."""

from shared.offline.skills_engine import SkillEngine

ENGINE = SkillEngine("cwe_agent.skills:SKILL_MAP", default_gate="high")
