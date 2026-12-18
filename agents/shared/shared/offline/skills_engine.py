"""A generic engine of `vulture check` over an agent's skill map (design §4.2).

``SkillEngine("cwe_agent.skills:SKILL_MAP")`` runs each skill of the map on the
selected files in map order, finalizes the rows as a server audit does, makes
their paths root-relative, and measures which selected files no skill read.
"""

from __future__ import annotations

from dataclasses import dataclass

from shared.offline.engines import EngineResult
from shared.offline.selection import Selection


def extract(result: object) -> list[dict]:
    """Normalise a skill's return (``{"findings": [...]}`` or a bare list)."""
    raise NotImplementedError


@dataclass(frozen=True)
class SkillEngine:
    """An offline engine over the skill map ``skills`` (``"<module>:<attribute>"``).
    ``default_gate`` is a severity name, or ``None`` (alert-only)."""

    skills: str
    default_gate: str | None = None

    @property
    def type(self) -> str:
        """The engine's type: ``"cwe_agent.skills:SKILL_MAP"`` -> ``"cwe"``."""
        raise NotImplementedError

    def run(self, selection: Selection) -> EngineResult:
        """Run every skill of the map on ``selection``."""
        raise NotImplementedError
