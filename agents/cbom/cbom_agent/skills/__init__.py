"""The cbom agent's skill map: one plain skill, no `@function_tool` wrappers, no LLM tier."""

from cbom_agent.skills.crypto_inventory import crypto_inventory

SKILL_MAP = {"crypto_inventory": crypto_inventory}
