"""The cwe engine of `vulture check`: the agent's skills, run offline (design §4.2)."""

from shared.offline.skills_engine import SkillEngine

# Slowest first: ordered by measured skill time on the data-set repositories (feature 0114
# A1). The order only decides which skills a worker pool starts first, so it affects speed,
# never the report (the report keeps map order).
ORDER = (
    "web_security", "data_handling", "cryptography", "input_validation", "injection",
    "information_exposure", "access_control", "configuration", "dependency_security",
    "catalog_generic", "resource_management", "authentication", "secrets", "error_handling",
    "plaintext_transmission", "concurrency", "weak_entropy", "buffer_handling", "memory_safety",
    "path_equivalence", "insufficient_logging", "workspace_autorun", "dangerous_function",
    "uncaught_exception", "divide_by_zero",
)

ENGINE = SkillEngine("cwe_agent.skills:SKILL_MAP", default_gate="high", order=ORDER)
