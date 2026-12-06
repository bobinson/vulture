"""CBOM agent configuration (design §5.15): `/info` metadata and the run config check.

The agent checks its config against its own schema when a run starts. An invalid value of
one of its keys falls back to that key's default and is named in a thinking note; the run
goes on. Keys that belong to other agents or to the runner (`use_llm`, `validate`, ...) are
not this agent's and are left alone.

Nothing here loads the policy: the class, function and severity names are literals, pinned
to `data/pqc_policy.json` by a unit test, so a broken policy fails inside the skill (F2),
not at import.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from cbom_agent.core.analyze import DETECTORS, FINDING_FUNCTIONS, CbomConfig
from shared.sbom.registry import BY_GLOB, BY_NAME

ALL_CATEGORIES: list[str] = ["crypto_inventory"]
DETECTOR_NAMES: list[str] = sorted(DETECTORS)
ECOSYSTEMS: list[str] = sorted({m.ecosystem for m in BY_NAME.values()}
                               | {m.ecosystem for _, m in BY_GLOB})
CLASSES: tuple[str, ...] = ("broken", "not_approved", "cnsa1_interim", "cnsa2_restricted",
                            "hybrid_approved", "cnsa2", "unknown", "not_covered")
FUNCTIONS: tuple[str, ...] = ("key_establishment", "signature", "certificate", "protocol",
                              "symmetric", "hash", "kdf", "mac", "drbg")
SEVERITIES: tuple[str, ...] = ("high", "medium", "low", "info", "none")
OVERRIDE_PATTERN = f"^({'|'.join(CLASSES)})\\.({'|'.join(FUNCTIONS)})$"


def _names(enum: list[str] | tuple[str, ...], description: str, default: Any) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string", "enum": list(enum)},
            "description": description, "default": default}


CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "categories": _names(ALL_CATEGORIES, "The one skill; kept for API symmetry.",
                             ALL_CATEGORIES),
        "detectors": _names(DETECTOR_NAMES, "Detectors to run (default all).", DETECTOR_NAMES),
        "ecosystems": _names(ECOSYSTEMS, "Lock-file parsers to run (empty = all).", []),
        "finding_functions": _names(
            FUNCTIONS, "Functions whose items raise findings; cnsa2_restricted items are "
            "reported whatever this says.", list(FINDING_FUNCTIONS)),
        "severity_overrides": {
            "type": "object",
            "description": 'Severity per "<class>.<function>"; "none" raises no finding.',
            "propertyNames": {"pattern": OVERRIDE_PATTERN},
            "additionalProperties": {"type": "string", "enum": list(SEVERITIES)},
            "default": {},
        },
    },
    "additionalProperties": False,
}

AGENT_INFO: dict[str, Any] = {
    "name": "CBOM (PQC readiness)",
    "type": "cbom",
    "description": (
        "Inventories cryptography (libraries, algorithms in code and config, keys, "
        "certificates, TLS settings), classifies every item against the NSA PP-26-4956 "
        "matrix and reports post-quantum readiness with a CycloneDX 1.6 CBOM. Skills only."
    ),
    "config_schema": CONFIG_SCHEMA,
    "skills": ALL_CATEGORIES,
}


class InvalidValue(ValueError):
    """A config value outside this agent's schema."""


def _subset(value: Any, allowed: list[str] | tuple[str, ...]) -> list[str]:
    """`value` as a list of allowed names, else InvalidValue."""
    if not isinstance(value, list) or not all(name in allowed for name in value):
        raise InvalidValue(str(value))
    return value


def _categories(value: Any) -> list[str]:
    return _subset(value, ALL_CATEGORIES) or ALL_CATEGORIES


def _detectors(value: Any) -> frozenset[str]:
    return frozenset(_subset(value, DETECTOR_NAMES)) or DETECTORS


def _ecosystems(value: Any) -> frozenset[str] | None:
    return frozenset(_subset(value, ECOSYSTEMS)) or None


def _functions(value: Any) -> tuple[str, ...]:
    return tuple(_subset(value, FUNCTIONS))


def _override(key: Any, severity: Any) -> bool:
    cls, _, function = str(key).partition(".")
    return cls in CLASSES and function in FUNCTIONS and severity in SEVERITIES


def _overrides(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or not all(_override(k, v) for k, v in value.items()):
        raise InvalidValue(str(value))
    return dict(value)


PARSERS: dict[str, Callable[[Any], Any]] = {
    "categories": _categories,
    "detectors": _detectors,
    "ecosystems": _ecosystems,
    "finding_functions": _functions,
    "severity_overrides": _overrides,
}


def _parsed(config: Mapping[str, Any], invalid: list[str]) -> dict[str, Any]:
    """The given, valid keys of this agent; each invalid key is added to `invalid`."""
    values: dict[str, Any] = {}
    for key in PARSERS.keys() & config.keys():
        try:
            values[key] = PARSERS[key](config[key])
        except InvalidValue:
            invalid.append(key)
    return values


def parse_config(config: Mapping[str, Any]) -> tuple[list[str], CbomConfig, list[str]]:
    """`(categories, CbomConfig, invalid keys)` for one run; an invalid key keeps its default."""
    invalid: list[str] = []
    values = _parsed(config, invalid)
    categories = values.pop("categories", ALL_CATEGORIES)
    return categories, CbomConfig(**values), sorted(invalid)


def invalid_note(key: str) -> str:
    """The thinking note for one invalid config key (§5.15)."""
    return f"cbom config: invalid value for {key!r}; using its default."
