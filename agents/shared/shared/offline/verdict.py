"""Severity scale, exit codes and the blocking gate of the offline runners.

Moved here from ``cwe_agent/offline.py`` (0110 D5), which imports them back,
so ``offline.SEVERITIES`` and ``offline.blocking_findings`` keep resolving.
"""

from __future__ import annotations

SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
EXIT_PASS, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


def blocking_findings(findings: list[dict], severity: str) -> list[dict]:
    """Findings at or above ``severity`` that the validate stage did not dismiss.

    A severity the gate does not know never blocks on its own. A rollup parent
    (``is_rollup``) only groups member rows that are themselves in
    ``findings``, so it never blocks: it would count each issue twice.
    """
    return [findings[i] for i in blocking_positions(findings, severity)]


def blocking_positions(findings: list[dict], severity: str) -> list[int]:
    """The 0-based positions in ``findings`` of the rows :func:`blocking_findings`
    returns, in order."""
    floor = _RANK[severity]
    return [i for i, f in enumerate(findings) if _blocks(f, floor)]


def severity_of(finding: dict) -> str:
    """A finding's severity as the gate reads it: lower case, ``""`` when absent."""
    return str(finding.get("severity", "")).lower()


def is_rollup_parent(finding: dict) -> bool:
    """The validate stage's grouping row (``provenance: "catalog_rollup"``):
    its members are listed on their own. A skill's one-row summary of a table
    also sets ``is_rollup`` but names its detector in ``provenance`` and has no
    member rows, so it is a finding. No provenance reads as a parent."""
    return bool(finding.get("is_rollup")) and (finding.get("provenance") or "catalog_rollup") == "catalog_rollup"


def _blocks(finding: dict, floor: int) -> bool:
    return (
        _RANK.get(severity_of(finding), -1) >= floor
        and finding.get("validation_status") != "likely_fp"
        and not is_rollup_parent(finding)
    )


def decide(failed: bool, blocking: list, selected: int) -> tuple[str, int]:
    """The ``vulture-check/1`` verdict and exit code. An engine error wins over
    everything: a broken check is never a pass and never merely "blocked"."""
    if failed:
        return "error", EXIT_ERROR
    if blocking:
        return "blocked", EXIT_BLOCKED
    return ("pass" if selected else "no_files"), EXIT_PASS
