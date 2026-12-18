"""The v2 finding fingerprint, ported from Go (design §4.9).

``v2(finding)`` gives the same value as ``findingid.V2(check_id, title,
file_path, "", category, agent_type, is_rollup)`` in
``backend/pkg/findingid``, over the strings Go decodes from the
``vulture-check/1`` JSON. A baseline written by Python therefore matches the
``vultureFingerprint/v2`` that Go puts in SARIF.
"""

from __future__ import annotations


def v2(finding: dict) -> str:
    """The 32-hex-character v2 fingerprint of ``finding``."""
    raise NotImplementedError
