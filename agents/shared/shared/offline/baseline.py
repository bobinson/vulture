"""The ``vulture-baseline/1`` file of ``vulture check`` (design §4.9).

A baseline holds, per v2 fingerprint, the sorted line numbers of the findings
one complete full run reported. ``--baseline FILE`` marks each current row as
known (``baseline: true``) or new by nearest-line pairing, so only new rows
block. ``--write-baseline FILE`` writes the file atomically after a full run
with no failed or partial engine.
"""

from __future__ import annotations

from pathlib import Path

SCHEMA = "vulture-baseline/1"


def load(path: Path) -> dict[str, list[int]]:
    """The fingerprint -> sorted line list map of the file at ``path``.

    Raises ``CheckError`` when the file is missing, unreadable or invalid.
    """
    raise NotImplementedError


def write(path: Path, findings: list[dict], tool_version: str) -> None:
    """Write the line lists of every non-rollup finding to ``path`` atomically.

    Raises ``OSError``; on any failure an existing ``path`` is unchanged.
    """
    raise NotImplementedError


def mark(findings: list[dict], lines: dict[str, list[int]], full: bool) -> dict:
    """Pair each row with a baseline line and set ``finding["baseline"]``.

    Returns ``{"matched", "new", "stale"}``; ``stale`` is ``None`` unless
    ``full``.
    """
    raise NotImplementedError
