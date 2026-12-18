"""The ``vulture-baseline/1`` file of ``vulture check`` (design §4.9).

A baseline holds, per v2 fingerprint, the sorted line numbers of the findings
one complete full run reported; no path and no code. ``--baseline FILE`` marks
each current row as known (``baseline: true``) or new by nearest-line pairing,
so only new rows block. ``--write-baseline FILE`` writes the file atomically
after a full run with no failed or partial engine.

The rows given to :func:`write` and :func:`mark` hold no rollup parent: check
passes its report rows, which leave them out.
"""

from __future__ import annotations

import contextlib
import heapq
import json
import os
import re
import stat
from collections import deque
from pathlib import Path
from typing import Any

from shared.offline.selection import CheckError

SCHEMA = "vulture-baseline/1"
_KEY = re.compile(r"[0-9a-f]{32}")


# --- load ------------------------------------------------------------------------


def load(path: Path) -> dict[str, list[int]]:
    """The fingerprint -> sorted line list map of the file at ``path``.

    Raises ``CheckError`` when the file is missing, unreadable or invalid: a
    usage error, never "no baseline".
    """
    prints = _fingerprints(path, _parse(path, _read(path)))
    return {key: _lines(path, key, value) for key, value in sorted(prints.items())}


def _read(path: Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        cause = getattr(exc, "strerror", None) or exc
        raise CheckError(f"--baseline {path}: cannot read: {cause}") from exc


def _parse(path: Path, text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError as exc:
        raise CheckError(f"--baseline {path}: not valid JSON: {exc}") from exc


def _fingerprints(path: Path, data: Any) -> dict:
    found = data.get("schema") if isinstance(data, dict) else None
    if found != SCHEMA:
        raise CheckError(f"--baseline {path}: not a {SCHEMA} file (schema: {found!r})")
    prints = data.get("fingerprints")
    if not isinstance(prints, dict):
        raise CheckError(f"--baseline {path}: its fingerprints are not an object")
    return prints


def _lines(path: Path, key: str, value: Any) -> list[int]:
    """The sorted line list of ``key``, after both are checked."""
    if not _KEY.fullmatch(key):
        raise CheckError(f"--baseline {path}: key {key!r} is not 32 lowercase hex characters")
    if not (isinstance(value, list) and all(map(_is_line, value))):
        raise CheckError(
            f"--baseline {path}: the value of {key} is not a list of non-negative integers"
        )
    return sorted(value)


def _is_line(value: Any) -> bool:
    return type(value) is int and value >= 0  # a JSON true is a bool, not a line


# --- write -----------------------------------------------------------------------


def _line(finding: dict) -> int:
    """A row's ``line_start``; 0 when it has none."""
    line = finding.get("line_start")
    return line if _is_line(line) else 0


def _groups(findings: list[dict]) -> dict[str, list[int]]:
    """The positions in ``findings`` of the rows of each fingerprint, in report order."""
    from shared.offline.fingerprint import v2  # only with a baseline flag: hashlib

    groups: dict[str, list[int]] = {}
    for pos, finding in enumerate(findings):
        groups.setdefault(v2(finding), []).append(pos)
    return groups


def _document(findings: list[dict], tool_version: str) -> str:
    prints = {
        key: sorted(_line(findings[pos]) for pos in positions)
        for key, positions in _groups(findings).items()
    }
    doc = {"schema": SCHEMA, "tool_version": tool_version, "fingerprints": prints}
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def _check_target(path: Path) -> None:
    """Refuse an existing target that is not a regular file (a folder, a symlink)."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise OSError("it exists and is not a regular file")


def write(path: Path, findings: list[dict], tool_version: str) -> None:
    """Write the line lists of ``findings`` to ``path`` atomically (P24).

    The steps of Go's ``fileutil.WriteFileAtomic``: a temp file in the target's
    folder (O_EXCL, so it never opens an existing file or link), mode 0644,
    fsync, then ``os.replace``, which replaces a symlink made after the check
    instead of writing through it. Raises ``OSError``; on any failure the temp
    file is removed and an existing ``path`` is unchanged.
    """
    import tempfile  # only to write a baseline: it loads shutil and random

    path = Path(path)
    _check_target(path)
    text = _document(findings, tool_version)
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o644)
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


# --- mark ------------------------------------------------------------------------


def mark(findings: list[dict], lines: dict[str, list[int]], full: bool) -> dict:
    """Pair each row with a baseline line of its fingerprint and set
    ``finding["baseline"]`` in place: ``True`` when paired, else ``False`` (new).

    Returns ``{"matched", "new", "stale"}``; ``stale`` (baseline lines left
    unpaired) is ``None`` unless ``full``: a baseline holds no paths, so a run
    of some files cannot tell a fixed finding from an unselected one.
    """
    groups = _groups(findings).items()
    matched = sum(_mark_group(findings, positions, lines.get(key, ())) for key, positions in groups)
    stale = sum(map(len, lines.values())) - matched if full else None
    return {"matched": matched, "new": len(findings) - matched, "stale": stale}


def _mark_group(findings: list[dict], positions: list[int], base: list[int] | tuple[()]) -> int:
    """Mark the rows of one fingerprint (at ``positions``); how many paired."""
    paired = _pair([_line(findings[pos]) for pos in positions], base)
    for i, pos in enumerate(positions):
        findings[pos]["baseline"] = i in paired
    return len(paired)


def _pair(rows: list[int], base: list[int] | tuple[()]) -> set[int]:
    """The indexes of the rows (lines in report order) that pair with a line of
    ``base``: candidate pairs are taken by distance, then baseline line, then
    row line, then report order, each when both sides are free (design §4.9)."""
    return _Pairing(rows, base).run() if base else set()


_BASE, _ROW = 0, 1  # the two sides; a baseline line sorts before a row on the same line


class _Pairing:
    """Nearest-line pairing with a heap of adjacent pairs.

    The lines of both sides, merged and sorted, form one linked list of groups:
    one group per (line, side), holding its free members (row indexes in report
    order, or one entry per baseline copy). The closest free pair always sits
    side by side in that list, so only neighbouring groups of different sides
    are candidates: O((n+m) log(n+m)) instead of a sort of all n*m pairs. Groups
    are only ever taken out, so two groups that hold members and were
    neighbours stay neighbours. A heap entry whose key went stale (its row group
    lost its first member, so the key only grows) is pushed again with its key
    now; an entry with an empty group is dropped.
    """

    def __init__(self, rows: list[int], base: list[int] | tuple[()]) -> None:
        members: dict[tuple[int, int], deque] = {}
        for line in base:
            members.setdefault((line, _BASE), deque()).append(None)
        for i, line in enumerate(rows):
            members.setdefault((line, _ROW), deque()).append(i)
        self.groups = sorted(members.items())
        count = len(self.groups)
        self.prev = list(range(-1, count - 1))
        self.next = list(range(1, count + 1))
        self.heap: list[tuple[tuple[int, int, int, int], int, int]] = []
        self.paired: set[int] = set()
        for a in range(count - 1):
            self.push(a, a + 1)

    def side(self, g: int) -> int:
        return self.groups[g][0][1]

    def ends(self, a: int, b: int) -> tuple[int, int]:
        """The row group and the baseline group of neighbours ``a`` and ``b``."""
        return (b, a) if self.side(b) == _ROW else (a, b)

    def key(self, a: int, b: int) -> tuple[int, int, int, int]:
        """The rule's order of the pair the neighbours ``a`` and ``b`` would take."""
        row, base = self.ends(a, b)
        (row_line, _), members = self.groups[row]
        base_line = self.groups[base][0][0]
        return abs(row_line - base_line), base_line, row_line, members[0]

    def push(self, a: int, b: int) -> None:
        """Push neighbours ``a`` < ``b`` (either may be off the list's ends)."""
        if 0 <= a and b < len(self.groups) and self.side(a) != self.side(b):
            heapq.heappush(self.heap, (self.key(a, b), a, b))

    def run(self) -> set[int]:
        while self.heap:
            self.step(*heapq.heappop(self.heap))
        return self.paired

    def step(self, key: tuple[int, int, int, int], a: int, b: int) -> None:
        """Take the pair of a popped entry whose key is current; push it again
        with its key now when it went stale; drop it when a group is empty."""
        if not (self.groups[a][1] and self.groups[b][1]):
            return
        now = self.key(a, b)
        if key == now:
            self.take(a, b)
        else:
            heapq.heappush(self.heap, (now, a, b))

    def take(self, a: int, b: int) -> None:
        """Pair the first free members of ``a`` and ``b``, then push the pair of
        groups that are neighbours now."""
        row, base = self.ends(a, b)
        self.paired.add(self.groups[row][1].popleft())
        self.groups[base][1].popleft()
        self.push(self.survivor(a, 0), self.survivor(b, 1))

    def survivor(self, g: int, way: int) -> int:
        """``g`` while it holds members; else, once it is unlinked, its old
        neighbour before it (``way`` 0) or after it (``way`` 1)."""
        return g if self.groups[g][1] else self.unlink(g)[way]

    def unlink(self, g: int) -> tuple[int, int]:
        """Take empty group ``g`` out of the list; its two old neighbours."""
        before, after = self.prev[g], self.next[g]
        if before >= 0:
            self.next[before] = after
        if after < len(self.groups):
            self.prev[after] = before
        return before, after
