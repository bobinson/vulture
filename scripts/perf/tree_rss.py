"""Run a command and record its wall time and the peak memory of its WHOLE process tree.

Usage: tree_rss.py OUT -- COMMAND...

``/usr/bin/time %M`` reports the largest single process, which misses a ``vulture check``
that runs its skills in worker processes (each with its own AST helpers). This samples
the tree instead: every ``STEP`` seconds it sums the resident size (``VmRSS``) of the
command and of every process descended from it, from ``/proc``, and keeps the highest sum.
It writes one line, ``<seconds> <peak-KB>``, to OUT (as ``time -o OUT -f '%e %M'`` does),
passes the command's stdout and stderr through, and exits with the command's code.
A sum taken every 0.2 s can miss a peak shorter than that; Linux only.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

STEP = 0.2  # seconds between samples


def _stat(pid: str) -> tuple[int, int] | None:
    """``(parent pid, resident KB)`` of ``pid``; ``None`` when it is gone."""
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    rss = fields.get("VmRSS", "0 kB").split()[0]  # a zombie has no VmRSS
    return int(fields["PPid"]), int(rss)


def _processes() -> dict[int, tuple[int, int]]:
    """Every live process: ``{pid: (parent pid, resident KB)}``."""
    found = {}
    for name in os.listdir("/proc"):
        if name.isdigit() and (stat := _stat(name)) is not None:
            found[int(name)] = stat
    return found


def tree_kb(root: int) -> int:
    """The summed resident KB of ``root`` and every process descended from it, now."""
    procs = _processes()
    children: dict[int, list[int]] = {}
    for pid, (parent, _rss) in procs.items():
        children.setdefault(parent, []).append(pid)
    total, todo = 0, [root]
    while todo:
        pid = todo.pop()
        total += procs.get(pid, (0, 0))[1]
        todo.extend(children.get(pid, ()))
    return total


def main(argv: list[str]) -> int:
    out, separator, *command = argv
    if separator != "--" or not command:
        raise SystemExit("usage: tree_rss.py OUT -- COMMAND...")
    start = time.monotonic()
    child = subprocess.Popen(command)
    peak = 0
    while child.poll() is None:
        peak = max(peak, tree_kb(child.pid))
        time.sleep(STEP)
    seconds = time.monotonic() - start
    with open(out, "w", encoding="ascii") as sink:
        sink.write(f"{seconds:.2f} {peak}\n")
    return child.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
