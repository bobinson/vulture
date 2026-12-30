"""Run ``vulture check`` in a child process with a forced worker count (0114 E7/E14, E8).

The Go client's launch (``_support.BOOTSTRAP``, with this module's ``main`` in place of
``check.main``) calls ``main([workers, engine, reaped, *check_argv])``. It answers
``skills_engine.skill_workers`` with ``workers`` (no new env flag: the count is forced
in code, in this child only), registers ``tests.support.parallel_skills_0114:<engine>``
as type ``par``, names itself the parent in the tree's control folder and runs
``check.main``.

``reaped`` is a file path, or ``-`` for none. Once ``check.main`` has returned or raised
(SIGTERM is ``SystemExit(2)``), the launcher asks ``os.waitpid(pid, WNOHANG)`` about each
worker the control folder names: ``ChildProcessError`` means it was already reaped; an
answer (a zombie, or ``(0, 0)``: still running) means it was not. Each such worker is
written there as ``<pid> <answer>``; an empty file means every worker was reaped.
"""

from __future__ import annotations

import os
from pathlib import Path

from shared.offline import check, engines
from tests.support.parallel_skills_0114 import ctl, mark_parent, ran_in
from tests.support.runs_0114 import force_workers
from tests.unit.offline import _support

_CHECK_MAIN = "from shared.offline.check import main"
_LAUNCH_MAIN = "from tests.support.parallel_launch_0114 import main"
BOOTSTRAP = _support.BOOTSTRAP.replace(_CHECK_MAIN, _LAUNCH_MAIN)
assert BOOTSTRAP != _support.BOOTSTRAP, "the Go launch string changed: update this launcher"


class _Patch:
    """The one ``setattr`` ``force_workers`` needs, without pytest."""

    @staticmethod
    def setattr(target: object, name: str, value: object) -> None:
        setattr(target, name, value)


def not_reaped(pids: set[int]) -> list[str]:
    """``<pid> <answer>`` of each of ``pids`` that is still this process's child."""
    left = []
    for pid in sorted(pids):
        try:
            answer = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            continue
        left.append(f"{pid} {answer}")
    return left


def main(argv: list[str]) -> int:
    workers, engine, reaped, *rest = argv
    root = Path(rest[rest.index("--root") + 1])
    force_workers(_Patch, int(workers))
    engines.ENGINES["par"] = f"tests.support.parallel_skills_0114:{engine}"
    mark_parent(root)
    try:
        return check.main(rest)
    finally:
        if reaped != "-":
            pids = set().union(*ran_in(ctl(root)).values()) - {os.getpid()}
            Path(reaped).write_text("".join(f"{line}\n" for line in not_reaped(pids)))
