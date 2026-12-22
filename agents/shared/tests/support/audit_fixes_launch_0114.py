"""Run ``vulture check`` in a child process with a forced worker count (0114 audit fixes).

``main([workers, spec, reaped, *check_argv])`` is the child's launch (``BOOTSTRAP``, the Go
client's launch with this ``main``): it answers ``skills_engine.skill_workers`` with
``workers`` (in code, in this child only; no env flag), registers ``spec`` as type ``par``
and names itself the parent of the tree (``spec`` ``-``: nothing registered), then runs
``check.main``. ``reaped`` is a file path, or ``-``: once ``check.main`` has returned or
raised, each worker that is still this process's child (not reaped) is written there as
``<pid> <answer>`` (``parallel_launch_0114.not_reaped``); an empty file means all were.
Kept apart from the skill maps, which a worker imports.
"""

from __future__ import annotations

import os
from pathlib import Path

from shared.offline import check, engines
from tests.support.parallel_launch_0114 import _Patch, not_reaped
from tests.support.parallel_skills_0114 import ctl, mark_parent, ran_in
from tests.support.runs_0114 import force_workers
from tests.unit.offline import _support

BOOTSTRAP = _support.BOOTSTRAP.replace(
    "from shared.offline.check import main", f"from {__name__} import main"
)


def main(argv: list[str]) -> int:
    workers, spec, reaped, *rest = argv
    root = rest[rest.index("--root") + 1]
    force_workers(_Patch, int(workers))
    if spec != "-":
        engines.ENGINES["par"] = spec
        mark_parent(root)
    try:
        return check.main(rest)
    finally:
        if reaped != "-":
            pids = set().union(*ran_in(ctl(root)).values()) - {os.getpid()}
            Path(reaped).write_text("".join(f"{line}\n" for line in not_reaped(pids)))
