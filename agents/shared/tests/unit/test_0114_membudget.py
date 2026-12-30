"""0114 C2 and B1: the CPU count and one process's share of the platform limits.

U10 ``membudget.cpu_quota(root)`` is the smallest of three sources; a missing or unlimited
one is skipped, and with none the CPU count (``os.cpu_count() or 1``) is the answer:

- cgroup v2 ``<root>/cpu.max`` (``"<quota> <period>"``; ``"max ..."`` = unlimited);
- cgroup v1 ``<root>/cpu/cpu.cfs_quota_us`` / ``<root>/cpu/cpu.cfs_period_us``
  (a quota of ``-1`` = unlimited);
- ``os.process_cpu_count()`` (the CPUs this process may run on: ``taskset``,
  ``docker --cpuset-cpus``; ``None`` = unknown).

``cpu_quota`` is cached per root, so every case gets its own ``tmp_path``.

U11 ``membudget.set_process_share(n)``: this process is one of ``n`` workers, so
``deployment_memory_limit()`` and ``cpu_quota()`` are the platform values divided by ``n``
(at least 1 CPU); ``set_process_share(1)`` restores them.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from shared.tools import membudget

CPU_COUNT = 7  # what os.cpu_count() answers in U10


@pytest.mark.parametrize(
    ("v2", "v1", "affinity", "expected"),
    [
        pytest.param("200000 100000", ("300000", "100000"), 6, 2.0, id="v2-smallest"),
        pytest.param("200000 100000", ("150000", "100000"), 6, 1.5, id="v1-smallest"),
        pytest.param("800000 100000", ("600000", "100000"), 4, 4.0, id="affinity-smallest"),
        pytest.param("max 100000", ("250000", "100000"), 6, 2.5, id="v2-unlimited-skipped"),
        pytest.param("300000 100000", ("-1", "100000"), 6, 3.0, id="v1-unlimited-skipped"),
        pytest.param(None, ("50000", "100000"), 8, 0.5, id="only-v1"),
        pytest.param(None, None, 3, 3.0, id="only-affinity"),
        pytest.param("max 100000", ("-1", "100000"), 5, 5.0, id="both-cgroups-unlimited"),
        pytest.param("200000 100000", None, None, 2.0, id="affinity-unknown"),
        pytest.param(None, None, None, float(CPU_COUNT), id="nothing-known-cpu-count"),
    ],
)
def test_u10_cpu_quota_is_the_smallest_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    v2: str | None,
    v1: tuple[str, str] | None,
    affinity: int | None,
    expected: float,
) -> None:
    (tmp_path / "cpu").mkdir()
    if v2 is not None:
        (tmp_path / "cpu.max").write_text(v2 + "\n", encoding="ascii")
    if v1 is not None:
        (tmp_path / "cpu" / "cpu.cfs_quota_us").write_text(v1[0] + "\n", encoding="ascii")
        (tmp_path / "cpu" / "cpu.cfs_period_us").write_text(v1[1] + "\n", encoding="ascii")
    monkeypatch.setattr(os, "process_cpu_count", lambda: affinity)
    monkeypatch.setattr(os, "cpu_count", lambda: CPU_COUNT)
    assert membudget.cpu_quota(tmp_path) == pytest.approx(expected)


# --- U11 ---------------------------------------------------------------------------------


@pytest.fixture
def platform() -> tuple[int, float]:
    """The platform memory limit and CPU quota, before any share."""
    return membudget.deployment_memory_limit(), membudget.cpu_quota()


@pytest.fixture
def share() -> Iterator[Callable[[int], None]]:
    """``set_process_share``; the platform values come back after the test."""
    taken: list[int] = []

    def take(n: int) -> None:
        membudget.set_process_share(n)
        taken.append(n)

    yield take
    if taken:
        membudget.set_process_share(1)


@pytest.mark.parametrize("n", [2, 3, 8])
def test_u11_a_share_divides_memory_and_cpu(
    platform: tuple[int, float], share: Callable[[int], None], n: int
) -> None:
    memory, cpus = platform
    share(n)
    assert membudget.deployment_memory_limit() == memory // n
    assert membudget.cpu_quota() == pytest.approx(max(1.0, cpus / n))
    share(1)
    assert (membudget.deployment_memory_limit(), membudget.cpu_quota()) == platform


def test_u11_a_share_never_leaves_less_than_one_cpu(
    platform: tuple[int, float], share: Callable[[int], None]
) -> None:
    share(int(platform[1]) * 4 + 4)
    assert membudget.cpu_quota() == 1.0
