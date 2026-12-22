"""The deployment's memory and CPU limits, read once from the platform (feature 0103, D9).

The one reader of deployment limits: the scanner's read cache (feature 0103) and the AST
layer's worker count and model cache (feature 0102) size themselves from these values, so the
two cannot disagree about how much memory the agent has.

Precedence, first source that yields a finite positive value:

* memory: cgroup v2 ``memory.max`` -> cgroup v1 ``memory/memory.limit_in_bytes`` -> a finite
  ``RLIMIT_AS`` -> physical RAM (``sysconf``) -> 1 GB. ``"max"`` (v2) and the near-2**63 value
  v1 reports for "unlimited" both mean "no cgroup limit", never a limit;
* CPU (feature 0114 C2): the SMALLEST of the cgroup v2 ``cpu.max`` quota (``"<quota>
  <period>"`` as ``quota / period``), the cgroup v1 ``cpu/cpu.cfs_quota_us`` /
  ``cpu/cpu.cfs_period_us`` quota and ``os.process_cpu_count()`` (the CPUs this process may run
  on: ``taskset``, ``docker --cpuset-cpus``). A missing or unlimited source (``"max"``, ``-1``,
  ``None``) is skipped; with none, ``os.cpu_count()`` (or 1).

Each cgroup file is read at this process's OWN cgroup (its line of ``/proc/self/cgroup``:
``0::<path>`` for v2, ``<n>:memory:<path>`` / ``<n>:cpu,cpuacct:<path>`` for v1) and at each
of its ancestors up to ``root``, and the smallest finite value wins: a limit set on a parent
cgroup bounds this process too, and inside a container whose cgroup is mounted at the root
the own path does not exist there, so only the root files answer.

Each reader takes the cgroup ``root`` so tests stub the files, and reads it ONCE per root:
the limits are platform facts, and every component that sizes itself from them sees the same
values. ``set_process_share(n)`` (feature 0114 B1) says this process is one of ``n`` worker
processes: from then on both readers give the platform value divided by ``n`` (at least one
CPU), so every budget sized from them (the read cache, the AST model cache, the AST pool) takes
its share with no other change. ``workers`` is the one formula that turns ``Limits`` into a
worker count. ``rss_now`` and ``peak_rss`` are this process's own resident size, now and at its
peak, for the components that budget against the limit. Nothing here reads the environment
(CLAUDE.md rule 6). A leaf: it imports ``collections.abc``, ``dataclasses``, ``functools``,
``os``, ``resource``, ``sys`` and ``pathlib`` only.
"""

from __future__ import annotations

import functools
import os
import resource
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

__all__ = [
    "CGROUP_ROOT",
    "Limits",
    "clamp",
    "cpu_quota",
    "deployment_memory_limit",
    "peak_rss",
    "read_cache_budget",
    "rss_now",
    "set_process_share",
    "workers",
]

_MIB = 1 << 20

CGROUP_ROOT = Path("/sys/fs/cgroup")
FALLBACK_MEMORY = 1024 * _MIB  # the limit assumed when no source yields one
# cgroup v1 reports "unlimited" as PAGE_COUNTER_MAX pages (about 2**63): no real limit is this big.
_V1_UNLIMITED = 1 << 60
_STATM = Path("/proc/self/statm")
_PROC_CGROUP = Path("/proc/self/cgroup")  # "<id>:<controllers>:<path>" per hierarchy  # Linux: "<size> <resident> ..." in pages
_MAXRSS_UNIT = 1 if sys.platform == "darwin" else 1024  # ru_maxrss: bytes on macOS, else KiB

# 0103 D2: the read cache gets a quarter of the limit, never under 64 MB nor over 256 MB.
READ_CACHE_FLOOR = 64 * _MIB
READ_CACHE_CEILING = 256 * _MIB
READ_CACHE_SHARE = 4


def clamp(lo: int, value: int, hi: int) -> int:
    """``value`` bounded below by ``lo`` and above by ``hi``."""
    return max(lo, min(value, hi))


def read_cache_budget(limit: int) -> int:
    """0103 D2: the read cache's byte budget at a deployment limit of ``limit`` bytes."""
    return clamp(READ_CACHE_FLOOR, limit // READ_CACHE_SHARE, READ_CACHE_CEILING)


# Feature 0114 B1: this process is one of this many worker processes (1: it is alone).
_share = 1


def deployment_memory_limit(root: Path = CGROUP_ROOT) -> int:
    """The memory this process may use, in bytes (precedence in the module docstring),
    divided by this process's share."""
    return _platform_memory(root) // _share


def cpu_quota(root: Path = CGROUP_ROOT) -> float:
    """The CPUs this process may use (sources in the module docstring); with a share of
    ``n`` workers, the platform quota divided by ``n``, never under one CPU."""
    quota = _platform_cpu(root)
    return quota if _share == 1 else max(1.0, quota / _share)


def set_process_share(n: int) -> None:
    """Feature 0114 B1: this process is one of ``n`` workers. From now on
    ``deployment_memory_limit()`` is the platform limit divided by ``n`` and
    ``cpu_quota()`` the platform quota divided by ``n`` (at least 1 CPU);
    ``set_process_share(1)`` restores the platform values."""
    global _share
    _share = max(1, n)


@dataclass(frozen=True, slots=True)
class Limits:
    """What sizes a pool of worker processes: the CPU quota, the deployment memory limit and
    this process's resident size now (CPUs, bytes, bytes). Moved here from ``shared.ast.pool``
    (feature 0114), which re-exports it."""

    cpu_quota: float
    memory_limit: int
    rss_now: int

    @classmethod
    def read(cls, root: Path = CGROUP_ROOT) -> Limits:
        """The limits through this module's readers, plus this process's RSS."""
        return cls(
            cpu_quota=cpu_quota(root=root),
            memory_limit=deployment_memory_limit(root=root),
            rss_now=rss_now(),
        )


def workers(limits: Limits, reserve: int, cap: int) -> int:
    """Feature 0114: how many worker processes ``limits`` allow, each taking ``reserve`` bytes:
    ``clamp(1, min(int(cpu_quota), (memory_limit - rss_now) // reserve), cap)``. A fractional
    CPU quota is never rounded up."""
    by_memory = (limits.memory_limit - limits.rss_now) // reserve
    return clamp(1, min(int(limits.cpu_quota), by_memory), cap)


def rss_now() -> int:
    """This process's resident size in bytes now (Linux ``statm``; elsewhere its peak)."""
    try:
        return int(_STATM.read_bytes().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return peak_rss()


def peak_rss(who: int = resource.RUSAGE_SELF) -> int:
    """``getrusage(who)``'s peak resident size in bytes (``ru_maxrss`` in its platform unit)."""
    return resource.getrusage(who).ru_maxrss * _MAXRSS_UNIT


# ── the sources ──────────────────────────────────────────────────────────────


@functools.cache
def _platform_memory(root: Path) -> int:
    """The first memory source that yields a limit, read once per root."""
    found = (source(root) for source in _MEMORY_SOURCES)
    return next(filter(None, found), FALLBACK_MEMORY)


@functools.cache
def _platform_cpu(root: Path) -> float:
    """The smallest CPU source that yields a quota, read once per root."""
    found = [quota for source in _CPU_SOURCES if (quota := source(root))]
    return min(found, default=float(os.cpu_count() or 1))


def _text(path: Path) -> str:
    """A cgroup or ``/proc`` file's text; empty when it cannot be read."""
    try:
        return path.read_text(encoding="ascii")
    except (OSError, ValueError):
        return ""


def _fields(path: Path) -> list[str]:
    """The whitespace-separated fields of a cgroup file; none when it cannot be read."""
    return _text(path).split()


def _positive_ints(path: Path) -> list[int] | None:
    """Every field of ``path`` as a positive int; ``None`` when any is not (``"max"``)."""
    try:
        numbers = [int(field) for field in _fields(path)]
    except ValueError:
        return None
    return numbers if min(numbers, default=0) > 0 else None


def _own_cgroup(controller: str) -> str:
    """This process's cgroup path in the hierarchy of ``controller`` (``""``: the v2
    unified hierarchy), from ``/proc/self/cgroup``; ``""`` when it is not listed."""
    for line in _text(_PROC_CGROUP).splitlines():
        names, _, path = line.partition(":")[2].partition(":")
        if controller in names.split(","):
            return path
    return ""


def _inside(parts: Iterable[str]) -> list[str]:
    return [part for part in parts if part != ".."]


def _cgroup_dirs(base: Path, controller: str) -> list[Path]:
    """``base`` joined with this process's own cgroup and each of its ancestors, deepest
    first, ``base`` itself last. ``..`` steps (a cgroup outside this namespace's root) are
    dropped, so no path leaves ``base``."""
    parts = _inside(PurePosixPath(_own_cgroup(controller) or "/").parts[1:])
    return [base.joinpath(*parts[:n]) for n in range(len(parts), -1, -1)]


def _smallest[T: (int, float)](values: Iterable[T | None]) -> T | None:
    """The smallest value that is not ``None``; ``None`` when there is none."""
    return min((value for value in values if value is not None), default=None)


def _first(path: Path) -> int | None:
    numbers = _positive_ints(path)
    return numbers[0] if numbers else None


def _cgroup_v2_memory(root: Path) -> int | None:
    return _smallest(_first(folder / "memory.max") for folder in _cgroup_dirs(root, ""))


def _v1_limit(path: Path) -> int | None:
    limit = _first(path)
    return limit if limit is not None and limit < _V1_UNLIMITED else None


def _cgroup_v1_memory(root: Path) -> int | None:
    folders = _cgroup_dirs(root / "memory", "memory")
    return _smallest(_v1_limit(folder / "memory.limit_in_bytes") for folder in folders)


def _rlimit_as(_root: Path) -> int | None:
    soft = resource.getrlimit(resource.RLIMIT_AS)[0]
    return None if soft == resource.RLIM_INFINITY else soft


def _physical_ram(_root: Path) -> int | None:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        return None


_MEMORY_SOURCES = (
    _cgroup_v2_memory,
    _cgroup_v1_memory,
    _rlimit_as,
    _physical_ram,
)


def _v2_quota(folder: Path) -> float | None:
    numbers = _positive_ints(folder / "cpu.max")
    return numbers[0] / numbers[1] if numbers and len(numbers) == 2 else None


def _cgroup_v2_cpu(root: Path) -> float | None:
    return _smallest(_v2_quota(folder) for folder in _cgroup_dirs(root, ""))


def _v1_quota(folder: Path) -> float | None:
    quota = _first(folder / "cpu.cfs_quota_us")
    period = _first(folder / "cpu.cfs_period_us")
    return quota / period if quota and period else None


def _cgroup_v1_cpu(root: Path) -> float | None:
    return _smallest(_v1_quota(folder) for folder in _cgroup_dirs(root / "cpu", "cpu"))


def _cpu_affinity(_root: Path) -> float | None:
    """The CPUs this process may run on (``None``: unknown)."""
    count = os.process_cpu_count()
    return float(count) if count else None


_CPU_SOURCES = (
    _cgroup_v2_cpu,
    _cgroup_v1_cpu,
    _cpu_affinity,
)
