"""0114 S1: the scanner's read cache is bounded by BYTES, not by a count of files.

One LRU cache, keyed by ``(path, max_size)``, holds each file's text and, once a caller
asks for them, its split lines. An entry costs ``sys.getsizeof`` of the text, plus the
lines tuple and each line once lines are stored. The budget is
``membudget.read_cache_budget(membudget.deployment_memory_limit())`` by default;
``set_read_cache_budget(n)`` changes it and evicts down at once, ``None`` restores the
default. The least recently used entries go first; an entry larger than the whole budget
is returned but never stored. ``read_cache_held_bytes()`` is the public measure.

Whether a read came from the cache is seen from the outside: ``cached`` rewrites the file
on disk with other text of the same size, then reads it again. The cache answers with
the old text; the disk with the new one.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from shared.tools import file_scanner, membudget
from shared.tools.file_scanner import (
    clear_caches,
    read_cache_budget_bytes,
    read_cache_held_bytes,
    read_file_lines,
    read_file_safe,
    set_read_cache_budget,
)

# Every file holds OLD or NEW: texts of one size, so every entry has one cost.
_LINE = "{} = 1  # padding padding padding padding padding\n"
OLD = _LINE.format("a") * 40
NEW = _LINE.format("b") * 40
OLD_LINES = tuple(OLD.splitlines())
COST = sys.getsizeof(OLD)
LINES_COST = sys.getsizeof(OLD_LINES) + sum(sys.getsizeof(line) for line in OLD_LINES)
PLENTY = 64 * COST


def room_for(n: int) -> int:
    """A budget with room for ``n`` texts and not ``n + 1``."""
    return n * COST + COST // 2


@pytest.fixture(autouse=True)
def _fresh_caches() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


@contextmanager
def budget(n: int) -> Iterator[None]:
    """The read cache budget set to ``n`` bytes for the block, then the default again."""
    set_read_cache_budget(n)
    try:
        yield
    finally:
        set_read_cache_budget(None)


def make_files(folder: Path, count: int) -> list[Path]:
    paths = [folder / f"f{i:03}.py" for i in range(count)]
    for path in paths:
        path.write_text(OLD, encoding="utf-8")
    return paths


def cached(path: Path) -> bool:
    """Whether ``path`` is in the cache (the probe itself refreshes or stores it)."""
    path.write_text(NEW, encoding="utf-8")
    text = read_file_safe(path)
    path.write_text(OLD, encoding="utf-8")
    return text == OLD


# --- U1, U2, U3 --------------------------------------------------------------------------


def test_u1_reads_past_the_budget_evict_the_least_recently_used(tmp_path: Path) -> None:
    files = make_files(tmp_path, 6)
    limit = room_for(3)
    with budget(limit):
        for path in files[:3]:
            assert read_file_safe(path) == OLD
            assert read_cache_held_bytes() <= limit
        read_file_safe(files[0])  # files[0] is now the most recently used
        assert read_file_safe(files[3]) == OLD
        assert read_cache_held_bytes() == 3 * COST
        for path in files[4:]:
            read_file_safe(path)
            assert read_cache_held_bytes() <= limit
        assert not cached(files[1]), "the least recently used entry was kept"
        assert read_cache_held_bytes() <= limit


def test_u2_an_entry_larger_than_the_budget_is_returned_not_stored(tmp_path: Path) -> None:
    (path,) = make_files(tmp_path, 1)
    with budget(COST // 2):
        assert read_file_safe(path) == OLD
        assert read_cache_held_bytes() == 0
        assert not cached(path)
        assert read_file_lines(path) == OLD_LINES
        assert read_cache_held_bytes() == 0


def test_u3_split_lines_add_to_the_entry_cost(tmp_path: Path) -> None:
    (path,) = make_files(tmp_path, 1)
    with budget(PLENTY):
        read_file_safe(path)
        assert read_cache_held_bytes() == COST
        assert read_file_lines(path) == OLD_LINES
        assert read_cache_held_bytes() == COST + LINES_COST


def test_u3_text_and_lines_share_one_budget(tmp_path: Path) -> None:
    first, second = make_files(tmp_path, 2)
    limit = 2 * COST + LINES_COST - 1  # both texts fit; both texts and one set of lines do not
    with budget(limit):
        read_file_safe(first)
        read_file_safe(second)
        assert read_cache_held_bytes() == 2 * COST
        assert read_file_lines(second) == OLD_LINES
        assert read_cache_held_bytes() == COST + LINES_COST
        assert not cached(first), "the lines must push the older entry out"


# --- U4 ----------------------------------------------------------------------------------


def test_u4_the_old_cache_surface_still_works(tmp_path: Path) -> None:
    """``cache_clear`` and ``cache_info().currsize`` stay: an existing test reads them."""
    (path,) = make_files(tmp_path, 1)
    with budget(PLENTY):
        read_file_safe(path)
        read_file_lines(path)
        assert file_scanner._read_file_cached.cache_info().currsize == 1
        file_scanner._read_file_cached.cache_clear()
        assert file_scanner._read_file_cached.cache_info().currsize == 0
        assert read_cache_held_bytes() == 0
        read_file_safe(path)
        clear_caches()
        assert file_scanner._read_file_cached.cache_info().currsize == 0
        assert read_cache_held_bytes() == 0


# --- U5 ----------------------------------------------------------------------------------


def test_u5_the_default_budget_is_the_0103_read_cache_budget() -> None:
    expected = membudget.read_cache_budget(membudget.deployment_memory_limit())
    assert read_cache_budget_bytes() == expected
    set_read_cache_budget(PLENTY)
    set_read_cache_budget(None)
    assert read_cache_budget_bytes() == expected


def test_u5_a_smaller_budget_evicts_down_at_once(tmp_path: Path) -> None:
    files = make_files(tmp_path, 4)
    with budget(PLENTY):
        for path in files:
            read_file_safe(path)
        assert read_cache_held_bytes() == 4 * COST
        set_read_cache_budget(room_for(2))
        assert read_cache_budget_bytes() == room_for(2)
        assert read_cache_held_bytes() == 2 * COST
        assert cached(files[3])
        assert cached(files[2])
        assert not cached(files[0])


# --- U6 ----------------------------------------------------------------------------------


def test_u6_a_second_read_does_not_touch_the_disk(tmp_path: Path) -> None:
    (path,) = make_files(tmp_path, 1)
    with budget(PLENTY):
        assert read_file_safe(path) == OLD
        assert read_file_lines(path) == OLD_LINES
        path.write_text(NEW, encoding="utf-8")  # same size: only a disk read would see it
        assert read_file_safe(path) == OLD
        assert read_file_lines(path) == OLD_LINES
        assert read_cache_held_bytes() == COST + LINES_COST


# --- U7 ----------------------------------------------------------------------------------


def _held_entries(files: list[Path]) -> int:
    """How many of ``files`` the cache holds, under a budget that evicts nothing more."""
    set_read_cache_budget(PLENTY)
    return sum(cached(path) for path in files)


def test_u7_concurrent_readers_keep_the_books_exact(tmp_path: Path) -> None:
    files = make_files(tmp_path, 40)
    limit = room_for(5)
    start = threading.Barrier(8)

    def reader(offset: int) -> None:
        start.wait(timeout=30)
        for round_ in range(5):
            for i in range(len(files)):
                assert read_file_safe(files[(i * (offset + 1) + round_) % len(files)]) == OLD

    with budget(limit):
        with ThreadPoolExecutor(8) as pool:
            for done in [pool.submit(reader, n) for n in range(8)]:
                done.result(timeout=60)
        held = read_cache_held_bytes()
        assert 0 < held <= limit
        assert held == _held_entries(files) * COST
