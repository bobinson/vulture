"""0108 review: the clear hooks and the truncation record of ``run_scope``
(design §4.3, §4.4).

- ``run_clear_hooks`` runs every hook even when one raises, then raises the
  first error: one bad hook cannot leave the other caches stale.
- A hook a test registers is gone after that test (the autouse fixture of
  ``tests/conftest.py``), so it never runs in, or breaks, a later test.
- Inside ``scan_only`` a repeated capped call returns the very same cut tuple,
  so the record holds one listing and one path set, not a new set per call.
- The record keeps each cut listing as is; a path set is built only when an
  offline engine reads the record, once per distinct listing, and a listing
  noted many times is tested once per path.

The test order matters for the second point: pytest runs a file's tests in
order, and this file has no order-changing plugin.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.tools import run_scope
from shared.tools.file_scanner import clear_caches


class _Boom(Exception):
    pass


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    clear_caches()
    yield
    clear_caches()


def test_every_hook_runs_and_the_first_error_is_raised() -> None:
    ran: list[str] = []
    armed = [True]  # the hooks raise only here, not in this file's own clean-up

    def first() -> None:
        ran.append("first")
        if armed[0]:
            raise _Boom("first")

    def second() -> None:
        ran.append("second")
        if armed[0]:
            raise RuntimeError("second")

    def third() -> None:
        ran.append("third")

    for fn in (first, second, third):
        run_scope.on_clear(fn)
    with pytest.raises(_Boom, match="first"):
        run_scope.run_clear_hooks()
    armed[0] = False
    assert ran == ["first", "second", "third"]


def test_a_hook_that_raises_does_not_stop_clear_caches_from_clearing_the_record() -> None:
    armed = [True]

    def boom() -> None:
        if armed[0]:
            raise _Boom("hook")

    run_scope.note_truncated("/r", bool, (Path("/r/a"),))
    run_scope.on_clear(boom)
    with pytest.raises(_Boom):
        clear_caches()
    armed[0] = False
    assert run_scope.truncation_mark() == 0


def test_the_hooks_of_an_earlier_test_are_gone() -> None:
    """The two tests above registered hooks; they are not here any more."""
    names = {getattr(fn, "__name__", "") for fn in run_scope._HOOKS}
    assert not names & {"first", "second", "third", "boom"}


def _root(tmp_path: Path, count: int) -> tuple[Path, list[Path]]:
    files = [tmp_path / f"f{i}.py" for i in range(count)]
    for path in files:
        path.write_text("x = 1\n")
    return tmp_path, files


def test_a_repeated_cut_in_scan_only_is_the_same_tuple(tmp_path: Path) -> None:
    root, files = _root(tmp_path, 10)
    mark = run_scope.truncation_mark()
    with run_scope.scan_only(root, files):
        cuts = [run_scope.restricted(root, "k", bool, max_files=3) for _ in range(5)]
    assert all(cut is cuts[0] for cut in cuts)
    assert cuts[0] == tuple(sorted(files))[:3]
    lost = run_scope.truncated_since(root, mark)
    assert [path for path in sorted(files) if lost(path)] == sorted(files)[3:]


def test_a_listing_noted_many_times_is_tested_once_per_path(tmp_path: Path) -> None:
    root, files = _root(tmp_path, 6)
    listing = tuple(files[:2])
    calls: list[Path] = []

    def take(path: Path) -> bool:
        calls.append(path)
        return True

    mark = run_scope.truncation_mark()
    for _ in range(20):
        run_scope.capped(root, take, 2, listing)
    lost = run_scope.truncated_since(root, mark)
    assert lost(files[5]) is True
    assert lost(files[0]) is False
    assert calls == [files[5], files[0]]


def test_a_cut_after_the_mark_is_seen_even_when_noted_before_it(tmp_path: Path) -> None:
    """A listing the selection noted before the mark and a skill received after
    it is charged to that skill's engine."""
    root, files = _root(tmp_path, 4)
    listing = tuple(files[:2])
    run_scope.capped(root, bool, 2, listing)
    mark = run_scope.truncation_mark()
    run_scope.capped(root, bool, 2, listing)
    assert run_scope.truncated_since(root, mark)(files[3]) is True


def test_nothing_noted_after_the_mark_cuts_nothing(tmp_path: Path) -> None:
    root, files = _root(tmp_path, 4)
    run_scope.capped(root, bool, 2, tuple(files[:2]))
    lost = run_scope.truncated_since(root, run_scope.truncation_mark())
    assert lost(files[3]) is False
