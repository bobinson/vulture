"""Per-run scope of the file walk: hooks that run when the scan caches are
cleared, the restriction of a walk to the selected files (``scan_only``) and
the record of listings cut by ``VULTURE_MAX_FILES``.

``file_scanner`` imports this module, so it imports nothing from ``shared``:
an import back would be a cycle.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
from pathlib import Path

# Registered hooks in the order first registered. A dict keeps one entry per fn
# (a bound method fetched twice compares equal) and keeps that order.
_HOOKS: dict[Callable[[], None], None] = {}


def on_clear(fn: Callable[[], None]) -> None:
    """Run ``fn`` each time ``file_scanner.clear_caches()`` runs. The same
    ``fn`` registered twice is kept once."""
    _HOOKS.setdefault(fn, None)


def run_clear_hooks() -> None:
    """Run each registered fn once, in the order it was registered."""
    for fn in tuple(_HOOKS):
        fn()


class _Only:
    """One ``scan_only`` block: its root, its files in walk order, and the
    answers computed in it (by the key a wrapper passes)."""

    __slots__ = ("keep", "memo", "root")

    def __init__(self, root: Path, files: Iterable[str | Path]) -> None:
        self.root = root
        unique = dict.fromkeys(map(Path, files))
        self.keep = tuple(sorted(unique, key=partial(_walk_key, root)))
        self.memo: dict[Hashable, tuple[Path, ...]] = {}

    def taken(self, key: Hashable, take: Callable[[Path], bool]) -> tuple[Path, ...]:
        """The files of the block that ``take`` accepts, computed once per key."""
        found = self.memo.get(key)
        if found is None:
            found = self.memo[key] = tuple(filter(take, self.keep))
        return found


def _walk_key(root: Path, path: Path) -> tuple[tuple[int, str], ...]:
    """The walk's order: in each folder its files by name, then its subfolders
    by name, depth first (``file_scanner._walk_tree``)."""
    *folders, name = path.relative_to(root).parts
    return (*((1, folder) for folder in folders), (0, name))


_ONLY: ContextVar[_Only | None] = ContextVar("vulture_scan_only", default=None)


@contextmanager
def scan_only(root: str | Path, files: Iterable[str | Path]) -> Iterator[None]:
    """Inside the block, the five hooked ``file_scanner`` wrappers of ``root``
    list from ``files`` (in walk order) and never walk. Every file must be
    under ``root``, and one the walk reaches (a changed-files selection)."""
    token = _ONLY.set(_Only(Path(root), files))
    try:
        yield
    finally:
        _ONLY.reset(token)


def restricted(
    root: str | Path,
    key: Hashable,
    take: Callable[[Path], bool],
    max_files: int | None = None,
) -> tuple[Path, ...] | None:
    """``None`` outside a ``scan_only`` block for ``root``; else the block's
    files that ``take`` accepts, in walk order, cut to ``max_files``. A cut is
    noted, as ``capped`` notes a cut walk."""
    only = _ONLY.get()
    if only is None or only.root != Path(root):
        return None
    return _cut(root, take, only.taken(key, take), max_files)


def _cut(
    root: str | Path, take: Callable[[Path], bool], listing: tuple[Path, ...], max_files: int | None
) -> tuple[Path, ...]:
    """``listing`` cut to ``max_files`` (``None``: no cap); a cut is noted."""
    if max_files is None or len(listing) <= max_files:
        return listing
    kept = listing[:max_files]
    note_truncated(root, take, kept)
    return kept


def capped(
    root: str | Path,
    take: Callable[[Path], bool],
    max_files: int,
    listing: tuple[Path, ...],
) -> tuple[Path, ...]:
    """``listing`` as given; a listing that reached ``max_files`` (the walk's
    own cut rule) is noted as cut."""
    if len(listing) >= max_files:
        note_truncated(root, take, listing)
    return listing


# The truncation record: (root, the listing's per-file test, the paths it kept),
# one entry per note. _KEPT holds the path set of each listing noted, by
# identity, so a cached listing noted on every call builds its set once (the
# listing is held too, so its id cannot be reused while it is here).
_RECORD: list[tuple[Path, Callable[[Path], bool], frozenset[Path]]] = []
_KEPT: dict[int, tuple[tuple[Path, ...], frozenset[Path]]] = {}


def note_truncated(root: str | Path, take: Callable[[Path], bool], kept: Iterable[Path]) -> None:
    """Record one cut listing of ``root``: its per-file test and the paths it kept."""
    _RECORD.append((Path(root), take, _path_set(tuple(kept))))


def _path_set(listing: tuple[Path, ...]) -> frozenset[Path]:
    held = _KEPT.get(id(listing))
    if held is None or held[0] is not listing:
        held = _KEPT[id(listing)] = (listing, frozenset(listing))
    return held[1]


def truncation_mark() -> int:
    """The length of the truncation record now."""
    return len(_RECORD)


def truncated_since(root: str | Path, mark: int) -> Callable[[Path], bool]:
    """True for a path that a cut of ``root`` noted after ``mark`` takes and did not keep."""
    base = Path(root)
    cuts = tuple((take, kept) for noted, take, kept in _RECORD[mark:] if noted == base)
    return partial(_cut_off, cuts)


def _cut_off(cuts: tuple[tuple[Callable[[Path], bool], frozenset[Path]], ...], path: Path) -> bool:
    return any(take(path) and path not in kept for take, kept in cuts)


def _clear_record() -> None:
    _RECORD.clear()
    _KEPT.clear()


on_clear(_clear_record)
