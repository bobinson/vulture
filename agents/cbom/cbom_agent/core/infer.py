"""Facts read from other lines: a curve, and a key's use (design §5.5, dogfood #8, D34).

One mechanism for two slots. An item that lacks a slot's fact takes it from the items that
show that fact for the same family:

- **curve**: a curveless use of a curve-taking family (ECDSA, ECDH, EdDSA) takes the curve;
- **use**: an item that only makes or loads a key (`use_seen=False`: key generation and
  parsing rows, key files, PEM keys) takes the function (and primitive) of the uses seen.

The first place that saw the fact decides: the item's own file, then, for the use of a key
file, the source files whose string literals name it (`Inventory.key_refs`), then the file's
directory (its parent only). There the fact is taken only when every value seen is one and the
same; mixed values keep the item as it is (for a key, the safe default of §5.5: key
establishment). Only facts seen on a code or config line count, so an inferred fact is never
evidence for another item. The items of `file_evidence` rows (0111) form their own directory
evidence: such an item gives a fact to, and takes one from, only other `file_evidence` items
of its directory. So a new row changes no older item in another file, and an older row's
fact (a JWT `"ES256"` label) never decides a new row's curve (a key file a source file names
takes a use only of its own family, and every `file_evidence` row is ECDSA while an EC key
file is ECDH until a use is inferred). The file level is shared by both.

A call outranks a label (D34, round 3b): for a key's use, the evidence is ranked in two tiers,
calls (a sign / verify / encrypt call, a JWT library constant) and labels (`use_label`: a bare
quoted algorithm name on a line that calls nothing). The places are walked for calls first;
labels count only when no place in reach saw a call. The curve slot has one tier: a label
still gives a curve. For a use taken from a file that names a key file (`REF`), the first
literal naming the key in that file is recorded too (`Inference.named`).

The inference happens after `analyze()`: the inventory keeps what was seen on each line, and
the caller records an inferred fact (`FILE` / `REF` / `DIR`) so it is never presented as seen
on the line. A use is recorded only when it changes the item. Two passes over the items, dict
lookups only: O(items), and the result does not depend on item order.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace

from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import UNKNOWN

CURVE_TAKING = frozenset({"ecdsa", "ecdh", "eddsa"})
LINE_SOURCES = frozenset({"code", "config"})
FILE = "inferred_file"
REF = "inferred_ref"
DIR = "inferred_dir"

CALL, LABEL = 0, 1
TIERS = (CALL, LABEL)

Place = tuple[str, int]
Refs = Mapping[str, tuple[Place, ...]]
SeenKey = tuple[int, str, str] | tuple[int, str, str, bool]  # (tier, family, file) or
# (tier, family, dir, file_evidence)
Seen = dict[SeenKey, dict[str, CryptoItem]]  # -> value -> first item


@dataclass(frozen=True, slots=True)
class Inference:
    """How an item's fact was found (`FILE` / `REF` / `DIR`), the place that showed it and,
    for `REF`, the first place in that file that names the key file."""

    how: str
    place: Place
    named: Place | None = None


@dataclass(frozen=True, slots=True)
class Inferred:
    """The facts one item took from elsewhere: its curve, its use, or neither."""

    curve: Inference | None = None
    use: Inference | None = None


@dataclass(frozen=True, slots=True)
class _Slot:
    """One fact: the value an item shows for it (None when not shown), whether an item lacks
    it, how an item takes it from the item that shows it, whether a key file may take it
    from a file that names the key, and the tier of an item's evidence (`CALL` / `LABEL`)."""

    shown: Callable[[CryptoItem], str | None]
    lacks: Callable[[CryptoItem], bool]
    take: Callable[[CryptoItem, CryptoItem], CryptoItem]
    by_ref: bool
    tier: Callable[[CryptoItem], int]


def _on_line(item: CryptoItem) -> bool:
    return item.source_kind in LINE_SOURCES


def _takes_curve(item: CryptoItem) -> bool:
    return item.family in CURVE_TAKING and _on_line(item)


def _curve_shown(item: CryptoItem) -> str | None:
    return item.parameter if _takes_curve(item) else None


def _curve_lacking(item: CryptoItem) -> bool:
    return _takes_curve(item) and not item.parameter


def _use_shown(item: CryptoItem) -> str | None:
    return item.function if item.use_seen and _on_line(item) and item.family != UNKNOWN else None


def _use_lacking(item: CryptoItem) -> bool:
    return not item.use_seen and item.family != UNKNOWN


def _take_curve(item: CryptoItem, shown: CryptoItem) -> CryptoItem:
    return replace(item, parameter=shown.parameter)


def _take_use(item: CryptoItem, shown: CryptoItem) -> CryptoItem:
    """The use's function and primitive; the item as it is when the function is its own."""
    if shown.function == item.function:
        return item
    return replace(item, function=shown.function, primitive=shown.primitive)


def _one_tier(_item: CryptoItem) -> int:
    return CALL


def _use_tier(item: CryptoItem) -> int:
    return LABEL if item.use_label else CALL


CURVE = _Slot(_curve_shown, _curve_lacking, _take_curve, by_ref=False, tier=_one_tier)
USE = _Slot(_use_shown, _use_lacking, _take_use, by_ref=True, tier=_use_tier)
SLOTS = (CURVE, USE)


def _order(item: CryptoItem) -> Place:
    return item.path, item.line


def _note(seen: Seen, key: SeenKey, value: str, item: CryptoItem) -> None:
    """Keep the first item (by place) that showed `value` under `key`."""
    values = seen.setdefault(key, {})
    known = values.get(value)
    values[value] = item if known is None else min(known, item, key=_order)


@dataclass(frozen=True, slots=True)
class _Evidence:
    """What one slot's items showed, by (tier, family, file) and by (tier, family, directory);
    the directory key also holds the item's `file_evidence` flag, so those items and older
    ones never meet there."""

    by_file: Seen
    by_dir: Seen

    @classmethod
    def of(cls, items: Iterable[CryptoItem], slot: _Slot) -> _Evidence:
        evidence = cls({}, {})
        for item in items:
            value = slot.shown(item)
            if value:
                evidence._add(slot.tier(item), item, value)
        return evidence

    def _add(self, tier: int, item: CryptoItem, value: str) -> None:
        """Note one item's value for its own file and for its directory (`_dir_key`)."""
        _note(self.by_file, (tier, item.family, item.path), value, item)
        _note(self.by_dir, _dir_key(tier, item), value, item)

    def referring(self, tier: int, family: str, places: Iterable[Place]) -> dict[str, CryptoItem]:
        """What the files that name a key showed for the family, merged."""
        merged: Seen = {}
        for path in sorted({path for path, _ in places}):
            for value, item in self.by_file.get((tier, family, path), {}).items():
                _note(merged, (tier, family, ""), value, item)
        return merged.get((tier, family, ""), {})


def _dir_key(tier: int, item: CryptoItem) -> SeenKey:
    """The directory an item gives to and takes from, kept apart by its `file_evidence` flag."""
    return tier, item.family, posixpath.dirname(item.path), item.file_evidence


Level = tuple[str, Mapping[str, CryptoItem] | None]


def _levels(item: CryptoItem, evidence: _Evidence, refs: Refs, tier: int) -> Iterator[Level]:
    """The places that may decide, in order: the file, the files naming it, the directory."""
    yield FILE, evidence.by_file.get((tier, item.family, item.path))
    yield REF, evidence.referring(tier, item.family, refs.get(item.path, ()))
    yield DIR, evidence.by_dir.get(_dir_key(tier, item))


def _first(levels: Iterable[Level]) -> tuple[str, Mapping[str, CryptoItem]] | None:
    """The first level that saw anything, with what it saw."""
    return next(((how, values) for how, values in levels if values), None)


def _decided(item: CryptoItem, evidence: _Evidence, refs: Refs) -> tuple[str, CryptoItem] | None:
    """Calls first, then labels: the first level that saw anything of the first tier seen
    decides, with its only value's item; mixed values decide nothing (no fall through)."""
    seen = next((found for tier in TIERS
                 if (found := _first(_levels(item, evidence, refs, tier)))), None)
    if seen is None or len(seen[1]) != 1:
        return None
    how, values = seen
    return how, next(iter(values.values()))


def _found(item: CryptoItem, slot: _Slot, evidence: _Evidence,
           refs: Refs) -> tuple[str, CryptoItem] | None:
    """How, and from which item, an item that lacks the slot's fact can take it."""
    if not slot.lacks(item):
        return None
    return _decided(item, evidence, refs if slot.by_ref else {})


def _named(item: CryptoItem, how: str, shown: CryptoItem, refs: Refs) -> Place | None:
    """For a use taken from a file naming a key file, the first literal there naming it."""
    if how != REF:
        return None
    return next(place for place in refs[item.path] if place[0] == shown.path)


def _slot(item: CryptoItem, slot: _Slot, evidence: _Evidence,
          refs: Refs) -> tuple[CryptoItem, Inference | None]:
    """The item with the slot's fact taken from elsewhere, and how; unchanged when it lacks
    nothing, nothing decides, or the fact is the one it had."""
    found = _found(item, slot, evidence, refs)
    if found is None:
        return item, None
    how, shown = found
    taken = slot.take(item, shown)
    if taken == item:
        return item, None
    return taken, Inference(how, _order(shown), _named(item, how, shown, refs))


def infer(items: Iterable[CryptoItem], refs: Refs | None = None,
          ) -> Iterator[tuple[CryptoItem, Inferred]]:
    """Every item, with its curve and its use filled in where they can be inferred, and how.
    `refs`: key file -> the places of the literals that name it (`Inventory.key_refs`)."""
    found = list(items)
    evidence = [(slot, _Evidence.of(found, slot)) for slot in SLOTS]
    for item in found:
        yield _inferred(item, evidence, refs or {})


def _inferred(item: CryptoItem, evidence: list[tuple[_Slot, _Evidence]],
              refs: Refs) -> tuple[CryptoItem, Inferred]:
    sources = []
    for slot, seen in evidence:
        item, how = _slot(item, slot, seen, refs)
        sources.append(how)
    return item, Inferred(*sources)
