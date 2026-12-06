"""0110 §5.8 — owners from CODEOWNERS, through ``analyze()`` (F11).

Covers: ``CODEOWNERS_LOCATIONS`` and GitHub's search order (the first location
found wins, read through ``present``, so an ignored location does not count);
CODEOWNERS is read from the real root even when it is not among the files
handed to ``analyze`` (§5.14); last matching pattern wins; several owners per
line; comments and blank lines; a line that fails to compile is skipped and
counted while the other owners are kept (F11); no CODEOWNERS means no owner and
no error.

``Inventory.owners`` is read through ``_owners_for``: a mapping keyed by the
repo-relative path (or a callable taking it). The design does not fix its shape.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from cbom_agent.core.analyze import analyze
from shared.tools.codeowners import CODEOWNERS_LOCATIONS
from shared.tools.file_scanner import tree_files

RSA_LINE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def _config() -> Any:
    """Default ``CbomConfig`` (the plan names the type, not its module)."""
    from cbom_agent.core import model

    cls = getattr(model, "CbomConfig", None) or getattr(sys.modules[analyze.__module__], "CbomConfig")
    return cls()


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _is_codeowners(path: Path) -> bool:
    return path.name == "CODEOWNERS"


def _scan(root: Path, *, with_codeowners_in_files: bool = False) -> Any:
    files = [p for p in sorted(tree_files(root))
             if with_codeowners_in_files or not _is_codeowners(p)]
    return analyze(files, root, _config())


def _rel(item: Any, root: Path) -> str:
    path = Path(str(item.path))
    if path.is_absolute():
        path = path.relative_to(root)
    return path.as_posix()


def _owner_set(value: Any) -> set[str]:
    """Owners as a set, whether held as a sequence or one space-separated string."""
    if value is None:
        return set()
    if isinstance(value, str):
        return set(value.split())
    return {str(owner) for owner in value}


def _owners_for(inv: Any, root: Path, rel: str) -> set[str]:
    owners = inv.owners
    if callable(owners) and not isinstance(owners, Mapping):
        return _owner_set(owners(rel))
    assert isinstance(owners, Mapping), f"Inventory.owners has no per-path lookup: {owners!r}"
    for key in (rel, Path(rel), PurePosixPath(rel), str(root / rel), root / rel):
        if key in owners:
            return _owner_set(owners[key])
    return set()


def _assert_inventoried(inv: Any, root: Path, *rels: str) -> None:
    found = {_rel(i, root) for i in inv.items}
    assert set(rels) <= found, found


def _codeowners_entries(inv: Any) -> list[Any]:
    return [e for e in inv.not_scanned if "CODEOWNERS" in repr(e)]


# --------------------------------------------------------------------------


def test_locations_are_githubs_search_order() -> None:
    assert CODEOWNERS_LOCATIONS == (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")


def test_directory_rule_gives_the_owner(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS", "/payments/ @payments-team\n")
    _write(root, "payments/sign.py", RSA_LINE)
    _write(root, "billing/charge.py", RSA_LINE)
    inv = _scan(root)
    _assert_inventoried(inv, root, "payments/sign.py", "billing/charge.py")
    assert _owners_for(inv, root, "payments/sign.py") == {"@payments-team"}
    assert _owners_for(inv, root, "billing/charge.py") == set()
    assert not _codeowners_entries(inv)


def test_codeowners_in_the_file_list_changes_nothing(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS", "/payments/ @payments-team\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root, with_codeowners_in_files=True)
    assert _owners_for(inv, root, "payments/sign.py") == {"@payments-team"}


def test_codeowners_is_read_from_the_root_not_from_the_file_list(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, ".github/CODEOWNERS", "*.py @py-team\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = analyze([root / "payments/sign.py"], root, _config())
    _assert_inventoried(inv, root, "payments/sign.py")
    assert _owners_for(inv, root, "payments/sign.py") == {"@py-team"}


def test_several_owners_on_one_line(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS", "/payments/ @org/payments @alice user@example.com\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root)
    assert _owners_for(inv, root, "payments/sign.py") == {
        "@org/payments", "@alice", "user@example.com"}


@pytest.mark.parametrize(
    ("text", "payments", "billing"),
    [
        ("*.py @py-team\n/payments/ @payments-team\n", {"@payments-team"}, {"@py-team"}),
        ("/payments/ @payments-team\n*.py @py-team\n", {"@py-team"}, {"@py-team"}),
        ("* @everyone\n/billing/ @billing-team\n", {"@everyone"}, {"@billing-team"}),
    ],
    ids=["specific-last", "general-last", "catch-all-first"],
)
def test_last_matching_pattern_wins(
    neutral_dir: Path, text: str, payments: set[str], billing: set[str],
) -> None:
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS", text)
    _write(root, "payments/sign.py", RSA_LINE)
    _write(root, "billing/charge.py", RSA_LINE)
    inv = _scan(root)
    assert _owners_for(inv, root, "payments/sign.py") == payments
    assert _owners_for(inv, root, "billing/charge.py") == billing


SEARCH_ORDER = [
    ({".github/CODEOWNERS": "@from-github", "CODEOWNERS": "@from-root",
      "docs/CODEOWNERS": "@from-docs"}, "@from-github"),
    ({".github/CODEOWNERS": "@from-github", "docs/CODEOWNERS": "@from-docs"}, "@from-github"),
    ({"CODEOWNERS": "@from-root", "docs/CODEOWNERS": "@from-docs"}, "@from-root"),
    ({"docs/CODEOWNERS": "@from-docs"}, "@from-docs"),
]


@pytest.mark.parametrize(
    ("present", "winner"), SEARCH_ORDER, ids=["all-three", "github-docs", "root-docs", "docs"],
)
def test_first_location_found_wins(
    neutral_dir: Path, present: dict[str, str], winner: str,
) -> None:
    root = _root(neutral_dir)
    for rel, owner in present.items():
        _write(root, rel, f"*.py {owner}\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root)
    _assert_inventoried(inv, root, "payments/sign.py")
    assert _owners_for(inv, root, "payments/sign.py") == {winner}


def test_ignored_location_is_not_read(neutral_dir: Path) -> None:
    # Read through `present`: a location the walk does not reach does not count.
    root = _root(neutral_dir)
    _write(root, ".vultureignore", ".github/\n")
    _write(root, ".github/CODEOWNERS", "*.py @from-github\n")
    _write(root, "CODEOWNERS", "*.py @from-root\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root)
    assert _owners_for(inv, root, "payments/sign.py") == {"@from-root"}


def test_comments_and_blank_lines_are_not_bad_lines(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS",
           "# Owners of the payment code\n\n   \n/payments/ @payments-team\n")
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root)
    assert _owners_for(inv, root, "payments/sign.py") == {"@payments-team"}
    assert not _codeowners_entries(inv)


def test_bad_lines_are_skipped_and_counted(neutral_dir: Path) -> None:
    """F11. Both patterns fail to compile with pathspec (reversed character
    ranges); every other rule is kept."""
    root = _root(neutral_dir)
    _write(root, "CODEOWNERS",
           "# owners\n"
           "docs/[9-0]/ @bad-one\n"
           "/payments/ @payments-team\n"
           "[z-a] @bad-two\n"
           "\n"
           "/billing/ @billing-team\n")
    _write(root, "payments/sign.py", RSA_LINE)
    _write(root, "billing/charge.py", RSA_LINE)
    inv = _scan(root)
    _assert_inventoried(inv, root, "payments/sign.py", "billing/charge.py")
    assert _owners_for(inv, root, "payments/sign.py") == {"@payments-team"}
    assert _owners_for(inv, root, "billing/charge.py") == {"@billing-team"}
    assert "@bad-one" not in repr(inv.owners) and "@bad-two" not in repr(inv.owners)
    entries = _codeowners_entries(inv)
    assert entries, "a bad CODEOWNERS line must be recorded in not_scanned"
    counted = len(entries) == 2 or any(
        re.search(r"(?<!\d)2(?!\d)", repr(e)) for e in entries)
    assert counted, entries


def test_no_codeowners_means_no_owner_and_no_error(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "payments/sign.py", RSA_LINE)
    inv = _scan(root)
    _assert_inventoried(inv, root, "payments/sign.py")
    assert _owners_for(inv, root, "payments/sign.py") == set()
    assert not _codeowners_entries(inv)
    assert inv.complete is True
