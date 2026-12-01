"""A callee whose resolution can matter keeps its row once the scope pass skips the rest (0106.1).

Business contract
-----------------
Feature 0106.1 resolves a bare callee NAME through the scope table only where the answer can change
the site's key, bind a partial application or make a local call, so fewer function scopes run. It
moves no row: every unit below is a pin, green at the base and after the gate. A pin that breaks
means a callee whose resolution matters was skipped.

* An aliased import keeps its symbol: ``from subprocess import run as launch`` and
  ``const { exec: launch } = require("child_process")`` / ``import { exec as launch }`` are the
  process API ``run`` / ``exec`` at ``launch(...)``. Fed by a request, the call is a CWE-78 row;
  fed by a literal, none.
* A partial application keeps its bound head: ``functools.partial(subprocess.run, shell=True)``
  and ``util.promisify(exec)`` bound to ``launch`` run a process. Request data is a CWE-78 row,
  a literal none.
* A same-file function that holds the sink is a local call, whatever its name: Go ``readNamed``,
  Java ``pickNamed``, PHP ``show`` forward their argument to a file read. A request reaching the
  call is a CWE-22 row at the read inside the helper; a literal is none.

Fixture layout (``fixtures/shaping_gate``): one unit per directory, one site each, under ``pos/``
(a row at the marker) or ``neg/`` (none); the unit's name prefix selects the rule (``RULES``). The
skills skip test paths, so every unit is scanned on its own from one neutral copy, and twice: the
second replay must be byte-equal (R16). No fixture holds a held-out identifier.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cwe_agent.skills.injection_check import check_injection
from cwe_agent.skills.input_validation_check import check_input_validation
from shared.ast.roles import glue
from tests.e2e._0101_markers import (
    Site,
    assert_population,
    held_out_tokens,
    neutral_copy,
    parse_tree,
)
from tests.unit.test_0102_held_out import held_out_keys

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "shaping_gate"
KINDS = ("pos", "neg")
SITES: list[Site] = parse_tree(FIXTURES)

# unit-name prefix -> (skill, the check id a site of that unit is asserted for)
RULES = {
    "sg_cmd_": (check_injection, "cwe.injection.command"),
    "sg_path_": (check_input_validation, "cwe.input_validation.path_traversal"),
}

Row = dict[str, Any]
Scanned = tuple[Path, dict[str, list[Row]]]


def _unit(site: Site) -> str:
    """``<kind>/<unit>`` of a site."""
    return "/".join(site.rel.split("/")[:2])


def _rule(unit_name: str) -> tuple[Callable[[str], dict], str]:
    return next(rule for prefix, rule in RULES.items() if unit_name.startswith(prefix))


def _units(root: Path) -> list[Path]:
    """Every unit directory under ``root``, ``neg/`` and ``pos/`` alike."""
    return sorted(p for kind in KINDS for p in (root / kind).iterdir() if p.is_dir())


def _scan_all(root: Path) -> dict[str, list[Row]]:
    """Every unit's rows, keyed ``<kind>/<unit>``, each unit scanned on its own by its skill."""
    return {u.relative_to(root).as_posix(): _rule(u.name)[0](str(u))["findings"]
            for u in _units(root)}


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> Scanned:
    """Every unit's rows from one neutral copy."""
    root = neutral_copy(FIXTURES, tmp_path_factory.mktemp("shaping0106"))
    return root, _scan_all(root)


def _on_site(row: Row, root: Path, site: Site) -> bool:
    """The row is the site's rule's, on the site's file and line."""
    return (row.get("check_id") == _rule(_unit(site).split("/")[1])[1]
            and int(row.get("line_start") or 0) == site.line
            and Path(row["file_path"]).relative_to(root).as_posix() == site.rel)


def _fixture_units() -> list[str]:
    return sorted(f"{kind}/{p.name}" for kind in KINDS
                  for p in (FIXTURES / kind).iterdir() if p.is_dir())


def _fixture_files() -> list[Path]:
    return sorted(filter(Path.is_file, FIXTURES.rglob("*")))


def _expected(site: Site) -> str:
    return "finding" if site.rel.startswith("pos/") else "clean"


def _rel(path: Path) -> str:
    return path.relative_to(FIXTURES).as_posix()


def test_population() -> None:
    """Every unit has a rule and exactly one site; pos sites expect a row, neg ones none."""
    units = _fixture_units()
    assert sorted(map(_unit, SITES)) == units
    assert all(_rule(u.split("/")[1]) for u in units)
    assert [s.verdict for s in SITES] == list(map(_expected, SITES))


def test_every_site_names_its_rules_check() -> None:
    """A marker is scoped to the check id of its unit's prefix, so a mis-scoped one cannot pass."""
    assert [s for s in SITES if s.check != _rule(_unit(s).split("/")[1])[1]] == []


def test_rows_are_emitted(scanned: Scanned) -> None:
    """The scan reports something, so a clean verdict cannot pass vacuously."""
    rows = [row for unit_rows in scanned[1].values() for row in unit_rows]
    assert_population(SITES, rows, min_finding=8, min_clean=7, min_emitted=8)


@pytest.mark.parametrize("site", SITES, ids=lambda s: f"{_unit(s)}:{s.line}")
def test_site_verdict(scanned: Scanned, site: Site) -> None:
    """The site's verdict: a row of its rule on its line (pos), none there (neg)."""
    root, by_unit = scanned
    reported = any(_on_site(row, root, site) for row in by_unit[_unit(site)])
    expected = site.verdict == "finding"
    assert reported == expected, f"{site.rel}:{site.line} expected {site.verdict}"


def test_second_replay_is_byte_identical(scanned: Scanned) -> None:
    """R16: the same copy scanned again gives the same rows, byte for byte."""
    root, first = scanned
    again = _scan_all(root)
    assert json.dumps(again, sort_keys=True, default=str) == json.dumps(
        first, sort_keys=True, default=str)


@pytest.mark.parametrize("path", _fixture_files(), ids=_rel)
def test_fixture_holds_only_its_declared_held_out_identifiers(path: Path) -> None:
    """The 0102 token rule: a fixture holds exactly the held-out identifiers it declares."""
    declared = {glue(token) for token in held_out_tokens(path)}
    assert held_out_keys(path) == declared
