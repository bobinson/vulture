"""Feature 0106.1 (LLD §5.3): the shaping set stays a superset, on every tree.

The gate skips a bare callee NAME whose text is no sink key and is not in ``shaping_names(model)``.
It is sound only while every name that resolution could act on is in that set (LLD §4.3,
conservation): a ``function`` Def with a FUNCTION value, an import whose symbol differs from its
name, a Def whose value binds a sink (§8.4). Three properties:

(1) superset: over the corpus fixtures, the golden inputs (the syntax-error and hostile ones
    included), a seeded generated slice and the repo's own ``agents/`` files, every such Def of
    the full ``ScopeTable.build`` has its (undotted) name in ``shaping_names(model)`` or passing
    ``Calls._sink_key`` glued. A file the worker refuses has no model and is not read;
(2) hypothesis: over ``test_0102_property``'s program strategy, gated == ungated;
(3) regression rows: the holder forms a real tree seldom holds (an AUG, a LOOP, a ``with``, a
    reference write) are in the set. Rows (a)-(d) of LLD §4.2 each obliged by (1); the first two
    are LLD §5.3's own, the others pin the forms no tree file exercises.

Each reads ``shaping_names``, the union of every ``_SHAPING_ROWS`` row: a later feature's row
joins it and that row's own obligation is pinned in that feature's own property module (B21).

RED until the gate lands: each test imports ``shaping_names`` first, which does not exist at the
base (an ``ImportError`` in the body).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NamedTuple

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from shared.ast import FileModel
from tests.perf import gen_tree
from tests.unit.ast._analysis import profile_of
from tests.unit.ast._shaping_support import (
    AGENTS,
    CORPUS_FIXTURES,
    answer,
    both,
    model_of_text,
    model_or_none,
    needed_names,
    profiled_files,
    uncovered,
)
from tests.unit.ast._support import parse_model
from tests.unit.ast.test_0102_golden import CASES, model_for
from tests.unit.ast.test_0102_property import _PROPERTY, _programs, _vocabulary

pytestmark = pytest.mark.usefixtures("real_pool")


# ── (1) the superset, one id per tree ────────────────────────────────────────


type Tree = list[tuple[str, FileModel]]  # (label, model) of each file that has a model


def _files_of(paths: Iterable[Path]) -> Tree:
    found = ((str(path), model_or_none(path)) for path in paths)
    return [(label, model) for label, model in found if model is not None]


def _corpus_tree(_tmp: Path) -> Tree:
    return _files_of(profiled_files(CORPUS_FIXTURES))


def _golden_inputs(tmp: Path) -> Tree:
    return [
        (case.case_id, model_for(case.name, case.source, tmp / case.language)) for case in CASES
    ]


def _generated_slice(tmp: Path) -> Tree:
    """A 50-file seeded slice of ``gen_tree.generate``: the file count scaled down from
    ``FILES`` and the total bytes scaled with it, so the mean file size is the full tree's."""
    files = 50
    tree = gen_tree.generate(tmp, files=files, total=gen_tree.TREE_BYTES * files // gen_tree.FILES)
    return _files_of(tree.paths)


def _repo_agents(_tmp: Path) -> Tree:
    """The files ``CONSERVE dump`` selects under ``agents/`` (``scan_code_files`` filtered by
    ``profile_for``; virtualenvs are skipped by the scanner)."""
    return _files_of(profiled_files(AGENTS))


TREES: dict[str, tuple[Callable[[Path], Tree], int]] = {
    "corpus_fixtures": (_corpus_tree, 600),
    "golden_inputs": (_golden_inputs, 25),
    "generated_slice": (_generated_slice, 50),
    "repo_agents": (_repo_agents, 500),
}


def _uncovered_in(tree: Tree) -> dict[str, list[tuple[str, str, int]]]:
    """Each file's uncovered Defs (``shaping_names`` read per file), the files with none left
    out."""
    from shared.ast._calls import shaping_names

    found = {label: uncovered(m, shaping_names(m)) for label, m in tree}
    return {label: entries for label, entries in found.items() if entries}


@pytest.mark.parametrize("tree", TREES)
def test_every_binding_a_callee_can_resolve_to_is_in_the_shaping_set(
    tree: str, tmp_path: Path
) -> None:
    """(1): a ``function`` Def with a FUNCTION value, a Def whose symbol differs from its name
    and a Def whose value binds a sink each have their name in ``shaping_names(model)``, or
    their glued name is a sink key or an R-N prefix (``Calls._sink_key``)."""
    build, floor = TREES[tree]
    models = build(tmp_path)
    assert len(models) >= floor, f"{tree}: {len(models)} files with a model, floor {floor}"
    assert any(needed_names(m) for _, m in models), f"{tree}: nothing to cover"
    assert _uncovered_in(models) == {}


# ── (2) hypothesis: gated == ungated on generated programs ───────────────────


def _model_of_program(lang: str, text: str) -> FileModel | None:
    """The program's model, None where the worker falls back (a ``_NOISE`` fragment can break
    the parse): the property reads the programs that have one, and ``assume`` keeps a
    run that reads none from passing."""
    return model_of_text(profile_of(lang).language, text)


@_PROPERTY
@given(data=st.data())
def test_gated_equals_ungated_over_generated_programs(data: st.DataObject) -> None:
    """(2): the candidates and tallies of every generated program are the same with the gate
    and with today's reading (LLD §5.2's seam)."""
    from shared.ast._calls import shaping_names  # noqa: F401

    program = data.draw(_programs(_vocabulary()))
    model = _model_of_program(program.lang, program.text)
    assume(model is not None)  # a run that filters most programs fails the health check
    gated, todays = both(model)  # type: ignore[arg-type]
    assert answer(gated) == answer(todays)


# ── (3) regression rows: the name is in the set ──────────────────────────────


class Holder(NamedTuple):
    language: str
    source: str
    name: str
    need: str  # the Def's reason (``_shaping_support.need_of``)


# LLD §5.3 (3): an AUG row, ``startIndex += len(start)`` (``start`` is a sink key, so the aug
# Def's value binds a sink), in Go and its Python twin; a LOOP row in Python and JavaScript.
# Beyond them: a ``with`` value (row (c)) and the reference writes of row (d), Go and Rust:
# no tree file holds them, so (1) alone would not notice a missing row.
HOLDERS: dict[str, Holder] = {
    "aug_go": Holder("go", '''\
package svc

func scan(s string, start string) int {
	startIndex := 0
	startIndex += len(start)
	return startIndex
}
''', "startIndex", "sink"),
    "aug_py": Holder("python", '''\
def scan(s, start):
    start_index = 0
    start_index += len(start)
    return start_index
''', "start_index", "sink"),
    "loop_py": Holder("python", '''\
def run_all(items):
    for launch in wrap(subprocess.run):
        launch(items)
''', "launch", "sink"),
    "loop_js": Holder("javascript", '''\
function runAll(items) {
  for (const launch of wrap(exec)) { launch(items); }
}
''', "launch", "sink"),
    "with_py": Holder("python", '''\
def run_all(items):
    with wrap(subprocess.run) as launch:
        launch(items)
''', "launch", "sink"),
    "ref_write_go": Holder("go", '''\
package svc

func load(start []byte) {
	var out string
	json.Unmarshal(start, &out)
}
''', "out", "sink"),
    "ref_write_rust": Holder("rust", '''\
fn load(start: &str) {
    let mut out = String::new();
    reader.read(start, &mut out);
}
''', "out", "sink"),
}


@pytest.mark.parametrize("holder", HOLDERS.values(), ids=list(HOLDERS))
def test_a_holder_form_names_its_target_in_the_shaping_set(holder: Holder) -> None:
    """(3): the premise first, measured at the base (the scope table binds ``name`` to a value
    that binds a sink), then the obligation: ``name`` is in ``shaping_names``."""
    from shared.ast._calls import shaping_names

    model = parse_model(holder.source, holder.language)
    premise = {(need, name) for need, name, _ in needed_names(model)}
    assert (holder.need, holder.name) in premise, premise
    assert holder.name in shaping_names(model)
