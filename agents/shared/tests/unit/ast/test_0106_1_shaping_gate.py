"""Feature 0106.1 (LLD §4.1, §5.2): the shaping callee gate answers what the base answers.

``Calls`` resolves a bare callee NAME through the scope table only where the resolution can
change the site's key (an import's symbol, R-H), bind a partial application (§8.4) or make a
local call (R-G). Every other bare callee keeps today's answer, so fewer function scopes run
and no candidate, tally or row moves.

Every row below reads one program twice from fresh passes (``_shaping_support.both``): with the
gate, and with LLD §5.2's seam (``Calls._shapes`` answering ``not self._unbindable(node)``,
today's reading), and asserts that the two answers are equal and that the gated one is the
expected one. Each expectation was measured on the program alone at the base. Every
local-def row also asserts its helper name is no sink key, so row (a) alone resolves it (``load``
is a path sink key, ``roles/sinks.py``: row (q)).

RED until the gate lands: each test reads the names the feature adds (``gate_api``, the seam)
before anything else, and they do not exist at the base, so each fails with the ``ImportError``
or ``AttributeError`` of the one that is missing.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from typing import Any, NamedTuple

import pytest

from shared.ast import FileModel, limits
from shared.ast._calls import Calls
from shared.ast._nodes import named
from shared.ast.kinds import Kind
from shared.ast.roles import glue
from tests.unit.ast._analysis import (
    call_at,
    fixture_model,
    newline_row,
    nodes_of,
)
from tests.unit.ast._shaping_support import (
    CORPUS_FIXTURES,
    View,
    answer,
    both,
    derive,
    empty_shaping_set,
    flows_at,
    gate_api,
    model_or_none,
    origins_at,
    profiled_files,
)
from tests.unit.ast._support import STRUCTURE_FIXTURES, TSX_GRAMMAR, parse_model

pytestmark = pytest.mark.usefixtures("real_pool")

type Check = Callable[[View, View, str], None]  # (gated, today's, program text)


class Row(NamedTuple):
    language: str
    source: str
    check: Check
    grammar: str | None = None
    helper: str = ""  # a local-def row's helper name: asserted no sink key
    setup: Callable[[], AbstractContextManager[Any]] = nullcontext


# ── the programs (LLD §5.2; generic names, written for this feature) ─────────

_PY_LOCAL_DEF = '''\
def pick_named(p):
    return open(p)

pick_named(request.args["f"])
'''

_JS_LOCAL_FUNCTION = '''\
function pickNamed(p) { return fs.readFileSync(p) }
pickNamed(req.query.f)
'''

_GO_LOCAL_FUNC = '''\
package svc

import "os"

func pickNamed(p string) { os.ReadFile(p) }

func handle(r *http.Request) {
	pickNamed(r.FormValue("f"))
}
'''

_PHP_FUNCTION = '''\
<?php
function show($n) { readfile($n); }
show($_GET["f"]);
'''

_RUST_FN = '''\
use std::fs;

fn pick_named(p: &str) -> String { fs::read_to_string(p).unwrap() }

fn handler(req: Request) {
    pick_named(req.query("f"));
}
'''

_C_FUNCTION = '''\
#include <stdio.h>

void pick_named(const char *p) { fopen(p, "r"); }

int main(int argc, char **argv) {
    pick_named(argv[1]);
    return 0;
}
'''

_JS_ASSIGNED_ARROW = '''\
const pickNamed = (p) => fs.readFileSync(p);
pickNamed(req.query.f);
'''

_PY_LAMBDA = '''\
pick_named = lambda p: open(p)
pick_named(request.args["f"])
'''

_GO_FUNC_LITERAL = '''\
package svc

import "os"

func handle(r *http.Request) {
	pickNamed := func(p string) { os.ReadFile(p) }
	pickNamed(r.FormValue("f"))
}
'''

_PY_IMPORT_ALIAS = '''\
from subprocess import call as launch
launch(c, shell=True)
'''

_TS_IMPORT_ALIAS = '''\
import { exec as launch } from "child_process";
launch(c);
'''

_JS_REQUIRE_ALIAS = '''\
const { exec: launch } = require("child_process");
launch(c);
'''

_PY_PARTIAL = '''\
launch = functools.partial(subprocess.run, shell=True)
launch(c)
'''

_JS_PROMISIFY = '''\
const launch = util.promisify(exec);
launch(c);
'''

_PY_SAME_SYMBOL = '''\
from os import system
system(request.args["c"])
'''

_PY_SINK_KEY_CALLEE = '''\
def load(p):
    return open(p)

load(request.args["f"])
'''

# ``print`` is a bindable name (it is bound as a variable in ``serve``) and no sink key, so
# resolving it in ``audit`` would run ``audit``'s scope for nothing; ``serve`` holds the sink.
_PY_UNSHAPED = '''\
def audit(x):
    y = x
    print(y)

def serve():
    print = None
    open(request.args["f"])
'''

_JAVA_THIS_METHOD = '''\
class Svc {
    void load(String f) { new File(f); }

    void handle(HttpServletRequest req) {
        this.load(req.getParameter("f"));
    }
}
'''


# ── expectations: each reads the gated view (and today's where the row compares) ──


def _local_only(head: str) -> Check:
    """R-G: the call of ``head`` is a local call."""

    def check(gated: View, _todays: View, _text: str) -> None:
        assert gated.calls.local(call_at(gated.model, head)) >= 0

    return check


def _local_flow(head: str, sink: str, role: str = "request") -> Check:
    """A local call whose summary context carries ``external:<role>`` to the path sink on the
    line ``sink`` is written on."""

    def check(gated: View, todays: View, text: str) -> None:
        _local_only(head)(gated, todays, text)
        line = newline_row(text, sink)
        assert ("external", role) in origins_at(gated, "path", line)

    return check


def _site_key(head: str, key: str, family: str = "command") -> Check:
    """The call of ``head`` has the glued key ``key`` and is a ``family`` sink on its line."""

    def check(gated: View, _todays: View, text: str) -> None:
        site = call_at(gated.model, head)
        assert gated.calls.key(site) == key
        assert flows_at(gated, family, gated.model.line(site)), f"no {family} flow at {head}"

    return check


def _partial(head: str, key: str, kwargs: tuple[str, ...]) -> Check:
    """§8.4: the call of ``head`` is bound to a sink's partial application: key ``key``, the
    pre-bound keyword arguments ``kwargs`` carried."""

    def check(gated: View, _todays: View, _text: str) -> None:
        site = call_at(gated.model, head)
        assert gated.calls.bound(site) >= 0
        assert gated.calls.key(site) == key
        assert set(kwargs) <= set(gated.calls.kwargs(site))

    return check


def _same_symbol(gated: View, _todays: View, text: str) -> None:
    """An import whose symbol equals its name: the key is the name, a command flow is found,
    and the process evidence of the import's module (``os``) is still read (``_module_words``)."""
    _site_key("system", "system")(gated, gated, text)
    site = call_at(gated.model, "system")
    assert ("external", "request") in origins_at(gated, "command", gated.model.line(site))
    assert "os" in set(gated.calls._module_words(gated.calls._binding(site)))


def _sink_key_callee(gated: View, todays: View, text: str) -> None:
    """Row (q): ``load`` is a sink key, so it is resolved with the shaping set empty."""
    assert Calls._sink_key(glue("load"))
    _local_flow("load", "open(p)")(gated, todays, text)


def _scope_defs(view: View, function: int) -> list[str]:
    return [d.name for d in view.scope.defs if d.scope == function]


def _function_named(model: FileModel, name: str) -> int:
    return next(f for f in nodes_of(model, Kind.FUNCTION) if named(model, f) == name)


def skip_today(todays: View, _text: str) -> None:
    """Today's half of ``sg_skip_unshaped``: resolving ``print`` runs ``audit``'s scope."""
    names = _scope_defs(todays, _function_named(todays.model, "audit"))
    assert "y" in names, f"audit's scope did not run: {names}"


def skip_gated(gated: View, _text: str) -> None:
    """The gated half: ``print`` is no shaping name, so ``audit``'s scope never runs."""
    assert _scope_defs(gated, _function_named(gated.model, "audit")) == []


def _skip_unshaped(gated: View, todays: View, text: str) -> None:
    skip_today(todays, text)
    skip_gated(gated, text)


def _this_method(gated: View, _todays: View, _text: str) -> None:
    """R-F: a method called on ``this`` is local, its receiver a MEMBER, never gated."""
    assert gated.calls.local(call_at(gated.model, "this.load")) >= 0


ROWS: dict[str, Row] = {
    "sg_py_local_def": Row(
        "python", _PY_LOCAL_DEF, _local_flow("pick_named", "open(p)"), helper="pick_named"),
    "sg_js_local_function": Row(
        "javascript", _JS_LOCAL_FUNCTION, _local_flow("pickNamed", "fs.readFileSync(p)"),
        helper="pickNamed"),
    "sg_go_local_func": Row(
        "go", _GO_LOCAL_FUNC, _local_flow("pickNamed", "os.ReadFile(p)"), helper="pickNamed"),
    "sg_php_function": Row(
        "php", _PHP_FUNCTION, _local_flow("show", "readfile($n)"), helper="show"),
    "sg_q_sink_key_callee": Row(
        "python", _PY_SINK_KEY_CALLEE, _sink_key_callee, setup=empty_shaping_set),
    "sg_rust_fn": Row(
        "rust", _RUST_FN, _local_flow("pick_named", "fs::read_to_string(p)"),
        helper="pick_named"),
    "sg_c_function": Row(
        "c", _C_FUNCTION, _local_flow("pick_named", 'fopen(p, "r")', role="argv"),
        helper="pick_named"),
    "sg_js_assigned_arrow": Row(
        "javascript", _JS_ASSIGNED_ARROW, _local_only("pickNamed"), helper="pickNamed"),
    "sg_py_lambda": Row("python", _PY_LAMBDA, _local_only("pick_named"), helper="pick_named"),
    "sg_go_func_literal": Row(
        "go", _GO_FUNC_LITERAL, _local_only("pickNamed"), helper="pickNamed"),
    "sg_py_import_alias": Row(
        "python", _PY_IMPORT_ALIAS, _site_key("launch", "call")),
    "sg_ts_import_alias": Row(
        "typescript", _TS_IMPORT_ALIAS, _site_key("launch", "exec")),
    "sg_ts_import_alias_tsx": Row(
        "typescript", _TS_IMPORT_ALIAS, _site_key("launch", "exec"), grammar=TSX_GRAMMAR[1]),
    "sg_js_require_alias": Row(
        "javascript", _JS_REQUIRE_ALIAS, _site_key("launch", "exec")),
    "sg_py_partial": Row(
        "python", _PY_PARTIAL, _partial("launch", "run", ("shell",))),
    "sg_js_promisify": Row(
        "javascript", _JS_PROMISIFY, _partial("launch", "exec", ())),
    "sg_py_same_symbol": Row("python", _PY_SAME_SYMBOL, _same_symbol),
    "sg_skip_unshaped": Row("python", _PY_UNSHAPED, _skip_unshaped),
    "sg_java_this_method": Row("java", _JAVA_THIS_METHOD, _this_method),
}


@pytest.mark.parametrize("row", ROWS.values(), ids=list(ROWS))
def test_gated_reading_equals_todays_and_is_the_expected_one(row: Row) -> None:
    """LLD §5.2: gated == ungated (candidates and tallies), and the gated reading is the
    row's expected answer; a local-def row's helper is no sink key."""
    gate_api()
    text = row.source
    model = parse_model(text, row.language, row.grammar)
    assert row.helper == "" or not Calls._sink_key(glue(row.helper))
    with row.setup():
        gated = derive(model)
    _, todays = both(model)
    assert answer(gated) == answer(todays)
    row.check(gated, todays, text)


# ── equal on whole files (LLD §5.2, ``sg_equal_fixtures``) ───────────────────


def _unequal(model: FileModel) -> bool:
    gated, todays = both(model)
    return answer(gated) != answer(todays)


def _corpus_models() -> list[FileModel]:
    """The model of every profiled file of the corpus fixtures that has one."""
    found = map(model_or_none, profiled_files(CORPUS_FIXTURES))
    return [model for model in found if model is not None]


@pytest.mark.parametrize("name", STRUCTURE_FIXTURES)
def test_sg_equal_fixtures_structure_fixture(name: str) -> None:
    """``sg_equal_fixtures``: each ``STRUCTURE_FIXTURES`` file builds the same candidates and
    tallies gated and ungated."""
    gate_api()
    assert not _unequal(fixture_model(name))


def test_sg_equal_fixtures_corpus_tree() -> None:
    """``sg_equal_fixtures``: every profiled file of ``agents/cwe/tests/corpus/fixtures/**``
    that has a model (a file the worker refuses has none) builds the same candidates and
    tallies gated and ungated."""
    gate_api()
    models = _corpus_models()
    assert len(models) > 600, f"the corpus tree shrank: {len(models)} files with a model"
    assert [m for m in models if _unequal(m)] == []


# ── the API surface and the lazy, once-per-file set (LLD §4.1, §4.2) ─────────

_SURFACE = '''\
def load_pair(p, q):
    return q

load_pair(a, b)
alias = load_pair
'''


def test_sg_api_surface_shaping_names_is_the_union_of_the_rows() -> None:
    """LLD §4.1: ``shaping_names(model)`` is the ``frozenset[str]`` union of the rows of
    ``_SHAPING_ROWS``, a tuple of model-only functions (B21: a later feature's row joins it)."""
    from shared.ast._calls import _SHAPING_ROWS, shaping_names

    model = parse_model(_SURFACE, "python")
    names = shaping_names(model)
    union = frozenset().union(*(row(model) for row in _SHAPING_ROWS))
    assert (type(_SHAPING_ROWS), type(names), names) == (tuple, frozenset, union)
    assert "load_pair" in names


def test_sg_api_surface_every_row_is_a_function_of_the_model() -> None:
    """LLD §4.1: one model-only function per binding form."""
    from shared.ast._calls import _SHAPING_ROWS

    assert _SHAPING_ROWS
    assert all(map(callable, _SHAPING_ROWS))


def test_sg_lazy_set_is_built_once_and_only_when_asked() -> None:
    """LLD §4.2: ``Calls._shaping`` is None until ``_shapes`` meets a bindable, non-sink-key
    bare callee NAME (a file with none never builds the set), and is then built once."""
    gate_api()
    none = derive(parse_model("x = 1\nprint(x)\nopen(x)\n", "python"))
    assert none.calls._shaping is None
    some = derive(parse_model(_SURFACE, "python"))
    first = some.calls._shaping_set()
    assert some.calls._shaping_set() is first and some.calls._shaping is first


def test_sg_shapes_runs_at_most_three_times_per_callee() -> None:
    """LLD §4.2: ``_shapes`` is O(1) and runs at most three times per site (``_bound`` and
    ``_made`` in the shape, ``_bound_function`` in ``local``)."""
    gate_api()
    seen: dict[int, int] = {}
    real = Calls._shapes

    def counting(self: Calls, node: int) -> bool:
        seen[node] = seen.get(node, 0) + 1
        return real(self, node)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Calls, "_shapes", counting)
        derive(parse_model(_SURFACE + 'load_pair(alias, "x")\nalias(a, b)\n', "python"))
    assert seen and max(seen.values()) <= 3, seen


# ── the cost pin (LLD §5.2, ``sg_cost_pairwise_lambdas``; G4's linear-cost rule) ─


def _pairwise(targets: str, values: str, tail: str = "plain(1)\n") -> str:
    return f"{targets} = {values}\n{tail}"


def _python_family(n: int, value: str) -> str:
    names = ", ".join(f"a{i}" for i in range(n))
    return _pairwise(names, ", ".join([value] * n))


def _go_family(n: int) -> str:
    names = ", ".join(f"a{i}" for i in range(n))
    body = f"\t{names} := " + ", ".join(["func() {}"] * n) + "\n\tplain(1)\n"
    return "package svc\n\nfunc f() {\n" + body + "}\n"


_PARTIAL = "functools.partial(subprocess.run, shell=True)"
# row (a): W11 pairs N targets with N function values; row (c): a partial application;
# row (b): ``require`` is an import call in every profile (``scope.import_call``).
COST_FAMILIES: dict[str, Callable[[int], tuple[str, str]]] = {
    "a_python": lambda n: ("python", _python_family(n, "(lambda: 0)")),
    "a_go": lambda n: ("go", _go_family(n)),
    "c_python": lambda n: ("python", _python_family(n, _PARTIAL)),
    "b_python": lambda n: ("python", _python_family(n, 'require("m")')),
}


def _best_build(model: FileModel) -> float:
    """The least of three builds of ``shaping_names``, in seconds."""
    from shared.ast._calls import shaping_names

    def one() -> float:
        start = time.perf_counter()
        shaping_names(model)
        return time.perf_counter() - start

    return min(one(), one(), one())


def _sized(family: str, n: int) -> FileModel:
    language, source = COST_FAMILIES[family](n)
    assert len(source) < limits.MAX_FILE_SIZE
    model = parse_model(source, language)  # a worker fallback fails here: no cap fallback
    assert model.node_count < limits.MAX_NODES
    return model


@pytest.mark.parametrize("family", COST_FAMILIES, ids=lambda f: f"sg_cost_pairwise_{f}")
def test_sg_cost_pairwise_lambdas_is_linear(family: str) -> None:
    """G4: one holder's LHS is walked once, never once per paired value: the build at 2,000
    targets costs at most 15 times the build at 200, and every ``aI`` is in the set."""
    from shared.ast._calls import shaping_names

    small, large = _sized(family, 200), _sized(family, 2000)
    assert {f"a{i}" for i in range(200)} <= shaping_names(small)
    assert {f"a{i}" for i in range(2000)} <= shaping_names(large)
    assert _best_build(large) / _best_build(small) <= 15
