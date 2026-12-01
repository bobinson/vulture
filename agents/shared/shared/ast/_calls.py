"""Call sites as the flow pass reads them (feature 0102, LLD §8.2, §8.4, §8.5; L1-L3, L7-L9, W3,
W5, W6, W10, W11, W14, W15 (a), R5, R7, R9, R10, C2/R-X).

A call site is a CALL, or a C++ declaration the scope pass confirmed as a stack-constructor
call (R-X, ``ScopeTable.constructors``): its callee is the declared type and its arguments the
bare type names. A synthetic CALL the scope pass left a local prototype (A36,
``ScopeTable.prototypes``) is none. ``Calls`` answers, per site and memoised, the MODEL-ONLY facts the flow pass
needs — never an origin, so every answer is the same in every summary context:

* the callee's last identifier and its glued key (L1 (a)), keyed by the imported SYMBOL when
  the callee NAME is an import binding (R-H, W6); the builtin a PAIR key or a single key names
  (W5: pair first, then single — two O(1) probes);
* the local FUNCTION a callee resolves to (a bound NAME, R-G, or ``this.m``/``self.m``, R-F):
  a local def wins over every lexicon (§8.4); and, per file, whether the file binds a name
  itself at all, by any spelling, to a possible callable, other than by an import or as a
  parameter (0104 WS-D, D-P (1), D-S (6), ``binds_name``), where no call to it need resolve;
* the sink arguments of each family (§8.5): the builtin positions (L9, P4, W5 ``when``), the
  path defaults (R10's two-path keys, W14's one-argument writes; a generic verb only with
  file-system evidence, A47 (2) (i)), the request union (W10, L8, R-V) and the command program
  position with R-M's interpreter + flag (L3, W15 (a), L7);
* the command parameter heuristic's three facts of a command sink argument (D25, A42 (1),
  A43 (1)), read off the same command row: whether the sink shells it (``shell_arg``), whether
  it is built (``built``) and whether it is the whole command of a profile builtin
  (``builtin_program``);
* a PARAM's annotation words (``annotation_words``: its decorator and default-call words and
  its type words, R-D, W4, each with an import binding's symbol, R-H), which ``Params`` reads
  too (feature 0105, LLD §4.3: moved from ``Params``);
* a command site's class (feature 0105, LLD §4.1; ``command_class``: the first ``_CLASS_RULES``
  row whose test holds, ``process`` when none does) and the class its flows carry
  (``flow_class``).

The source half of L6 (R-U, ``SOURCE_CALL_KEYS``, the accessor shape) is ``_params`` and
``_origins``'s: a sink here is a sink unless a source read pre-empts it there. ``call_writes``
is the R-J / R-W hook the scope pass calls while it is still building, so it reads the model
alone (no R-H symbol). Nothing here imports ``tree_sitter`` (D1).
"""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from itertools import chain, filterfalse, pairwise
from operator import attrgetter
from string import ascii_letters, digits
from types import MappingProxyType
from typing import TYPE_CHECKING, NamedTuple

from shared.ast._nodes import (
    ancestors,
    cached,
    chain_root,
    first,
    is_kind,
    kids_of,
    member_object,
    methods_of,
    named,
    of_kind,
    parsed_buffer,
    preorder,
    unawaited,
)
from shared.ast._records import STORE, TEXT, UNPROVEN
from shared.ast._validate import IDENTIFIER, OTHER_LITERAL_CLASS
from shared.ast.kinds import Field, Kind
from shared.ast.limits import MAX_ARG_NAMES, MAX_CHAIN, MAX_SPINE, MAX_STATEMENT_HEAD
from shared.ast.model import NO_LITERAL
from shared.ast.profile import PROFILES
from shared.ast.profiles import EMPTY_MAP, FAMILIES, Builtin, Positions
from shared.ast.roles import (
    BROWSER_REQUEST_KEYS,
    BUILDER_ARG_KEYS,
    COLLECTION_WORDS,
    COMMAND_BUILDER_WORDS,
    COMMAND_RECEIVER_BOUND_KEYS,
    COMMAND_RECEIVER_WORDS,
    COMMAND_STRONG,
    COMMAND_WEAK,
    DATA_STORE_WORDS,
    EXACT_NON_STRONG,
    FILE_SYSTEM_WORDS,
    FLAG_LITERALS,
    GENERIC_PATH_VERBS,
    GENERIC_REQUEST_VERBS,
    MERGE_WORDS,
    NO_WORDS,
    OUTPUT_PARAM_WORDS,
    PATH_KWARGS,
    PATH_SYNC_TWINS,
    PREDECLARED_CALLS,
    PROCESS_WORDS,
    QUALIFIED_CALL_LANGUAGES,
    REFLECTIVE_BINDERS,
    REGEX_WORDS,
    REQUEST_API_WORDS,
    REQUEST_CARRIER_WORDS,
    REQUEST_SINK_NO_POSITIONAL,
    REQUEST_TERMINAL_WORDS,
    SHELL_INTERPRETERS,
    SHELL_KWARG,
    SHELL_PREFIXES,
    SINK_KEYS,
    SINK_WORDS,
    TWO_PATH_SINKS,
    URL_KWARGS,
    URL_SHAPE_WORDS,
    WRITE_SINKS,
    callee_text,
    chain_names,
    command_lead,
    glue,
    hits,
    identifier_text,
    last_identifier,
    named_by,
    path_sink_key,
    receiver,
    sync_twin,
    word_set,
    words,
)
from shared.ast.roles._words import word_count
from shared.ast.scope import bound_source, import_call, module_of
from shared.ast.sql_shape import opens_one_statement, statement_head

if TYPE_CHECKING:
    from shared.ast.model import FileModel
    from shared.ast.scope import Def, ScopeTable

__all__ = ["FAMILIES", "Calls", "call_writes"]  # FAMILIES: v1's three (§8.3), ``profiles``'

# The empty answers, each one shared object (``EMPTY_MAP`` for a site with no keyword argument,
# no sink or no method): every answer is memoised per site, so a fresh empty one each time
# would be kept once per call.
_NONE: tuple[int, ...] = ()
_UNANNOTATED = (NO_WORDS, NO_WORDS)
# R-F: the receiver NAMEs a method call through the enclosing class is made on (syntax, not
# lexicon: `this.m()`, `self.m()`, `cls.m()`).
_SELF_RECEIVERS = frozenset({"this", "self", "cls"})
# W11 / R-W: the UNARY operator tokens that take a reference to a NAME (Go `&x`, Rust `&mut x`).
_REFERENCES = frozenset({"&", "*"})
# R-L: the template-shell callee (`$\`...\``), tested on the raw NAME: gluing would erase it.
_TEMPLATE_SHELL = "$"
_STRONG_PREFIXES = tuple(sorted(COMMAND_STRONG))
# A44 (1) (a): a URL-shaped argument. A LITERAL or TEMPLATE carrying a scheme separator in its
# head (a scheme is short: `https://`, `${proto}://`), or the last identifier of a
# NAME / MEMBER (else of its first operand: `&q.url`, `BASE_URL + p`) with a URL word.
_SCHEME = "://"
# The head of a literal read for it (and, A44 (1) (c), for an import call's module path).
_LITERAL_HEAD = 64
_TEXTUAL = frozenset({Kind.LITERAL, Kind.TEMPLATE})
# D-P (1): a string's head, read as a name (``Calls._quoted``): any prefix before its opening
# quote (Python ``b``/``r``/``u``, C++ ``L``/``u8``) and its quotes are no part of the name.
_STRING_PREFIX = ascii_letters + digits
_QUOTES = "\"'`"
_NAMED_VALUES = frozenset({Kind.NAME, Kind.MEMBER})
# A44 (1) (a): the literal collections a receiver's Def may bind (an object / dict, an array).
_LITERAL_COLLECTIONS = frozenset({Kind.OBJECT, Kind.ARRAY})
# D25 (b): the kinds of a BUILT command argument — string construction by syntax (a BINOP,
# a TEMPLATE), never a key table.
_BUILT = frozenset({Kind.BINOP, Kind.TEMPLATE})
# The ``_of_function`` group of the local calls (no family is named so).
_LOCAL_CALLS = "local calls"
_LITERAL_TRUE = "true"
# The class of a command site that runs a process, or that no evidence takes from one
# (``Calls.command_class``; feature 0105, LLD §4.1); the other classes are ``_records``'. A flow
# carries its site's class only when it is one of those (``Calls.flow_class``): ``""`` for a
# process.
PROCESS = "process"
_FLOW_CLASSES = frozenset({UNPROVEN, TEXT, STORE})
# WS-S (feature 0105, LLD §3.3): command evidence's concept words
# (``Calls._command_evidence``). Wider than E2's ``PROCESS_WORDS``: they are read only after the
# data-store row, so ``client`` and ``exec`` never make ``dbClient.exec`` a process call again.
_COMMAND_EVIDENCE_WORDS = PROCESS_WORDS | COMMAND_RECEIVER_WORDS
# Every profile's builtin sink keys that name a family (a ``NO_FAMILY`` shadow names none).
_FAMILY_BUILTINS = frozenset(
    key for p in PROFILES.values() for key, b in p.builtin_sinks.items() if b.families
)
# What a site's glued key must be for the site to be any sink (§8.5), derived once from the
# roles tables: a word-sink key (path, request, R-V's terminal, command), or any key a builtin's
# PAIR can end in. ``builtin`` probes ``glue(qualifier) + key`` first (W5, ``_pair``), so every
# proper suffix of a builtin key that names a family is one (the whole key is a ``SINK_KEYS``
# entry; a ``NO_FAMILY`` shadow's suffix could only reach an empty answer). ``""`` is a
# key-less callee: R-L's ``$`` glues to it (an import-aliased ``$`` is ``_dollar``'s). A strong
# prefix (R-N) is the one other way in. One probe rejects most call sites before any of their
# sink rows is read.
_SINK_SIDE = frozenset().union(
    SINK_KEYS,
    REQUEST_TERMINAL_WORDS,
    ("",),
    (key[i:] for key in _FAMILY_BUILTINS for i in range(1, len(key))),
    PATH_SYNC_TWINS,  # A44 (1) (e): ``path_sink_key``'s twins
)


# ── the scope pass's R-J / R-W hook (model only) ─────────────────────────────


def _reference_name(model: FileModel, arg: int) -> int:
    """W11: the NAME an argument takes a reference to (UNARY ``&`` / ``*`` over a NAME)."""
    if model.kind(arg) is not Kind.UNARY or model.ident(arg) not in _REFERENCES:
        return -1
    return _leading_name(model, model.children(arg))


def _first_child(model: FileModel, node: int) -> int:
    """``node``'s first child, ``-1`` for a leaf."""
    kids = model.children(node)
    return kids[0] if kids else -1


# A44 (1) (c): an identifier carrying a ``REGEX_WORDS`` concept, by a word or glued (``RegExp``
# -> ``regexp``).
_regex_name = partial(named_by, lexicon=REGEX_WORDS)


def _head_word(name: str) -> str:
    """0105 WS-C: the last word of ``name``, its head noun (``routeRegex`` -> ``regex``,
    ``reRun`` -> ``run``); ``""`` past ``MAX_WORDS`` words, where ``words`` stops short of
    the last one (E5: undecided)."""
    found = words(name)
    return found[-1] if found and word_count(name) == len(found) else ""


def _leading_name(model: FileModel, nodes: Sequence[int]) -> int:
    """The first of ``nodes`` when it is a NAME, else ``-1`` (also for no node)."""
    return nodes[0] if nodes and model.kind(nodes[0]) is Kind.NAME else -1


def _merged(model: FileModel, call: int) -> list[int]:
    """R-J: a merge call's arg 0, when it is a NAME."""
    head = _leading_name(model, model.args(call))
    return [head] if head >= 0 else []


def _referenced(model: FileModel, call: int) -> list[int]:
    """R-W: the NAMEs the call's reference arguments point at."""
    return [n for n in (_reference_name(model, a) for a in model.args(call)) if n >= 0]


def call_writes(model: FileModel, call: int) -> list[int]:
    """The NAMEs ``call`` writes in place (§7.2's ``call_writes``): R-J's merge target, R-W's
    output parameters (A28 (7): only in a profile with ``reference_args``, Go and Rust). The
    scope pass is still building when it asks, so the callee is read by the identifier the
    model ships (no R-H symbol)."""
    key = glue(callee_text(model, call))
    if key in MERGE_WORDS:
        return _merged(model, call)
    if key in OUTPUT_PARAM_WORDS and PROFILES[model.language].reference_args:
        return _referenced(model, call)
    return []


# ── the names resolution could act on at a bare callee (0106.1, LLD §4.2) ─────

# Rows of the shaping set: one model-only function per binding form; a later feature's row
# joins the tuple. Linear cost: one pass per holder kind index, each LHS walked once.


def _names_in(model: FileModel, roots: Iterable[int]) -> Iterator[str]:
    """Every NAME text under each of ``roots`` (themselves included): one explicit stack. The
    NAME test is ``is_kind``, whose ``node >= 0`` guard is the sentinel handling."""
    stack = list(roots)
    while stack:
        node = stack.pop()
        if is_kind(model, node, Kind.NAME):
            yield model.ident(node)
        stack.extend(model.children(node))


def _lhs_names(model: FileModel, holder: int) -> Iterator[str]:
    """The NAMEs under each LHS child of ``holder`` (W11 targets included: a DESTRUCT's whole
    subtree is walked once)."""
    return _names_in(model, model.children(holder, Field.LHS))


def _rhs_targets(
    model: FileModel, holders: Iterable[int], pred: Callable[[int], bool]
) -> Iterator[str]:
    """The LHS names of each holder with any RHS child satisfying ``pred`` (the shared shape
    of rows (a)-(c))."""
    for node in holders:
        if any(map(pred, model.children(node, Field.RHS))):
            yield from _lhs_names(model, node)


def _is_function_value(model: FileModel, value: int) -> bool:
    return model.kind(value) is Kind.FUNCTION


def _function_names(model: FileModel) -> Iterable[str]:
    """§4.2 (a): each declared FUNCTION's name (``_nodes.named``)."""
    return [named(model, f) for f in model.nodes(Kind.FUNCTION)]


def _assigned_function_targets(model: FileModel) -> Iterable[str]:
    """§4.2 (a): an assigned FUNCTION (``f = lambda``, arrow, ``func(){}``, closure): the LHS
    names of an ASSIGN with any FUNCTION among its RHS children."""
    return _rhs_targets(model, model.nodes(Kind.ASSIGN), partial(_is_function_value, model))


def _import_kids(model: FileModel, kind: Kind) -> Iterator[int]:
    """The ``kind`` children of every IMPORT; nested IMPORTs are separate index entries."""
    return chain.from_iterable(kids_of(model, node, kind) for node in model.nodes(Kind.IMPORT))


def _import_aliases(model: FileModel) -> Iterable[str]:
    """§4.2 (b): aliased and dotted imports. A dotted whole-module import binds its first
    segment only in a profile whose ``scope_rules.import_binds_first`` holds — Python only."""
    # The VALUE of each PAIR (``import a as b`` binds b; ``scope._import_pair``), then the
    # MEMBERs (the first binds its first segment; ``scope._import_member``).
    values = (first(model, pair, Field.VALUE) for pair in _import_kids(model, Kind.PAIR))
    if not PROFILES[model.language].scope_rules.import_binds_first:
        return _names_in(model, values)
    return _names_in(model, chain(values, _import_kids(model, Kind.MEMBER)))


def _is_import_value(model: FileModel, value: int) -> bool:
    return import_call(model, unawaited(model, value))


def _import_call_targets(model: FileModel) -> Iterable[str]:
    """§4.2 (b): a destructured import call (``const { exec: run } = require("m")``,
    ``await import("m")``): past one AWAIT, as ``scope._imports_from`` tests it."""
    return _rhs_targets(model, model.nodes(Kind.ASSIGN), partial(_is_import_value, model))


def _sink_valued(model: FileModel, node: int) -> bool:
    """The module-level mirror of ``Calls._binds_a_sink``: a CALL whose first argument's last
    identifier glues to a sink key or R-N prefix. Rows must not need a ``Calls`` instance."""
    args = model.args(node) if is_kind(model, node, Kind.CALL) else ()
    return bool(args) and Calls._sink_key(
        glue(identifier_text(model, last_identifier(model, args[0]))))


def _partial_names(model: FileModel) -> Iterable[str]:
    """§4.2 (c): ``f = partial(sink, …)``/``promisify(sink)``/``+= len(sink(…))``."""
    holders = chain(model.nodes(Kind.ASSIGN), model.nodes(Kind.AUG_ASSIGN))
    return _rhs_targets(model, holders, partial(_sink_valued, model))


def _loop_with_targets(model: FileModel) -> Iterable[str]:
    """§4.2 (c): a ``for``/``with`` whose value (first ITER) binds a sink: the TARGET leaves."""
    for node in chain(model.nodes(Kind.LOOP), model.nodes(Kind.WITH)):
        if _sink_valued(model, first(model, node, Field.ITER)):
            # the NAMEs under each TARGET child (``scope._bind_targets``)
            yield from _names_in(model, model.children(node, Field.TARGET))


def _referenced_names(model: FileModel) -> Iterable[str]:
    """§4.2 (d): R-W reference writes through a sink-keyed first argument, in a
    ``reference_args`` profile: one pass over the CALL index. ``call_writes`` keeps
    ``_referenced`` only for an OUTPUT_PARAM_WORDS callee, while this row takes it for every
    sink-valued CALL, so the row only over-approximates R-W. R-J's merge target is row (q)."""
    if not PROFILES[model.language].reference_args:
        return ()
    sinks = filter(partial(_sink_valued, model), model.nodes(Kind.CALL))
    return (model.ident(ref) for call in sinks for ref in _referenced(model, call))


_SHAPING_ROWS: tuple[Callable[[FileModel], Iterable[str]], ...] = (
    _function_names, _assigned_function_targets, _import_aliases, _import_call_targets,
    _partial_names, _loop_with_targets, _referenced_names,
)


def shaping_names(model: FileModel) -> frozenset[str]:
    """The union of the rows (§4.2): every name resolution could act on at a bare
    callee."""
    return frozenset(chain.from_iterable(row(model) for row in _SHAPING_ROWS))


# ── the name a FUNCTION is bound to (0104 WS-D, §4.4; WS-C, §4.3) ────────────

# Where an unnamed FUNCTION's value is bound by the node holding it: a PAIR's key (an object
# member, a struct literal field), an ASSIGN's target (`X.prototype.f =`, `this.f =`, `f =`).
_BOUND_BY: Mapping[Kind, Field] = MappingProxyType({Kind.PAIR: Field.KEY, Kind.ASSIGN: Field.LHS})


def declared_name(model: FileModel, fn: int) -> str:
    """``fn``'s declared name: its NAME's last identifier (W3), so a C++ out-of-line method
    (``Store::readEntry``) is named as the same method defined in its class; ``""`` for none."""
    return identifier_text(model, last_identifier(model, first(model, fn, Field.NAME)))


def name_holder(model: FileModel, fn: int) -> int:
    """The node that names a FUNCTION: its NAME when it declares one (``declared_name``), else
    the node naming where its value is bound (``_binder``); ``-1`` for none."""
    return first(model, fn, Field.NAME) if declared_name(model, fn) else _binder(model, fn)


def _binder(model: FileModel, fn: int) -> int:
    """The node naming where ``fn``'s value is bound (``_BOUND_BY``, else ``_class_field``),
    read past ``_wrapping_call``; ``-1`` for none."""
    held = _wrapping_call(model, fn)
    holder = model.parent(held)
    fld = _BOUND_BY.get(model.kind(holder))
    return first(model, holder, fld) if fld is not None else _class_field(model, holder, held)


def _wrapping_call(model: FileModel, fn: int) -> int:
    """The CALL ``fn`` is an argument of, else ``fn`` itself: one wrapping call, never more."""
    args = model.parent(fn)
    call = model.parent(args)
    wrapped = model.kind(args) is Kind.ARGS and is_kind(model, call, Kind.CALL)
    return call if wrapped else fn


def _class_field(model: FileModel, body: int, value: int) -> int:
    """A class field (``f = (n) => ...``): the NAME just before ``value`` in a CLASS's BLOCK,
    else ``-1``."""
    in_class = is_kind(model, body, Kind.BLOCK) and is_kind(model, model.parent(body), Kind.CLASS)
    kids = model.children(body) if in_class else ()
    at = bisect_left(kids, value)  # siblings are in document order
    return _leading_name(model, kids[max(at - 1, 0) : at])


# ── the names a file binds itself (0104 WS-D, §4.4 rev 4, D-P (1)) ───────────

# D-P (1): the argument a reflective binder (``REFLECTIVE_BINDERS``) names the member it binds
# by, as a string (``setattr(o, "hash", v)``, ``Object.defineProperty(o, "hash", d)``).
_BINDER_NAME_ARG = 1
# D-P (1): what names a class member among a class body's children: an identifier, or a
# quoted name (TS ``'hash' = f``); a quoted VALUE among them names nothing (``Calls._quoted``).
_MEMBER_NAMES = frozenset({Kind.NAME, Kind.LITERAL})
# D-S (7), detection first: a LITERAL or TEMPLATE whose ``lit`` class can still hold a callable
# is no constant (``_constant``). The null rule, in every language: a null is a slot not yet
# filled (``hash: Joiner = null``, ``let hash = null; hash ??= f``), binding as no value does
# (``let hash;``).
_UNFILLED = frozenset({"null"})
# The string-callable languages, which call a string by name (PHP ``$f = 'trim'; $f($v)``):
# there a string holds a callable too, and with it a TEMPLATE (a double-quoted string), which
# carries no ``lit`` record (``NO_LITERAL``'s class). Languages, no library.
_STRING_CALLABLE_LANGUAGES = frozenset({"php"})
_UNFILLED_OR_STRING = _UNFILLED | {"string", NO_LITERAL.kind}


def _textual(model: FileModel, node: int) -> bool:
    """``node`` is any LITERAL (string, number, boolean, null) or a TEMPLATE (``_TEXTUAL``;
    ``-1`` is neither)."""
    return node >= 0 and model.kind(node) in _TEXTUAL


def _constant(model: FileModel, node: int) -> bool:
    """D-S (6), D-S (7): ``node`` is a constant value: a ``_textual`` node whose literal class
    can hold no callable (see the null rule and the string-callable languages)."""
    if not _textual(model, node):
        return False
    held = _UNFILLED_OR_STRING if model.language in _STRING_CALLABLE_LANGUAGES else _UNFILLED
    return model.literal(node).kind not in held


def _function_name(model: FileModel, fn: int) -> int:
    """D-P (1): a FUNCTION's quoted or computed name (``'hash'(n) {}``, TS ``"hash"(n) {}``),
    a string under its NAME field, else its ``name_holder`` (rev 3)."""
    own = first(model, fn, Field.NAME)
    return own if _textual(model, own) else name_holder(model, fn)


def _assigned(model: FileModel, assign: int) -> Iterable[int]:
    """An ASSIGN's targets, each as ``_target`` names it; none when its values bind no
    callable of the file's own (``_unbound``)."""
    if _unbound(model, model.children(assign, Field.RHS)):
        return _NONE
    return map(partial(_target, model), model.children(assign, Field.LHS))


def _unbound(model: FileModel, values: Sequence[int]) -> bool:
    """An assignment's values bind no callable: an import call among them (``const hash =
    require("./hash")`` is an import binding, as R-H reads a DESTRUCT of one), or D-S (7) at
    least one value and every one a constant (``_constant``: a class attribute ``hash =
    "sha256"``, ``cfg.hash = 0``); no value (``let hash;``) still binds, detection first."""
    constant = bool(values) and all(map(partial(_constant, model), values))
    return constant or any(import_call(model, unawaited(model, value)) for value in values)


def _target(model: FileModel, target: int) -> int:
    """D-P (1): an assignment target's naming node: a subscript's string key (``o["hash"] =``,
    ``globals()["hash"] =``), else the target itself, so a dynamic key (``o[k] =``) names
    nothing (only a SUBSCRIPT has an INDEX child)."""
    key = first(model, target, Field.INDEX)
    return key if _textual(model, key) else target


def _object_key(model: FileModel, pair: int) -> int:
    """An object or struct literal member's KEY, else ``-1``: an import specifier's or a
    pattern's PAIR binds no name by its key, nor (D-S (7)) a member whose value is a constant
    (``_constant``: ``{ name: "HMAC", hash: "SHA-256" }``, ``{"hash": "sha256"}``). A quoted or
    computed key (``{"hash": f}``, ``{["hash"]: f}``) is a string the reader spells (D-P (1),
    ``Calls._quoted``)."""
    literal = is_kind(model, model.parent(pair), Kind.OBJECT)
    named = literal and not _constant(model, first(model, pair, Field.VALUE))
    return first(model, pair, Field.KEY) if named else -1


def _function_typed(model: FileModel, kids: Sequence[int]) -> list[int]:
    """D-S (6): the field NAMEs among a no-BODY struct's own children (Go, Rust) whose type is
    a function type (Go ``hash func(...)``, Rust ``hash: fn(...)``), read last to first
    (``_typed``); a data field (``Hash string``, ``hash: String``) holds no callable. A
    function type inside type arguments (Rust ``Box<dyn Fn(..)>``) is pruned with them
    (``TYPE_ARGUMENTS``), so reads as data."""
    found: list[int] = []
    after, typed = -1, False
    for node in reversed(kids):
        typed = _typed(model, node, after, typed)
        if typed:
            found.append(node)
        after = node
    return found


def _typed(model: FileModel, name: int, after: int, typed: bool) -> bool:
    """D-S (6): ``name`` is a NAME whose type is a function type: the child after it
    (``after``) is that type's parameter list (an ARGS: of a field's type, the model ships a
    parameter list for a function type only), or a NAME on its line whose type is one
    (``typed``: Go's ``a, b func()``)."""
    if model.kind(name) is not Kind.NAME:
        return False
    return is_kind(model, after, Kind.ARGS) or (typed and model.line(after) == model.line(name))


def _keyword(model: FileModel, kwarg: int) -> int:
    """D-S (6): a keyword argument's name (``f(hash=g)``, ``SimpleNamespace(hash=g)``), else
    ``-1``: a constant value (``_constant``: ``field(hash=False)``, ``make(hash="sha256")``,
    ``dict(hash=0)``) names an option, binding the name to no callable."""
    constant = _constant(model, first(model, kwarg, Field.VALUE))
    return -1 if constant else first(model, kwarg, Field.NAME)


def _reflected(model: FileModel, global_object: Callable[[int], bool], call: int) -> int:
    """D-P (1): the string a reflective binder names its member by (``setattr(o, "hash", v)``),
    else ``-1``: a variable name argument names nothing, nor does a method merely so named
    (``_own_binder``, D-S (6)), nor (D-S (7)) a binder setting a constant value
    (``setattr(o, "hash", "sha256")``, ``defineProperty(o, "hash", { value: "sha256" })``)."""
    if not _own_binder(model, global_object, call):
        return -1
    return _reflected_name(model, call)


def _reflected_name(model: FileModel, call: int) -> int:
    """The member name a reflective binder sets, or ``-1`` when the value it sets is a constant
    (D-S (7), ``_reflected_value``) or no string names the member."""
    args = model.args(call)
    if _constant(model, _reflected_value(model, args)):
        return -1
    held = args[_BINDER_NAME_ARG : _BINDER_NAME_ARG + 1]
    return next((arg for arg in held if _textual(model, arg)), -1)


def _reflected_value(model: FileModel, args: Sequence[int]) -> int:
    """The value a reflective binder sets, from its argument list ``args``: the argument after
    the name (``setattr(o, n, V)``), or a property descriptor's ``value`` member
    (``defineProperty(o, n, { value: V })``); ``-1`` for an absent value, which still binds
    (detection first), as ``_constant`` reads ``-1`` as no constant."""
    at = _BINDER_NAME_ARG + 1
    value = args[at] if len(args) > at else -1
    return _descriptor_value(model, value) if is_kind(model, value, Kind.OBJECT) else value


def _descriptor_value(model: FileModel, obj: int) -> int:
    """A property descriptor object's ``value`` member (``{ value: V }``), else ``-1``; a getter
    descriptor (``{ get: f }``) has no ``value`` member, so it binds (detection first)."""
    values = (first(model, p, Field.VALUE) for p in kids_of(model, obj, Kind.PAIR)
              if glue(identifier_text(model, first(model, p, Field.KEY))) == "value")
    return next(values, -1)


def _own_binder(model: FileModel, global_object: Callable[[int], bool], call: int) -> bool:
    """D-S (6): ``call`` is the language's own reflective binder (``REFLECTIVE_BINDERS``): a
    bare call (Python ``setattr``), or a method of a language global the file does not bind
    (``global_object``: ``Object``, ``Reflect``); never a method so named on a local, a
    parameter or a member chain (``view.setattr``, ``res.locals.view.defineProperty``)."""
    if glue(callee_text(model, call)) not in REFLECTIVE_BINDERS:
        return False
    holder = receiver(model, call)
    return holder < 0 or global_object(holder)


# ── small model reads ────────────────────────────────────────────────────────


def _unique(nodes: Iterator[int] | Sequence[int]) -> tuple[int, ...]:
    """``nodes`` in order, each once (a request argument may be named twice)."""
    return tuple(dict.fromkeys(nodes))


def _by_family(found: Iterable[tuple[str, tuple[int, ...]]]) -> Mapping[str, tuple[int, ...]]:
    """A site's sink arguments by family, a family with none left out (``EMPTY_MAP``: no sink)."""
    sinks = {family: args for family, args in found if args}
    return MappingProxyType(sinks) if sinks else EMPTY_MAP


def _decided(values: Sequence[int | None]) -> tuple[int, ...] | None:
    """0105 E5: a NAME's reaching Defs' ``values`` when they are decided — at least one, at
    most ``MAX_ARG_NAMES``, each with a value — else None (undecided: no test holds of it)."""
    decided = 0 < len(values) <= MAX_ARG_NAMES and None not in values
    return tuple(values) if decided else None  # type: ignore[return-value]


def _select(args: Sequence[int], positions: Positions) -> tuple[int, ...]:
    """L9/W5: the arguments at ``positions`` (``"all"``: every positional argument)."""
    if positions == "all":
        return tuple(args)
    return tuple(args[i] for i in positions if i < len(args))


class _Shape(NamedTuple):
    """A call site's shape: its callee; the CALL its callee NAME is bound to by a partial
    application (§8.4; ``-1``: none); its receiver; its callee's last identifier as role tests
    read it (R-H) and that identifier's glued key (L1 (a))."""

    callee: int
    bound: int
    receiver: int
    ident: str
    key: str


@dataclass(slots=True)
class _Facts:
    """One memo per model-only fact of the call sites, each keyed by node (§8.7)."""

    args: dict[int, Sequence[int]] = field(default_factory=dict)
    kwargs: dict[int, Mapping[str, int]] = field(default_factory=dict)
    shape: dict[int, _Shape] = field(default_factory=dict)
    chain: dict[int, frozenset[str]] = field(default_factory=dict)
    annotations: dict[int, tuple[frozenset[str], frozenset[str]]] = field(default_factory=dict)
    local: dict[int, int] = field(default_factory=dict)
    methods: dict[int, Mapping[str, int]] = field(default_factory=dict)
    sinks: dict[int, Mapping[str, tuple[int, ...]]] = field(default_factory=dict)
    # The profile builtin a site names, None for none (``Calls.builtin``).
    builtins: dict[int, Builtin | None] = field(default_factory=dict)
    # A command site's arguments after an R-M interpreter + flag (``Calls._shelled``).
    shelled: dict[int, Sequence[int]] = field(default_factory=dict)
    # A call's command class, None for none (``Calls.command_class``, feature 0105).
    classes: dict[int, str | None] = field(default_factory=dict)
    # A site list's sites by nearest FUNCTION, keyed by family (``_LOCAL_CALLS``: the local
    # calls), made when a summary first asks for one function's (the base reads the whole list).
    grouped: dict[str, dict[int, list[int]]] = field(default_factory=dict)


class Calls:
    """The model-only facts of one file's call sites, each memoised per node (§8.7: O(1)
    amortised per call)."""

    def __init__(self, model: FileModel, scope: ScopeTable) -> None:
        profile = PROFILES[model.language]  # a model is of a validated language
        self._m = model
        self._scope = scope
        self._builtins: Mapping[str, Builtin] = profile.builtin_sinks
        self._browser = profile.browser_capable
        self._value_imports = profile.value_imports  # 0105 E1 (``_namespace_def``)
        self.constructors = scope.constructors
        self._facts = _Facts()
        # A Def is named by the text of a node outside every CALLEE (``_resolve``).
        self._bindable = model.texts_outside(Field.CALLEE)
        self._keywords = bool(model.nodes(Kind.KWARG))  # no KWARG, no call has a keyword
        self._shaping: frozenset[str] | None = None  # built on first use
        for site, names in self.constructors.items():
            self._declared(site, names)
        calls = filterfalse(scope.prototypes.__contains__, model.calls())  # A36
        self.sites: tuple[int, ...] = tuple(sorted(chain(calls, self.constructors)))
        self._reaching: frozenset[int] | None = None  # built on first use
        self._parsed: str | bytes | None = None  # the parsed buffer, built on first use
        self._sinks_by_family: dict[str, list[int]] | None = None  # built on first use
        self._locals: tuple[int, ...] | None = None  # built on first use
        self._calling: dict[int, set[int]] | None = None  # built on first use
        self._bound_names: frozenset[str] | None = None  # built on first use

    def _declared(self, site: int, names: Sequence[int]) -> None:
        """C2 (R-X): a declaration's call shape, known up front — its declared type is the
        callee and the bare type NAMEs the scope pass confirmed are its arguments; it has no
        keyword argument, receiver, partial application or local callee."""
        facts = self._facts
        declared = first(self._m, site, Field.ANNOTATION)
        facts.shape[site] = self._made(declared, -1, -1, declared)
        facts.args[site] = names
        facts.kwargs[site] = EMPTY_MAP
        facts.local[site] = -1

    def local_calls(self, fn: int | None) -> Sequence[int]:
        """The call sites whose callee is a local FUNCTION (``local``), in document order:
        every one (``fn`` None), else those whose nearest FUNCTION is ``fn`` (``-1``: module
        level)."""
        return self._of_function(_LOCAL_CALLS, self._local_sites(), fn)

    def _local_sites(self) -> tuple[int, ...]:
        """Every call site of a local FUNCTION, in document order: one pass over the sites."""
        if self._locals is None:
            self._locals = tuple(site for site in self.sites if self.local(site) >= 0)
        return self._locals

    def family_sites(self, family: str, fn: int | None) -> Sequence[int]:
        """The call sites that are ``family`` sinks, keyed as ``local_calls`` keys them."""
        return self._of_function(family, self._sink_sites().get(family, ()), fn)

    def _sink_sites(self) -> Mapping[str, list[int]]:
        """Each family's sink sites, in document order: every site classified once, in one
        pass (``_by_family`` leaves out a family a site is no sink of)."""
        if self._sinks_by_family is None:
            self._sinks_by_family = self._classified()
        return self._sinks_by_family

    def _classified(self) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for site in self.sites:
            for family in cached(self._facts.sinks, site, self._sinks):
                found.setdefault(family, []).append(site)
        return found

    def _of_function(self, group: str, sites: Sequence[int], fn: int | None) -> Sequence[int]:
        """``sites`` (the ``group`` list) whole for ``fn`` None, else those whose nearest
        FUNCTION is ``fn``, the list grouped once on its first such ask."""
        if fn is None:
            return sites
        return cached(self._facts.grouped, group, lambda _: self._grouped(sites)).get(fn, ())

    def _grouped(self, sites: Iterable[int]) -> dict[int, list[int]]:
        """``sites`` in document order, each under its nearest FUNCTION (``-1``: module
        level)."""
        found: dict[int, list[int]] = {}
        for site in sites:
            found.setdefault(self._m.function_of(site), []).append(site)
        return found

    # ── the shape of a site (an R-X declaration's is ``_declared``) ──

    def _shape(self, site: int) -> _Shape:
        """The site's shape, made once (``_shaped``): every site's key is read, and with it
        its callee, partial application and receiver, so they are made together. The most read
        memo of the flow pass, so ``cached`` is inlined (no shape is None)."""
        found = self._facts.shape.get(site)
        return found if found is not None else cached(self._facts.shape, site, self._shaped)

    def _shaped(self, site: int) -> _Shape:
        """A CALL's callee and its partial application first (§8.4): the bound call's first
        argument, when there is one, is the head the key and the receiver are read from."""
        callee = self._m.callee(site)
        bound = self._bound(callee)
        if bound < 0:
            return self._made(callee, -1, receiver(self._m, site), callee)
        head = self._head(bound)
        return self._made(callee, bound, member_object(self._m, head), head)

    def _made(self, callee: int, bound: int, holder: int, head: int) -> _Shape:
        """The shape whose identifier is ``head``'s last one, an import's symbol (R-H) only
        where the site is shaped (§4.1)."""
        ident = identifier_text(self._m, last_identifier(self._m, head), self._callee_symbol)
        return _Shape(callee, bound, holder, ident, glue(ident))

    def callee(self, site: int) -> int:
        """The callee: a CALL's CALLEE child; an R-X declaration's declared type (C2)."""
        return self._shape(site).callee

    def args(self, site: int) -> Sequence[int]:
        """The positional arguments (the first ``MAX_ARGS``); an R-X declaration's are the
        bare type NAMEs of its parameters (C2)."""
        return cached(self._facts.args, site, self._m.args)

    def kwargs(self, site: int) -> Mapping[str, int]:
        """The keyword arguments, name -> value node (none for an R-X declaration); a
        partial application's pre-bound ones first (§8.4)."""
        return cached(self._facts.kwargs, site, self._kwargs)

    def _kwargs(self, site: int) -> Mapping[str, int]:
        if not self._keywords:
            return EMPTY_MAP
        bound = self.bound(site)
        own = self._m.kwargs(site)
        merged = {**self._m.kwargs(bound), **own} if bound >= 0 else own
        return MappingProxyType(merged) if merged else EMPTY_MAP

    def receiver(self, site: int) -> int:
        """The receiver (``roles.receiver``); a partial application's, its bound callee's
        object (§8.4); ``-1`` for a bare call or a declaration."""
        return self._shape(site).receiver

    def _head(self, bound: int) -> int:
        """A partial application's bound callee: the first argument of the bound call."""
        return self._m.args(bound)[0]

    # ── partial application (§8.4) ──

    def bound(self, site: int) -> int:
        """§8.4 partial application: the CALL a callee NAME is bound to whose first argument
        names a sink (``go = partial(subprocess.run, shell=True)``), else ``-1``; the site then
        takes that sink's key and the call's pre-bound keyword arguments."""
        return self._shape(site).bound

    def _bound(self, callee: int) -> int:
        values = map(attrgetter("value"), self._shaped_defs(callee))
        return next((v for v in values if self._binds_a_sink(v)), -1)

    def _binds_a_sink(self, node: int | None) -> bool:
        """A CALL whose first argument's last identifier is a sink key (§8.4)."""
        if node is None or not is_kind(self._m, node, Kind.CALL) or not self._m.args(node):
            return False
        return self._sink_key(self._glued(last_identifier(self._m, self._head(node))))

    @staticmethod
    def _sink_key(key: str) -> bool:
        """§8.4: a key a partial application binds a sink by — a ``SINK_KEYS`` entry, or an
        R-N strong prefix (``_strong``)."""
        return key in SINK_KEYS or Calls._strong(key)

    def _glued(self, node: int) -> str:
        """The glued text of a NAME (``""`` for ``-1`` or a node with no text)."""
        return glue(identifier_text(self._m, node))

    def values(self, site: int) -> tuple[int, ...]:
        """Every argument value: the positional ones, then each keyword's (§8.2's ⋃ args)."""
        return (*self.args(site), *self.kwargs(site).values())

    def _resolve(self, node: int) -> Sequence[Def]:
        """The scope table's ``resolve``, short of a NAME no Def reaches (``_unbindable``): so a
        call site read only so (``res.send(x)``, ``str(x)``) never makes an on-demand table run
        its function's scope."""
        return () if self._unbindable(node) else self._scope.resolve(node)

    def _unbindable(self, node: int) -> bool:
        """A NAME that reaches no Def in any scope: a PROPERTY (W8: never a read, and no write
        records one there), or one whose text no Def carries — a Def is named by its own node's
        text, or by W8's OBJECT's, never by a CALLEE's."""
        m = self._m
        return m.kind(node) is Kind.NAME and (m.field(node) is Field.PROPERTY or m.ident(node) not in self._bindable)

    def _shapes(self, node: int) -> bool:
        """§4.1's gate: a bare callee NAME is resolved only where resolution can shape
        the site. ``_unbindable`` first — where it holds, ``_resolve`` answers () today,
        so the gate cannot change any answer."""
        if self._unbindable(node):
            return False
        text = self._m.ident(node)
        return self._sink_key(glue(text)) or text in self._shaping_set()

    def _shaped_defs(self, callee: int) -> Sequence[Def]:
        """§4.1: ``_resolve`` only at a shaped callee."""
        if is_kind(self._m, callee, Kind.NAME) and self._shapes(callee):
            return self._resolve(callee)
        return ()

    def _callee_symbol(self, node: int) -> str | None:
        """§4.1: the R-H symbol only where the site is shaped."""
        return self.symbol_of(node) if self._shapes(node) else None

    def _shaping_set(self) -> frozenset[str]:
        """The file's shaping set, built on first use as ``_bound_names`` is (§4.2)."""
        if self._shaping is None:
            self._shaping = shaping_names(self._m)  # the module name (§5.2 seam point)
        return self._shaping

    # ── the callee's key (L1 (a), W3, W5, W6) ──

    def symbol_of(self, node: int) -> str | None:
        """R-H: the symbol of the import binding a NAME read resolves to, else None."""
        defs = self._resolve(node)
        return next((d.symbol for d in defs if d.symbol), None) if defs else None

    def ident(self, site: int) -> str:
        """The callee's last identifier as role tests read it: the imported symbol for an
        import-bound callee NAME (R-H), else its own text; ``""`` for none."""
        return self._shape(site).ident

    def key(self, site: int) -> str:
        """The callee's glued key (L1 (a))."""
        return self._shape(site).key

    def _pair(self, site: int) -> str:
        """W5: ``glue(qualifier's last identifier) + key``, or ``""`` without a qualifier."""
        qualifier = self._m.ident(last_identifier(self._m, self.receiver(site)))
        return glue(qualifier) + self.key(site) if qualifier else ""

    def builtin(self, site: int) -> Builtin | None:
        """The profile builtin the site names: its PAIR key first, then its single key.
        Memoised per site: ``_sinks``, ``_program`` and ``builtin_program`` read the one answer."""
        return cached(self._facts.builtins, site, self._named_builtin)

    def _named_builtin(self, site: int) -> Builtin | None:
        return self._builtins.get(self._pair(site)) or self._builtins.get(self.key(site))

    def chain_words(self, node: int) -> frozenset[str]:
        """The words of ``node``'s chain identifiers (callee and receiver links, never its
        arguments; at most ``MAX_CHAIN`` identifiers): a carrier or receiver test reads them."""
        return cached(self._facts.chain, node, self._chain_words)

    def _chain_words(self, node: int) -> frozenset[str]:
        return word_set(chain_names(self._m, node))

    def annotation_words(self, param: int | None) -> tuple[frozenset[str], frozenset[str]]:
        """A PARAM's words, memoised: (decorator and default-call words, type words)."""
        if param is None or self._m.kind(param) is not Kind.PARAM:
            return _UNANNOTATED
        return cached(self._facts.annotations, param, self._read_annotations)

    def _read_annotations(self, param: int) -> tuple[frozenset[str], frozenset[str]]:
        kids = self._m.children(param)  # a mark is a DECORATOR or CALL, a type a NAME or MEMBER
        if not kids:
            return _UNANNOTATED  # a bare identifier: no word of either
        marks, types = self._names_where(kids, self._is_mark), self._names_where(kids, self.is_type)
        return word_set(marks), word_set(types)

    def _names_where(self, kids: Sequence[int], test: Callable[[int], bool]) -> list[str]:
        """The NAME identifiers under each of ``kids`` that ``test`` holds for, in order."""
        return [name for kid in kids if test(kid) for name in self.names_under(kid)]

    def _is_mark(self, node: int) -> bool:
        """A decorator, or a default-value CALL (R-D)."""
        kind = self._m.kind(node)
        return kind is Kind.DECORATOR or (kind is Kind.CALL and self._m.field(node) is Field.VALUE)

    def is_type(self, node: int) -> bool:
        return self._m.field(node) is Field.ANNOTATION and (
            self._m.kind(node) in (Kind.NAME, Kind.MEMBER)
        )

    def names_under(self, node: int) -> list[str]:
        """The NAME identifiers of a small annotation subtree (at most MAX_TEST_NODES nodes)."""
        return [name for current in preorder(self._m, node) for name in self._symbolised(current)]

    def _symbolised(self, node: int) -> Sequence[str]:
        """A NAME's text and, when it is an import binding, its symbol (R-H: ``File(...)``)."""
        if self._m.kind(node) is not Kind.NAME:
            return ()
        text = self._m.ident(node) or ""
        symbol = self.symbol_of(node)
        return (text, symbol) if symbol else (text,)

    # ── a local def wins (§8.4; R-F, R-G) ──

    def local(self, site: int) -> int:
        """The local FUNCTION the callee resolves to, else ``-1``: a NAME bound by a
        ``function`` Def (R-G included), or ``this.m`` / ``self.m`` / ``cls.m`` (R-F)."""
        return cached(self._facts.local, site, self._local)

    def _local(self, site: int) -> int:
        callee = self.callee(site)
        if callee < 0:
            return -1
        bound = self._bound_function(callee)
        return bound if bound >= 0 else self._method(site)

    def _bound_function(self, callee: int) -> int:
        """R-G: the FUNCTION a ``function`` Def binds the callee NAME to."""
        defs = self._shaped_defs(callee)
        return next((d.value for d in defs if self._function_def(d)), -1)  # type: ignore[misc]

    def _function_def(self, d: Def) -> bool:
        return d.kind == "function" and is_kind(self._m, d.value if d.value is not None else -1, Kind.FUNCTION)

    def _method(self, site: int) -> int:
        """R-F: a method of the enclosing CLASS called on ``this`` / ``self`` / ``cls``."""
        if self._glued(self.receiver(site)) not in _SELF_RECEIVERS:
            return -1
        methods = self._methods(self._enclosing_class(site))
        return methods.get(identifier_text(self._m, last_identifier(self._m, self.callee(site))), -1)

    def _enclosing_class(self, node: int) -> int:
        """The nearest CLASS ancestor (at most ``MAX_DEPTH`` up), else ``-1``."""
        return next((a for a in ancestors(self._m, node) if self._m.kind(a) is Kind.CLASS), -1)

    def _methods(self, cls: int) -> Mapping[str, int]:
        """A CLASS's methods by name, memoised per class (none outside a class)."""
        return cached(self._facts.methods, cls, self._class_methods) if cls >= 0 else EMPTY_MAP

    def _class_methods(self, cls: int) -> Mapping[str, int]:
        """Its methods (``methods_of``: its BODY's FUNCTION children), by declared name."""
        return MappingProxyType({named(self._m, f): f for f in methods_of(self._m, cls)})

    def binds_name(self, key: str) -> bool:
        """0104 WS-D (§4.4 rev 4; D-P (1)): the file binds a name whose glued key is ``key``
        itself, by any spelling ``_self_bound`` reads (never an import or a parameter),
        whether or not ``local`` resolves a call to it (``layout.f(x)`` on an object literal
        is no resolved call). Erring toward a binding only restores the pre-0104 reading;
        a shape binding the name to no callable is none (D-S (6), D-S (7)). The bound names
        are read once per file (O(nodes)), on the first ask."""
        if self._bound_names is None:
            nodes = (node for node in self._self_bound() if node >= 0)
            self._bound_names = frozenset(map(glue, map(self._binding_spelling, nodes)))
        return key in self._bound_names

    def _self_bound(self) -> Iterator[int]:
        """Every node naming where the file binds a name itself to a possible callable (D-P
        (1), D-S (6), D-S (7): never to a constant): each FUNCTION's name (``_function_name``),
        each ASSIGN target (``_assigned``), each object key (``_object_key``), each class or
        struct field (``_fields``), each keyword argument's name (``_keyword``) and each
        reflective binder's member (``_reflected``, its receiver tested by ``_global_object``).
        An import or a parameter is none of these. One pass over six kind indexes."""
        m = self._m
        return chain(
            map(partial(_function_name, m), m.nodes(Kind.FUNCTION)),
            chain.from_iterable(map(partial(_assigned, m), m.nodes(Kind.ASSIGN))),
            map(partial(_object_key, m), m.nodes(Kind.PAIR)),
            chain.from_iterable(map(self._fields, m.nodes(Kind.CLASS))),
            map(partial(_keyword, m), m.nodes(Kind.KWARG)),
            map(partial(_reflected, m, self._global_object), m.nodes(Kind.CALL)),
        )

    def _fields(self, cls: int) -> list[int]:
        """A CLASS's fields, with a value or without, each named by a NAME or a quoted name
        (``_member_names``): among its BODY children (C++) and among their children (a BLOCK's:
        JS, TS, PHP). A struct with no BODY (Go, Rust) names them among its own children, where
        only a field of a function type binds a callable (``_function_typed``, D-S (6)): a
        positional ``layout{f}`` sets it (D-P (1))."""
        m = self._m
        bodies = m.children(cls, Field.BODY)
        if not bodies:
            return _function_typed(m, m.children(cls, Field.NONE))
        nested = (self._member_names(m.children(body)) for body in bodies)
        return [*self._member_names(bodies), *chain.from_iterable(nested)]

    def _member_names(self, nodes: Sequence[int]) -> list[int]:
        """The nodes of ``nodes`` that can name a class member (``_MEMBER_NAMES``), in order, but
        (D-S (7)) a field whose value is a constant (``_assigned_constant``, of the node after
        it: TS/JS ``hash = "";``), and that value, which names nothing; a field with no value,
        or another value, still binds."""
        found: list[int] = []
        pairs = pairwise(chain(nodes, (-1,)))  # each node with the node after it
        for node, value in pairs:
            if self._m.kind(node) not in _MEMBER_NAMES:
                continue
            if self._assigned_constant(node, value):
                next(pairs, None)  # ``value`` is that constant: never read as a name
            else:
                found.append(node)
        return found

    def _assigned_constant(self, name: int, value: int) -> bool:
        """D-S (7): ``value``, the class body node after the field ``name``, is a constant
        (``_constant``) assigned to it: the source between them ends in ``=`` (``hash = "";``,
        ``hash: string = "";``) and holds no ``;`` or line break, so no other member sits
        between (JS ships no ``#private`` name: ``hash; #p = "x"`` holds ``#p``'s value)."""
        if not _constant(self._m, value):
            return False
        between = self._source(self._m.span(name)[1], self._m.span(value)[0]).rstrip()
        return between.endswith("=") and ";" not in between and "\n" not in between

    def _global_object(self, node: int) -> bool:
        """D-S (6): ``node`` is a NAME of a language global the file does not bind (``Object``,
        ``Reflect``, Python's ``object``): no self receiver (``this``, ``self``) and no Def in
        any scope (``_resolve``), so never a local, a parameter or an import."""
        if not is_kind(self._m, node, Kind.NAME):
            return False
        return self._glued(node) not in _SELF_RECEIVERS and not self._resolve(node)

    def _binding_spelling(self, node: int) -> str:
        """The name a ``_self_bound`` node spells: a string's (``_quoted``), else its last
        identifier's (W3); ``""`` for none."""
        if _textual(self._m, node):
            return self._quoted(node)
        return identifier_text(self._m, last_identifier(self._m, node))

    def _quoted(self, node: int) -> str:
        """D-P (1): the identifier a string names a member by (``"hash"``, ``b'hash'``), read
        off its head (``_literal_head``) past any prefix and its quotes; ``""`` for a string
        that is no identifier (``"a b"``) or that is an assigned VALUE (``_after_equals``: a
        TS class body ships a field's quoted key and quoted value alike, ``"kind" = "hash"``)."""
        name = self._literal_head(node).lstrip(_STRING_PREFIX).strip(_QUOTES)
        if IDENTIFIER.fullmatch(name) is None or self._after_equals(node):
            return ""
        return name

    def _after_equals(self, node: int) -> bool:
        """The source just before ``node`` (at most ``_LITERAL_HEAD`` bytes, ``_source``) ends
        in ``=`` past blanks: ``node`` is the value assigned there, never a name."""
        start = self._m.span(node)[0]
        return self._source(max(start - _LITERAL_HEAD, 0), start).rstrip().endswith("=")

    # ── which functions can hold a flow (§8.4) ──

    def reaching_sinks(self) -> frozenset[int]:
        """The FUNCTIONs holding a sink of any family, directly or through their own local
        calls (transitively): the only callees whose summaries can add a candidate. One pass
        over the call sites and one over the reverse local-call edges, memoised (a None
        sentinel, as ``Engine._returns``: an attribute set outside ``__init__``, as
        ``cached_property`` sets one, would make every attribute read of the object slower)."""
        if self._reaching is None:
            self._reaching = self._reached()
        return self._reaching

    def _reached(self) -> frozenset[int]:
        """Module-level code (``function_of == -1``) is no FUNCTION: a sink there reaches no
        callee, and a call to no local FUNCTION (``local == -1``) is no edge."""
        callers = self._callers()
        found = {self._m.function_of(site) for sites in self._sink_sites().values() for site in sites}
        work = list(found)
        while work:
            fresh = callers.get(work.pop(), set()) - found
            found |= fresh
            work.extend(fresh)
        found.discard(-1)
        return frozenset(found)

    def called(self) -> Collection[int]:
        """The local FUNCTIONs some same-file call site resolves to (``local``): D23-d's
        entry test reads it (A47), §8.4's reach its edges."""
        return self._callers().keys()

    def _callers(self) -> dict[int, set[int]]:
        """The reverse local-call edges: each local FUNCTION's calling FUNCTIONs (``-1`` for
        module level), built once."""
        if self._calling is None:
            self._calling = {}
            for site in self._local_sites():
                self._calling.setdefault(self.local(site), set()).add(self._m.function_of(site))
        return self._calling

    # ── sinks (§8.5) ──

    def sink_args(self, site: int, family: str) -> tuple[int, ...]:
        """The site's ``family`` sink arguments (§8.5), empty when it is no such sink. A
        local def is no sink; a builtin's family set replaces the word classification (an
        EMPTY set is no sink at all, P4/R5)."""
        return cached(self._facts.sinks, site, self._sinks).get(family, _NONE)

    def _sinks(self, site: int) -> Mapping[str, tuple[int, ...]]:
        if not self._sink_side(site) or self.local(site) >= 0:
            return EMPTY_MAP
        builtin = self.builtin(site)
        return _by_family(self._builtin_sinks(site, builtin) if builtin else self._word_sinks(site))

    def _sink_side(self, site: int) -> bool:
        """What every sink row needs (``_SINK_SIDE``): a sink-side key or a strong prefix, or
        an import-aliased R-L ``$`` callee (read last: the set holds every other ``$``)."""
        key = self.key(site)
        return key in _SINK_SIDE or key.startswith(_STRONG_PREFIXES) or self._dollar(site)

    def _dollar(self, site: int) -> bool:
        """R-L: the callee NAME is ``$``, tested on the raw NAME (gluing would erase it)."""
        return self._m.ident(self.callee(site)) == _TEMPLATE_SHELL

    def _builtin_sinks(self, site: int, builtin: Builtin) -> Iterator[tuple[str, tuple[int, ...]]]:
        """W5, L9: a builtin's positions per family, only when its ``when`` holds."""
        if not self._when(site, builtin.when):
            return
        for family in builtin.families:
            yield family, self._builtin_args(site, builtin, family)

    def _builtin_args(self, site: int, builtin: Builtin, family: str) -> tuple[int, ...]:
        """The command row's program position with what R-M and ``shell=True`` add (§8.5),
        else the family's positions (L9)."""
        if family == "command":
            return self._command_args(site)
        return _select(self.args(site), builtin.args_for(family))

    def _when(self, site: int, when: tuple[int, str] | None) -> bool:
        """W5: the argument at the position is a NAME whose glued text is the key."""
        if when is None:
            return True
        position, key = when
        held = self.args(site)[position : position + 1]
        return any(is_kind(self._m, n, Kind.NAME) and self._glued(n) == key for n in held)

    def _word_sinks(self, site: int) -> Iterator[tuple[str, tuple[int, ...]]]:
        """Each family's word-classified sink arguments (§8.5), in ``FAMILIES`` order."""
        return ((family, _WORD_ROWS[family](self, site)) for family in FAMILIES)

    # ── path (§8.5; L9, W14, R10) ──

    def _path_args(self, site: int) -> tuple[int, ...]:
        """A path sink key, a synchronous twin's by its stem (A44 (1) (e)), that names a file
        operation (``_file_operation``, A47 (2) (i)): its arguments."""
        key = path_sink_key(self.key(site))
        if not key or not self._file_operation(site, key):
            return _NONE
        args = self.args(site)
        if key in TWO_PATH_SINKS:
            return tuple(args)  # R10
        return self._path_default(site, key, args)

    def _path_default(self, site: int, key: str, args: Sequence[int]) -> tuple[int, ...]:
        """A one-path sink's argument 0 and its path keyword arguments (L9's default); none
        for a write-style key called with one positional argument (W14: it is the data)."""
        if key in WRITE_SINKS and len(args) == 1:
            return _NONE
        return _unique(chain(args[:1], self._named(site, PATH_KWARGS)))

    def _named(self, site: int, names: frozenset[str]) -> Iterator[int]:
        return (value for name, value in self.kwargs(site).items() if glue(name) in names)

    # ── file-system evidence (A47 (2) (i)) ──

    def _file_operation(self, site: int, key: str) -> bool:
        """A path key outside ``GENERIC_PATH_VERBS`` names a file operation by itself; a
        generic verb only with file-system evidence (``_file_system_evidence``). A profile
        builtin decides before this row is read (W5, ``_sinks``: Go's ``copy``, C's ``read``)."""
        return key not in GENERIC_PATH_VERBS or self._file_system_evidence(site)

    def _file_system_evidence(self, site: int) -> bool:
        """A bare call to a language global (``_language_global``), or a ``FILE_SYSTEM_WORDS``
        word in the callee chain (W3 qualifiers: ``std::filesystem::remove``), the receiver
        chain (``Files.copy``) or the whole module path of the binding's import (``_evidence``:
        ``node:fs/promises``, ``import shutil as sh``). Read once per site,
        inside its memoised sink answer: ``MAX_CHAIN`` identifiers a chain, ``MAX_ARG_NAMES``
        Defs and ``_LITERAL_HEAD`` literal bytes at most."""
        if self._language_global(site):
            return True
        return self._evidence(site, self.chain_words(self.callee(site)), FILE_SYSTEM_WORDS)

    def _language_global(self, site: int) -> bool:
        """A bare call to a name no Def binds (Python ``open``, PHP ``rename``, C ``remove``):
        a parameter or a value the file binds is no language global."""
        return self._bare_library(site) and not self._resolve(self.callee(site))

    def _predeclared(self, site: int) -> bool:
        """0104 WS-H H1 (A56): a call to one of the language's predeclared functions the file
        does not rebind (``PREDECLARED_CALLS``: Go ``delete``), by the callee's exact text, as
        Go identifiers are case-sensitive (an exported ``Delete`` is never the builtin)."""
        callee = self.callee(site)
        names = PREDECLARED_CALLS.get(self._m.language, NO_WORDS)
        return self._m.ident(callee) in names and not self._resolve(callee)

    def _bare_library(self, site: int) -> bool:
        """A receiver-less call that may name a library API: never in a language whose library
        calls are package-qualified (``QUALIFIED_CALL_LANGUAGES``, 0104 WS-H H3)."""
        return self.receiver(site) < 0 and self._m.language not in QUALIFIED_CALL_LANGUAGES

    # ── the module an import binding names (A44 (1) (c), A47 (2) (i)) ──

    def _evidence(self, site: int, own: Iterable[str], concept: frozenset[str]) -> bool:
        """A ``concept`` word in ``own`` (the callee's words), the receiver chain or the whole
        module path of the binding's import (``_binding``, ``_module_words``): the one reading
        (c)'s process evidence and (i)'s file-system evidence share (A47 (6)(h))."""
        module = self._module_words(self._binding(site))
        return not concept.isdisjoint(chain(own, self._receiver_words(site), module))

    def _binding(self, site: int) -> int:
        """The node whose import binding names the site's module: the bare callee, else the
        NAME the receiver chain starts at (``chain_root``: ``fsp`` of ``fsp.promises.open``)."""
        holder = self.receiver(site)
        return self.callee(site) if holder < 0 else chain_root(self._m, holder)[1]

    def _module_words(self, node: int) -> Iterator[str]:
        """The words of the module path of each import Def the NAME ``node`` resolves to
        (``_import_words``; a MEMBER resolves to none, so ``_evidence`` passes its chain's
        root, ``_binding``): at most ``MAX_ARG_NAMES`` Defs."""
        defs = self._resolve(node)[:MAX_ARG_NAMES] if node >= 0 else ()
        return chain.from_iterable(map(self._import_words, defs))

    def _import_words(self, d: Def) -> Iterable[str]:
        """The words of the WHOLE module path a Def binds from (A47 (2) (i)): an IMPORT's module
        (``scope.module_of``: ``"node:fs/promises"`` -> node, fs, promises; Python ``from
        tools.process import run`` -> tools, process), or an import call's module literal
        (``require("fs-extra")``)."""
        if d.value is None:
            return ()
        if d.kind != "import":
            return self._required_words(d.value)
        return self._module_path_words(module_of(self._m, d))

    def _module_path_words(self, module: int) -> Iterable[str]:
        """A module node's words: a string literal's by its head (``_literal_words``), a dotted
        name's by its chain identifiers (``chain_words``, memoised); none for no module node (a
        Java or PHP import names its module by no SOURCE child)."""
        if module < 0:
            return ()
        literal = is_kind(self._m, module, Kind.LITERAL)
        return self._literal_words(module) if literal else self.chain_words(module)

    def _required_words(self, value: int) -> tuple[str, ...]:
        """W6's import call (``scope.import_call``): the words of its module literal
        (``_literal_words``); none for any other value."""
        if not import_call(self._m, value):
            return ()
        return self._literal_words(next(iter(self._m.args(value)), -1))

    def _literal_words(self, node: int) -> tuple[str, ...]:
        """The words of a module LITERAL's head (``_literal_head``); none for any other node."""
        return words(self._literal_head(node)) if is_kind(self._m, node, Kind.LITERAL) else ()

    # ── request (§8.5; L8, W10, R-V) ──

    def _request_args(self, site: int) -> tuple[int, ...]:
        key = self.key(site)
        carrier = self._carrier(site, key)
        if not self._request_sink(site, key, carrier):
            return _NONE
        carried = self._carried(site, key) if carrier else ()
        return _unique(chain(self._url_positional(site, key), self._url_named(site), carried))

    def _request_sink(self, site: int, key: str, carrier: bool) -> bool:
        """A request word or an R-V carrier (§8.5), on a receiver like an HTTP client
        (``_client_like``, A44 (1) (a))."""
        return (carrier or self._request_word(key)) and self._client_like(site, key)

    def _url_named(self, site: int) -> Iterator[int]:
        """W10: the values of the KWARGs and OBJECT-literal PAIRs named like a URL."""
        return chain(self._named(site, URL_KWARGS), self._url_pairs(site))

    # ── HTTP-client evidence (A44 (1) (a)) ──

    def _client_like(self, site: int, key: str) -> bool:
        """A receiver that is no collection construction (one hop: ``_collection_value``), and
        for a generic verb HTTP-client evidence (``_client_evidence``): an in-memory map, set
        or literal is no HTTP client."""
        if self._receiver_is(site, self._collection_value):
            return False
        return key not in GENERIC_REQUEST_VERBS or self._client_evidence(site, key)

    def _client_evidence(self, site: int, key: str) -> bool:
        """No receiver (a module's own function counts as none), a request API concept in the
        receiver chain, or a URL-shaped argument."""
        api = self._receiver_meets
        return self._free_call(site) or api(site, REQUEST_API_WORDS) or self._url_shaped(site, key)

    def _free_call(self, site: int) -> bool:
        """A bare call that is no predeclared builtin (``_predeclared``, 0104 WS-H H1), or one
        on a NAME a whole-module import binds (``import requests``: ``scope.bound_source``)."""
        holder = self.receiver(site)
        if holder < 0:
            return not self._predeclared(site)
        return any(bound_source(self._m, d) >= 0 for d in self._arg_defs(holder))

    def _url_shaped(self, site: int, key: str) -> bool:
        """A KWARG or PAIR named like a URL, or a positional URL argument that is URL-shaped
        (``_url_value``: a scheme, or URL words)."""
        named = next(self._url_named(site), -1) >= 0
        return named or any(map(self._url_value, self._url_positional(site, key)))

    def _url_value(self, node: int) -> bool:
        """A LITERAL or TEMPLATE carrying ``://`` (``_scheme``); else the last identifier of
        ``node`` — or of its first operand (``&q.url``, ``BASE_URL + p``) — has a
        ``URL_SHAPE_WORDS`` word."""
        if _textual(self._m, node):
            return self._scheme(node)
        operand = node if self._m.kind(node) in _NAMED_VALUES else _first_child(self._m, node)
        return hits((identifier_text(self._m, last_identifier(self._m, operand)),), URL_SHAPE_WORDS)

    def _scheme(self, node: int) -> bool:
        """The literal's head (``_literal_head``) holds ``://``."""
        return _SCHEME in self._literal_head(node)

    def _literal_head(self, node: int) -> str:
        """The first ``_LITERAL_HEAD`` bytes of a literal's source, read from the parsed buffer:
        a string's value never ships in the model (D16), so its few leading bytes are read
        where it stands and kept nowhere (a scheme, a module path, a quoted name)."""
        start, end = self._m.span(node)
        return self._source(start, min(end, start + _LITERAL_HEAD))

    def _source(self, start: int, end: int) -> str:
        """The parsed buffer's bytes ``start:end`` as text (``_buffer``): the one read of the
        source the model leaves out (D16), kept nowhere."""
        part = self._buffer()[start:end]
        return part if isinstance(part, str) else part.decode("utf-8", "replace")

    def _buffer(self) -> str | bytes:
        """The parsed buffer (``parsed_buffer``), made on the first ask."""
        if self._parsed is None:
            self._parsed = parsed_buffer(self._m.nl_lines.text)
        return self._parsed

    def _collection_value(self, node: int) -> bool:
        """An OBJECT or ARRAY literal, or a CALL whose callee's last word is a
        ``COLLECTION_WORDS`` concept (``new Map()``, ``new WeakSet()``, ``dict()``)."""
        kind = self._m.kind(node)
        if kind is not Kind.CALL:
            return kind in _LITERAL_COLLECTIONS
        found = words(callee_text(self._m, node))
        return bool(found) and found[-1] in COLLECTION_WORDS

    def _url_positional(self, site: int, key: str) -> tuple[int, ...]:
        """A request sink's argument 0, none for a key that takes no positional URL."""
        return _NONE if key in REQUEST_SINK_NO_POSITIONAL else tuple(self.args(site)[:1])

    def _request_word(self, key: str) -> bool:
        """A request sink word; the bare ``open`` only in a browser-capable profile (L8)."""
        return key in SINK_WORDS["request"] and (key not in BROWSER_REQUEST_KEYS or self._browser)

    def _carrier(self, site: int, key: str) -> bool:
        """R-V: a request terminal on a receiver whose chain words meet the carriers."""
        return key in REQUEST_TERMINAL_WORDS and self._receiver_meets(site, REQUEST_CARRIER_WORDS)

    def _carried(self, site: int, key: str) -> tuple[int, ...]:
        """R-V's receiver, and for a no-positional key every positional argument that is a
        carrier itself or a NAME whose reaching Defs' RHS chains are (W10)."""
        args = self.args(site) if key in REQUEST_SINK_NO_POSITIONAL else ()
        return (self.receiver(site), *(a for a in args if self._carries(a)))

    def _carries(self, arg: int) -> bool:
        """W10: a carrier chain itself, or a NAME whose reaching Defs' RHS chains are."""
        return self._one_hop(arg, self._carrier_chain)

    def _one_hop(self, arg: int, test: Callable[[int], bool]) -> bool:
        """``test`` holds of the argument itself, or of a reaching Def's value of a NAME
        argument (``_arg_defs``): one hop, never deeper (W10; D25 (b)'s ``built``)."""
        return test(arg) or any(test(d.value) for d in self._arg_defs(arg) if d.value is not None)

    def _arg_defs(self, arg: int) -> Sequence[Def]:
        """W10: the Defs reaching a NAME argument (at most ``MAX_ARG_NAMES``); none for any
        other argument."""
        return self._resolve(arg)[:MAX_ARG_NAMES] if self._m.kind(arg) is Kind.NAME else ()

    def _carrier_chain(self, node: int) -> bool:
        return not self.chain_words(node).isdisjoint(REQUEST_CARRIER_WORDS)

    # ── the receiver's evidence (R-V, A44 (1) (a), (c)) ──

    def _receiver_words(self, site: int) -> frozenset[str]:
        """The receiver's chain words (``chain_words``, memoised); none for a bare call."""
        holder = self.receiver(site)
        return self.chain_words(holder) if holder >= 0 else NO_WORDS

    def _receiver_meets(self, site: int, lexicon: frozenset[str]) -> bool:
        """The receiver's chain words meet ``lexicon``: never for a bare call."""
        return not self._receiver_words(site).isdisjoint(lexicon)

    def _receiver_is(self, site: int, test: Callable[[int], bool]) -> bool:
        """``test`` holds of the receiver, or of a reaching Def's value of a NAME receiver
        (``_one_hop``): never for a bare call."""
        holder = self.receiver(site)
        return holder >= 0 and self._one_hop(holder, test)

    def _receiver_all(self, site: int, test: Callable[[int], bool]) -> bool:
        """``test`` holds of the receiver on every path (``_every_hop``, 0105 E3): never for a
        bare call, nor for a NAME receiver whose Defs are undecided (E5)."""
        holder = self.receiver(site)
        return holder >= 0 and self._every_hop(holder, test)

    def _url_pairs(self, site: int) -> Iterator[int]:
        """W10: the values of the OBJECT-literal PAIRs named like a URL, in any argument."""
        objects = of_kind(self._m, self.args(site), Kind.OBJECT)
        return (v for o in objects for v in self._url_values(o))

    def _url_values(self, obj: int) -> list[int]:
        pairs = (p for p in kids_of(self._m, obj, Kind.PAIR) if self._glued(first(self._m, p, Field.KEY)) in URL_KWARGS)
        return [first(self._m, p, Field.VALUE) for p in pairs]

    # ── command (§8.5; L2, L3, L7, R-L, R-M, R-N, W15 (a)) ──

    def _command_sink(self, site: int) -> bool:
        """A command site with a class (``command_class``, feature 0105): R-L (``$`` with a
        TEMPLATE), R-N (``_strong_sink``) or a weak key with a strengthener, unless an exit
        takes it."""
        return self.command_class(site) is not None

    def _keyed_command(self, site: int) -> bool:
        return self._strong_sink(site) or (self.key(site) in COMMAND_WEAK and self._strengthened(site))

    def _strong_sink(self, site: int) -> bool:
        """R-N under L2 (``_strong``), narrowed by A44 (1) (c): an exact ``COMMAND_STRONG``
        key or a single-word identifier, else leading words gluing to a strong key exactly
        with process evidence (``_process_evidence``)."""
        if not Calls._strong(self.key(site)):
            return False
        return self._single_word(site) or (command_lead(self.ident(site)) and self._process_evidence(site))

    def _single_word(self, site: int) -> bool:
        """An exact ``COMMAND_STRONG`` key (``checkoutput``) or its synchronous twin (``execsync``,
        (e)'s suffix reading), or an identifier of one word (``execa``)."""
        exact = bool(sync_twin(self.key(site), COMMAND_STRONG))
        return exact or len(words(self.ident(site))) <= 1

    def _process_evidence(self, site: int) -> bool:
        """A44 (1) (c): a ``PROCESS_WORDS`` concept in the callee's own words, its receiver
        chain or the whole module path of the binding's import (``_evidence``: ``import {
        execSync } from "child_process"``, ``cp.execFile`` with ``const cp =
        require("child_process")``, ``from tools.process import run``)."""
        return self._evidence(site, words(self.ident(site)), PROCESS_WORDS)

    def _regex(self, node: int) -> bool:
        """A regex literal (R3's catch-all literal class, ``OTHER_LITERAL_CLASS``), or a CALL
        whose callee chain carries a ``REGEX_WORDS`` concept, by a word or glued (``new
        RegExp(...)``, ``re.compile``)."""
        kind = self._m.kind(node)
        if kind is Kind.LITERAL:
            return self._m.literal(node).kind == OTHER_LITERAL_CLASS
        return kind is Kind.CALL and any(map(_regex_name, chain_names(self._m, node)))

    def _command_word_args(self, site: int) -> tuple[int, ...]:
        """A word-classified command sink's arguments (§8.5): from the program at position 0
        (``_program``: the site names no builtin)."""
        return self._command_args(site) if self._command_sink(site) else _NONE

    def _template_shell(self, site: int) -> bool:
        """R-L: the callee NAME ``$`` with a TEMPLATE argument — a tagged template ships its
        TEMPLATE as the call's ARGS itself, whose substitutions are then the arguments."""
        if not self._dollar(site):
            return False
        held = (*self._m.children(site, Field.ARGS), *self.args(site))
        return any(self._m.kind(a) is Kind.TEMPLATE for a in held)

    @staticmethod
    def _strong(key: str) -> bool:
        """R-N under L2: a COMMAND_STRONG prefix, and no exact weak or non-command key."""
        return bool(key) and key.startswith(_STRONG_PREFIXES) and key not in EXACT_NON_STRONG

    def _strengthened(self, site: int) -> bool:
        """A KWARG ``shell`` literally true, or a receiver chain naming a command receiver."""
        return self._receiver_meets(site, COMMAND_RECEIVER_WORDS) or self._shell_true(site)

    def _shell_true(self, site: int) -> bool:
        value = self.kwargs(site).get(SHELL_KWARG, -1)
        return value >= 0 and self._m.literal(value).value == _LITERAL_TRUE

    def _command_args(self, site: int) -> tuple[int, ...]:
        """The program position (``_program``; unless an ARRAY literal) and every element after
        an R-M interpreter + flag of the argument sequence (L3, L7) — the interpreter literal
        itself then carries nothing and is left out; every positional argument with a literal
        ``shell=True`` or a ``shell``/``system`` key."""
        head = self._program_arg(site)
        if head < 0:
            return _NONE
        shelled = self._shelled(site)
        positioned = () if shelled or self._m.kind(head) is Kind.ARRAY else (head,)
        return _unique(chain(positioned, shelled, self._everything(site)))

    def _shelled(self, site: int) -> Sequence[int]:
        """L3, L7 (R-M): the elements after an interpreter + flag of the argument sequence from
        the program position (``_program``) on — the positional arguments, then the builder
        chain's, each ARRAY literal flattened once (W15 (a)) — else none. Memoised per site:
        the sink arguments and ``shell_arg`` read the one answer."""
        return cached(self._facts.shelled, site, self._after_program)

    def _after_program(self, site: int) -> Sequence[int]:
        sequence = [*self._flat(self.args(site)[self._program(site) :]), *self._builder_args(site)]
        return self._after_flag(sequence)

    def _program(self, site: int) -> int:
        """The command row's program position: a builtin's (W5), else argument 0 — the row
        ``_sinks`` dispatches to (``_builtin_args``, ``_command_word_args``)."""
        builtin = self.builtin(site)
        return builtin.program if builtin else 0

    def _program_arg(self, site: int) -> int:
        """The argument at the command row's program position (``_program``), ``-1`` when the
        call has none there."""
        args = self.args(site)
        program = self._program(site)
        return args[program] if program < len(args) else -1

    def program_arg(self, site: int) -> int:
        """The node WS-S reads statement text from (``_statement_text``): the argument at the
        program position (``_program_arg``), ``-1`` when the call has none there. The flow
        pass records its span on each command flow (``Flow.program_span``; feature 0105, LLD
        §4.4)."""
        return self._program_arg(site)

    # ── the command class (feature 0105, LLD §4.1; E2, E3, E5) ──

    def command_class(self, site: int) -> str | None:
        """The site's command class, memoised: the first ``_CLASS_RULES`` row whose test holds,
        ``PROCESS`` when none does; None for a call that is no command site (``_command_site``)
        or whose receiver runs no process (an exit)."""
        return cached(self._facts.classes, site, self._classify)

    def _classify(self, site: int) -> str | None:
        if not self._command_site(site):
            return None
        return next((cls for test, cls in _CLASS_RULES if test(self, site)), PROCESS)

    def flow_class(self, site: int) -> str:
        """``Flow.command_class`` of every ``command`` flow at ``site`` (feature 0105, LLD
        §4.4): the site's class when it is ``UNPROVEN``, ``TEXT`` or ``STORE``, else ``""`` (a
        process, a builtin and none), so each flow goes to the rule E4 gives its class
        (``consume``)."""
        found = self.command_class(site)
        return found if found in _FLOW_CLASSES else ""

    def _command_site(self, site: int) -> bool:
        """A command-keyed call: one whose callee fixes a process (``_fixed_process``), R-N
        or a strengthened weak key (``_keyed_command``)."""
        return self._fixed_process(site) or self._keyed_command(site)

    def _fixed_process(self, site: int) -> bool:
        """R-L's template shell, or a command builtin of the profile's own table: a process
        whatever the receiver."""
        return self._template_shell(site) or self._command_builtin(site)

    def _command_builtin(self, site: int) -> bool:
        """The site names a profile ``Builtin`` of the ``command`` family (``builtin``)."""
        builtin = self.builtin(site)
        return builtin is not None and "command" in builtin.families

    def _process_bound(self, site: int) -> bool:
        """E2: process evidence outranks every later row (the regex exit, the two re-labels
        and WS-D's narrowing): ``_process_evidence``, a literal ``shell=True``, or a
        ``PROCESS_WORDS`` word in the receiver's binding on any path (``_bound_meets``).
        ``procDb.exec(q)`` is a process call, never a data store."""
        evidence = self._process_evidence(site) or self._shell_true(site)
        return evidence or self._bound_meets(site, PROCESS_WORDS)

    def _bound_meets(self, site: int, lexicon: frozenset[str]) -> bool:
        """``lexicon`` meets the receiver's binding (``_value_words``) on any path: the
        receiver itself or one of its first ``MAX_ARG_NAMES`` Defs' values (``_receiver_is``)."""
        return self._receiver_is(site, partial(self._meets, lexicon=lexicon))

    def _bound_all(self, site: int, lexicon: frozenset[str]) -> bool:
        """E3: ``lexicon`` meets the receiver's binding on every path (``_receiver_all``)."""
        return self._receiver_all(site, partial(self._meets, lexicon=lexicon))

    def _meets(self, node: int, lexicon: frozenset[str]) -> bool:
        return not self._value_words(node).isdisjoint(lexicon)

    def _value_words(self, node: int) -> frozenset[str]:
        """The words a binding gives its value: a PARAM's type words (``annotation_words``), a
        CALL's chain words (``chain_words``); none for anything else, a NAME included."""
        kind = self._m.kind(node)
        if kind is Kind.PARAM:
            return self.annotation_words(node)[1]
        return self.chain_words(node) if kind is Kind.CALL else NO_WORDS

    def _every_hop(self, node: int, test: Callable[[int], bool]) -> bool:
        """E3: ``test`` holds of every value ``node`` reaches (``_reach``); never of an
        undecided NAME (E5)."""
        values = self._reach(node)
        return values is not None and all(map(test, values))

    def _reach(self, node: int) -> tuple[int, ...] | None:
        """``node`` itself, or for a NAME the values of all its reaching Defs, one hop, when
        they are decided (``_decided``; None when not). At most ``MAX_ARG_NAMES + 1`` Defs are
        read: one past the cap is already too many. A NAME is never tested itself: no test
        ``_every_hop`` is given holds of one."""
        if self._m.kind(node) is not Kind.NAME:
            return (node,)
        return _decided([d.value for d in self._resolve(node)[: MAX_ARG_NAMES + 1]])

    def _regex_receiver(self, site: int) -> bool:
        """The regex exit (A44 (1) (c)): the receiver is a regex (``_regex``) on every path
        (E3) — a regex literal or construction itself, or a NAME every reaching Def of which
        binds one (``_receiver_all``) — or it is named for one (``_regex_named``, 0105 WS-C);
        never a bare call (no receiver, no name)."""
        return self._receiver_all(site, self._regex) or self._regex_named(self.receiver(site))

    def _regex_named(self, holder: int) -> bool:
        """0105 WS-C: the receiver's own last identifier, glued, is a ``REGEX_WORDS`` word
        (``RegExp`` -> ``regexp``), or its head word is (``_head_word``: ``entry.regex``,
        ``cfg.routeRegex``; never ``reRun`` or ``patternRunner``), whatever its binding says.
        A bare call's ``-1`` has no identifier (``""``), so it is never named for one."""
        name = identifier_text(self._m, last_identifier(self._m, holder))
        return glue(name) in REGEX_WORDS or _head_word(name) in REGEX_WORDS

    def _data_store(self, site: int) -> bool:
        """0105 WS-A: the receiver carries a ``DATA_STORE_WORDS`` concept — (a) in its chain
        words (``db.exec(sql)``), or (b)-(c) in its binding on every path (``_bound_all``, E3):
        the declared type of the parameter a NAME receiver binds (``h *sql.DB``), the chain
        words of the call it binds (``t := conn.Begin()``) or of a call receiver itself. A
        re-label (``STORE``), no longer the base exit (A44 (1) (c))."""
        chained = self._receiver_meets(site, DATA_STORE_WORDS)
        return chained or self._bound_all(site, DATA_STORE_WORDS)

    def _statement_text(self, site: int) -> bool:
        """0105 WS-S: statement text on a value receiver with no command evidence
        (``_value_without_evidence``): every value one hop from the program argument (E3) opens
        one SQL statement (``_opens_statement``). A bare call is the language's process API,
        never statement text."""
        arg = self._program_arg(site)
        value = arg >= 0 and self._value_without_evidence(site)
        return value and self._every_hop(arg, self._opens_statement)

    def _opens_statement(self, node: int) -> bool:
        """A built value (a BINOP or TEMPLATE) whose leading literal (``_leading_leaf``) opens
        exactly one SQL statement at its head (``opens_one_statement``): anchored at offset 0,
        with no ``;``, so ``"psql -c '...'" + x`` and ``"DELETE FROM t; " + x`` open none."""
        leaf = self._leading_leaf(node) if self._built_node(node) else -1
        return leaf >= 0 and opens_one_statement(self._statement_head(leaf))

    def _leading_leaf(self, node: int) -> int:
        """The leaf a built value starts with: at most ``MAX_SPINE`` BINOP left operands down,
        the node reached when it is a LITERAL or TEMPLATE (``_textual``), else ``-1``."""
        for _ in range(MAX_SPINE):
            if not is_kind(self._m, node, Kind.BINOP):
                break
            node = _first_child(self._m, node)
        return node if _textual(self._m, node) else -1

    def _statement_head(self, leaf: int) -> str:
        """The leaf's first ``MAX_STATEMENT_HEAD`` source bytes (``_source``) as a statement
        would open them (``statement_head``): read where they stand and kept nowhere."""
        start, end = self._m.span(leaf)
        return statement_head(self._source(start, min(end, start + MAX_STATEMENT_HEAD)))

    def _value_receiver(self, site: int) -> bool:
        """0105 E1: the receiver is a value, never a namespace — a chain rooted at no NAME (a
        call result, a literal, a ``new``) or at a NAME that names one (``_value_name``); never
        a bare call."""
        holder = self.receiver(site)
        if holder < 0:
            return False
        root = chain_root(self._m, holder)[1]
        return root < 0 or self._value_name(root)

    def _value_name(self, root: int) -> bool:
        """E1 under E5: with no reaching Def, a NAME is a value only as a self receiver (``this``,
        ``$this``; ``_global_object`` reads every other one as a global or a namespace); else
        when its Defs are decided (``_reach``) and none binds a namespace (``_namespace_def``)."""
        defs = self._resolve(root)
        if not defs:
            return not self._global_object(root)
        return self._reach(root) is not None and not any(map(self._namespace_def, defs))

    def _namespace_def(self, d: Def) -> bool:
        """E1: an import Def binds a namespace when it is a whole-module import
        (``bound_source``) or its language reads every import as one (no ``value_imports``: a
        Go package or cgo ``C``, a Java type, a PHP class, a Rust, C or C++ path)."""
        return d.kind == "import" and (not self._value_imports or bound_source(self._m, d) >= 0)

    def _value_without_evidence(self, site: int) -> bool:
        """0105 WS-S and WS-D: the receiver is a value (``_value_receiver``, E1) with no command
        evidence (``_command_evidence``)."""
        return self._value_receiver(site) and not self._command_evidence(site)

    # shell=True: unreachable today, E2 tests it first; defence in depth (feature 0105, LLD §3.3)
    def _command_evidence(self, site: int) -> bool:
        """0105 WS-S: a literal ``shell=True``, or a ``_COMMAND_EVIDENCE_WORDS`` word in the
        receiver chain or the binding's module path (``_evidence``) or in the receiver's binding
        on any path (``_bound_meets``). The callee's own words are not read."""
        evidence = self._shell_true(site) or self._evidence(site, (), _COMMAND_EVIDENCE_WORDS)
        return evidence or self._bound_meets(site, _COMMAND_EVIDENCE_WORDS)

    def _bound_key_without_evidence(self, site: int) -> bool:
        """0105 WS-D: a ``COMMAND_RECEIVER_BOUND_KEYS`` key (``palette.system(text)``) on a value
        receiver with no command evidence (``_value_without_evidence``, as WS-S reads it): a
        narrowing (``UNPROVEN``, D-12), never an exit. A bare call and a namespace receiver
        (``std::system``, ``posix.system``) stay a process."""
        keyed = self.key(site) in COMMAND_RECEIVER_BOUND_KEYS
        return keyed and self._value_without_evidence(site)

    # ── the command parameter heuristic's facts (D25, A42 (1); §8.5) ──

    def shell_arg(self, site: int, arg: int) -> bool:
        """D25 (b)'s shell half: the command sink ``site`` interprets ``arg`` through a shell
        by the command row's existing tables — every positional argument under a literal
        ``shell=True``, a ``shell``/``system`` key or an R-L template, or ``arg`` after an R-M
        interpreter + flag (L3)."""
        return self._shell_all(site) or arg in self._shelled(site)

    def built(self, arg: int) -> bool:
        """D25 (b)'s built half: ``arg`` is a BINOP or TEMPLATE, or a NAME one of whose reaching
        Defs' value is — one hop, never deeper (``_one_hop``)."""
        return self._one_hop(arg, self._built_node)

    def _built_node(self, node: int) -> bool:
        return self._m.kind(node) in _BUILT

    def builtin_program(self, site: int, arg: int) -> bool:
        """D25 (b)'s builtin half (A43 (1)): ``arg`` is the whole command of a profile builtin
        process API — the site names a command ``Builtin`` of the profile's own table (§6.3:
        Java ``new ProcessBuilder(cmd)``, Rust ``Command::new(cmd)``, C ``posix_spawn``) and
        ``arg`` sits at its program position (``_program_arg``). The table decides; no key is
        named here."""
        return self._command_builtin(site) and self._program_arg(site) == arg

    def _flat(self, nodes: Sequence[int]) -> Iterator[int]:
        """W15 (a): ``nodes`` with each ARRAY literal flattened once."""
        for node in nodes:
            yield from (self._m.children(node, Field.NONE) if self._m.kind(node) is Kind.ARRAY else (node,))

    def _builder_args(self, site: int) -> Iterator[int]:
        """W15 (a): the ``.arg`` / ``.args`` arguments of the builder chain above ``site``, in
        chain order (each ARRAY literal flattened once), at most ``MAX_CHAIN`` links."""
        for link in self._builder_links(site):
            if self.key(link) in BUILDER_ARG_KEYS:
                yield from self._flat(self.args(link))

    def _builder_links(self, site: int) -> Iterator[int]:
        """The CALLs of the builder chain above ``site``, in chain order: each next link
        while its key is a ``COMMAND_BUILDER_WORDS`` one, at most ``MAX_CHAIN`` of them."""
        current = site
        for _ in range(MAX_CHAIN):
            current = self._next_link(current)
            if current < 0 or self.key(current) not in COMMAND_BUILDER_WORDS:
                return
            yield current

    def _next_link(self, call: int) -> int:
        """The CALL a builder chain continues to from ``call`` (``call.next(...)``), else -1."""
        parent = self._m.parent(call)
        if parent < 0 or self._m.field(call) is not Field.OBJECT:
            return -1
        return parent if self._m.kind(parent) is Kind.CALL else self._called(parent)

    def _called(self, member: int) -> int:
        """The CALL whose CALLEE is the MEMBER ``member`` (``x.next`` in ``x.next(...)``)."""
        callee_of = self._m.kind(member) is Kind.MEMBER and self._m.field(member) is Field.CALLEE
        return self._m.parent(member) if callee_of else -1

    def _after_flag(self, sequence: Sequence[int]) -> Sequence[int]:
        """L3 (R-M): every element after the first FLAG_LITERALS literal, when the program
        (the sequence's first element) is a SHELL_INTERPRETERS literal; else none."""
        if not sequence or not self._literal_in(sequence[0], SHELL_INTERPRETERS):
            return _NONE
        return tuple(sequence[self._flag_end(sequence) :])

    def _flag_end(self, sequence: Sequence[int]) -> int:
        """One past the first ``FLAG_LITERALS`` literal after the program (past the end when
        there is none)."""
        flags = (i for i, n in enumerate(sequence[1:], 1) if self._literal_in(n, FLAG_LITERALS))
        return next(flags, len(sequence)) + 1

    def _literal_in(self, node: int, values: frozenset[str]) -> bool:
        return self._m.kind(node) is Kind.LITERAL and (self._m.ident(node) or "").lower() in values

    def _everything(self, site: int) -> Sequence[int]:
        """§8.5: every positional argument under ``shell=True`` or a shell/system key, and
        every substitution of an R-L template."""
        return self.args(site) if self._shell_all(site) else _NONE

    def _shell_all(self, site: int) -> bool:
        """§8.5: the site interprets every positional argument through a shell — a literal
        ``shell=True``, a ``shell``/``system`` key, or an R-L template."""
        every = self._shell_true(site) or self.key(site).startswith(SHELL_PREFIXES)
        return every or self._template_shell(site)


# A family's word-classified sink row (§8.5): the rows ``_word_sinks`` reads, one per family.
_WORD_ROWS: Mapping[str, Callable[[Calls, int], tuple[int, ...]]] = MappingProxyType({
    "path": Calls._path_args,
    "request": Calls._request_args,
    "command": Calls._command_word_args,
})
# A command site's class (feature 0105, LLD §4.1): the first row whose test holds
# (``Calls._classify``; ``PROCESS`` when none does). A process the callee fixes, then E2's
# process evidence, outrank the regex exit (a regex receiver, on every path (E3) or by its
# name: WS-C) and the two re-labels: a data-store receiver by its chain words or its binding on
# every path (WS-A (a)-(c)), then statement text (WS-S). Last, a receiver-bound key on a value
# receiver with no command evidence (WS-D) is a narrowing: its flows stay CWE-78 with a real
# external origin only.
_CLASS_RULES: tuple[tuple[Callable[[Calls, int], bool], str | None], ...] = (
    (Calls._fixed_process, PROCESS),
    (Calls._process_bound, PROCESS),
    (Calls._regex_receiver, None),
    (Calls._data_store, STORE),
    (Calls._statement_text, TEXT),
    (Calls._bound_key_without_evidence, UNPROVEN),
)
