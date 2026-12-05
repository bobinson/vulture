"""PQC policy: load `pqc_policy.json` and classify crypto items (design §5.9, D10-D16).

The policy file is the only source of a class, a quantum value, a severity, a recommendation
or an advisory quote. `load_policy` validates the whole file once (a bad file raises
`PolicyError`, never a silent default) and indexes the matrix rows by
`(normalised family, function)`, so `classify` is a handful of dict lookups per item (D28).

Combination rules (§5.9.6): V1 (worst part), V2 (family seen, parameter not), C1/C2
(certificates, CA roots), T1/T2/T3 (TLS 1.3 / 1.2 / older), H1 (hybrids). Row ids that the
rules need (40-44, 11) come from the file's `rules` block, not from code.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from cbom_agent.core.model import CryptoItem

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "data" / "pqc_policy.json"

UNKNOWN = "unknown"
NOT_COVERED = "not_covered"
NOT_APPROVED = "not_approved"
RESTRICTED = "cnsa2_restricted"
COMPUTED = "computed"
READY = "ready"
KE = "key_establishment"
SIG = "signature"
SYM = "symmetric"
PROTOCOL = "protocol"
SHOR = "shor_vulnerable"
PQ = "pq"
CA_ROOT = "ca_root"

# D15: which classes a provenance kind may give (`derived` names rows instead).
ALLOWED_CLASSES: dict[str, frozenset[str]] = {
    "table_i": frozenset({"cnsa2", RESTRICTED}),
    "table_ii": frozenset({"cnsa1_interim"}),
    "action_text": frozenset({"cnsa1_interim", NOT_APPROVED, "hybrid_approved"}),
    "absent": frozenset({NOT_APPROVED}),
    "out_of_scope": frozenset({NOT_COVERED}),
    "external": frozenset({"broken"}),
    "derived": frozenset(),
}
QUANTA = frozenset({SHOR, PQ, SYM, COMPUTED})
SEVERITIES = frozenset({"high", "medium", "low", "info", None})
BUCKETS = frozenset({READY, "not_ready", "excluded"})
REQUIRED_KEYS = (
    "meta", "classes", "functions", "severity", "reasons", "rows", "aliases",
    "extraction_glue", "replacements", "rules", "quantum_levels",
)
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_MAX_DIGITS = 9


class PolicyError(ValueError):
    """The policy file is missing, unreadable or malformed."""


def norm(text: str | None) -> str:
    """Lower-case alphanumerics only: `ML-KEM` -> `mlkem`, `P-384` -> `p384`."""
    return _NON_ALNUM.sub("", (text or "").lower())


def bits(parameter: str | None) -> int | None:
    """The parameter as a bit count when it is a plain number, else None."""
    key = norm(parameter)
    return int(key) if key.isdigit() and len(key) <= _MAX_DIGITS else None


@dataclass(frozen=True, slots=True)
class Verdict:
    """What the policy says about one item (plan "Interfaces")."""

    cls: str
    quantum: str
    severity: str | None
    row_ids: tuple[int, ...]
    recommendation: str
    quotes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Assessment:
    """A verdict plus what `assemble` needs to build a finding (D16).

    - `function`: the resolved function (`check_id = cbom.<function>.<family>`).
    - `category`: the row's fixed `cwe` for a single-row item, else `pqc.<function>`.
    - `computed`: True for certificates, TLS settings and hybrids.
    - `reasons`: description sentences (severity reason, footnote 2 / action 5, action 3).
    - `references`: `nsa:pp-26-4956:<row>` per row, plus `...:action-3` when C2 fires.
    """

    verdict: Verdict
    function: str
    category: str
    computed: bool
    reasons: tuple[str, ...]
    references: tuple[str, ...]
    ca_root: bool


@dataclass(frozen=True, slots=True)
class Row:
    """One matrix row as the classifier uses it."""

    id: int
    cls: str
    quantum: str
    cwe: str | None
    spec: str | None
    quotes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Outcome:
    cls: str
    quantum: str
    rows: tuple[int, ...]
    computed: bool
    flags: tuple[str, ...] = ()


@dataclass(slots=True)
class _Group:
    """The rows of one (family, function), indexed by parameter."""

    rows: list[Row] = field(default_factory=list)
    exact: dict[str, Row] = field(default_factory=dict)
    ranged: list[tuple[int, int, Row]] = field(default_factory=list)
    any_row: Row | None = None
    other: Row | None = None

    def add(self, row: Row, parameter: Mapping[str, Any] | None) -> None:
        self.rows.append(row)
        if parameter is None:
            self.any_row = row
            return
        self.exact.update(dict.fromkeys(map(norm, parameter.get("values", ())), row))
        bounds = _bounds(parameter)
        if bounds:
            self.ranged.append((*bounds, row))
        if parameter.get("otherwise"):
            self.other = row

    def pick(self, parameter: str | None) -> tuple[Row, ...]:
        """V2 when the parameter is not visible; otherwise exact, range, any, otherwise."""
        if parameter is None:
            return self._unseen()
        hit = self._lookup(norm(parameter), bits(parameter))
        return (hit,) if hit else ()

    def quantum(self) -> str | None:
        found = {row.quantum for row in self.rows} - {COMPUTED}
        return found.pop() if len(found) == 1 else None

    def _unseen(self) -> tuple[Row, ...]:
        return tuple(self.rows) if len({row.cls for row in self.rows}) == 1 else ()

    def _lookup(self, key: str, size: int | None) -> Row | None:
        for found in (self.exact.get(key), self._in_range(size), self.any_row, self.other):
            if found:
                return found
        return None

    def _in_range(self, size: int | None) -> Row | None:
        if size is None:
            return None
        return next((row for low, high, row in self.ranged if low <= size <= high), None)


@dataclass(frozen=True, slots=True)
class _Family:
    functions: frozenset[str] = frozenset()
    default: str | None = None

    def merged(self, functions: Iterable[str], default: str | None) -> _Family:
        return _Family(self.functions | frozenset(functions), default or self.default)


def _bounds(parameter: Mapping[str, Any]) -> tuple[int, int] | None:
    if "min" not in parameter and "max" not in parameter:
        return None
    return int(parameter.get("min", 0)), int(parameter.get("max", 10**_MAX_DIGITS))


def _family_functions(row: Mapping[str, Any], entry: Mapping[str, Any]) -> list[str]:
    fixed = entry.get("function") or row.get("function")
    return [fixed] if fixed else list(row.get("functions", ()))


def _row(raw: Mapping[str, Any]) -> Row:
    quotes = tuple(e["quote"] for e in raw["provenance"] if e.get("quote"))
    return Row(raw["id"], raw["class"], raw["quantum"], raw["cwe"], raw["spec"], quotes)


def _part_rows(outcomes: Iterable[_Outcome]) -> tuple[int, ...]:
    return tuple(dict.fromkeys(rid for out in outcomes for rid in out.rows))


def _any_pq(outcomes: Iterable[_Outcome]) -> str:
    return PQ if any(out.quantum == PQ for out in outcomes) else SHOR


def _cert_quantum(outcomes: list[_Outcome]) -> str:
    if any(out.quantum == SHOR for out in outcomes):
        return SHOR
    return _any_pq(outcomes)


def _missing_parts(functions: set[str]) -> tuple[str, ...]:
    wanted = ((KE, "tls_groups_not_visible"), (SYM, "tls_suites_not_visible"))
    return tuple(flag for function, flag in wanted if function not in functions)


def _is_restricted(out: _Outcome, function: str) -> bool:
    return out.cls == RESTRICTED


def _is_pq_low(out: _Outcome, function: str) -> bool:
    return out.cls == NOT_APPROVED and out.quantum == PQ


def _is_size_unseen(out: _Outcome, function: str) -> bool:
    return out.cls == UNKNOWN and out.quantum == SHOR and function != PROTOCOL and not out.flags


_CLASS_REASONS: tuple[tuple[str, Callable[[_Outcome, str], bool]], ...] = (
    ("restricted", _is_restricted),
    ("pq_below_cnsa2", _is_pq_low),
    ("size_not_visible", _is_size_unseen),
)


def _level_key(family: str | None, parameter: str | None) -> str:
    """`ml-kem` + `ML-KEM-768` or `768` -> `mlkem:768` (family prefix dropped)."""
    name = norm(family)
    return f"{name}:{norm(parameter).removeprefix(name)}"


def _ranks(classes: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    return {c["id"]: c["rank"] for c in classes if c["rank"] is not None}


def _curves(aliases: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
    """Curve aliases (family `ec`) by normalised name, so `secp384r1` reads as `P-384`."""
    return {norm(name): v["parameter"] for name, v in aliases.items() if v["family"] == "ec"}


def _first_in(candidates: Iterable[str | None], allowed: frozenset[str]) -> str:
    return next(c for c in candidates if c in allowed)


def _group_quantum(parts: list[tuple[str, _Outcome]]) -> str:
    """A protocol is `pq` only when every visible key-establishment group is (§5.9.6)."""
    groups = {out.quantum for function, out in parts if function == KE}
    return PQ if groups == {PQ} else SHOR


def _split(parts: list[tuple[str, _Outcome]]) -> tuple[set[str], list[_Outcome]]:
    return {function for function, _out in parts}, [out for _function, out in parts]


def _classes(outcomes: Iterable[_Outcome]) -> list[str]:
    return [out.cls for out in outcomes]


def _single(rows: tuple[Row, ...]) -> _Outcome:
    return _Outcome(rows[0].cls, rows[0].quantum, tuple(row.id for row in rows), False)


def _computed_rows(rows: Mapping[int, Row]) -> set[int]:
    return {rid for rid, row in rows.items() if row.cls == COMPUTED}


def _column(entries: Iterable[Mapping[str, Any]], key: str) -> list[Any]:
    return [entry[key] for entry in entries]


def _worst_unranked(classes: list[str]) -> str:
    return NOT_COVERED if classes and set(classes) == {NOT_COVERED} else UNKNOWN


def _rsa_below(parameter: str | None, minimum: int) -> bool:
    size = bits(parameter)
    return size is not None and size < minimum


def _curve_below(parameter: str | None, base_curves: Iterable[str]) -> bool:
    return parameter is not None and norm(parameter) not in {norm(c) for c in base_curves}


def _severity_value(value: str | None) -> str | None:
    return None if value in (None, "none") else value


class Policy:
    """The loaded, validated policy. Build it with `load_policy`."""

    def __init__(self, doc: Mapping[str, Any], *, sha256: str) -> None:
        meta, functions = doc["meta"], doc["functions"]
        self.sha256 = sha256
        self.id: str = meta["policy_id"]
        self.reference_prefix: str = meta["reference_prefix"]
        self._classes = {c["id"]: c for c in doc["classes"]}
        self._rank = _ranks(doc["classes"])
        self._prim: dict[str, str] = dict(functions["primitive_to_function"])
        self._in_scope = frozenset(functions["in_scope"])
        self._computed_functions = frozenset(functions["computed"])
        self._unresolved = functions["unresolved_default"]
        self._severity: dict[str, dict[str, str | None]] = doc["severity"]["table"]
        self._columns: dict[str, str] = doc["severity"]["column"]
        self._reason_text: dict[str, str] = doc["reasons"]
        self._replacements: dict[str, Any] = doc["replacements"]
        self._rules: dict[str, Any] = doc["rules"]
        self._rows = {raw["id"]: _row(raw) for raw in doc["rows"]}
        self._groups: dict[tuple[str, str], _Group] = {}
        self._families: dict[str, _Family] = {}
        self._index_rows(doc["rows"])
        self._aliases = {name.casefold(): value for name, value in doc["aliases"].items()}
        self._curves = _curves(doc["aliases"])
        self._levels = self._index_levels(doc["quantum_levels"])
        self._handlers = self._computed_handlers()

    # ------------------------------------------------------------------ public

    def classify(self, item: CryptoItem) -> Verdict:
        """Class, quantum, severity, rows, recommendation and quotes for one item."""
        return self.assess(item).verdict

    def assess(self, item: CryptoItem) -> Assessment:
        """`classify` plus function, category, reasons and references (one computation)."""
        function, out = self._outcome(item)
        ca_root = CA_ROOT in out.flags
        verdict = Verdict(
            cls=out.cls,
            quantum=out.quantum,
            severity=self.severity(out.cls, function, out.quantum),
            row_ids=out.rows,
            recommendation=self.recommendation(function, out.cls, out.quantum, ca_root=ca_root),
            quotes=self._quotes(out.rows),
        )
        return Assessment(verdict, function, self._category(out, function), out.computed,
                          self._reasons(out, function), self._references(out), ca_root)

    def function_of(self, item: CryptoItem) -> str:
        """Resolved function: the item's, else its primitive's, else the row default (§5.9.2)."""
        if item.function in self._computed_functions:
            return item.function
        info = self._families.get(norm(item.family))
        if info is None:
            return self._detector_function(item)
        candidates = (item.function, self._prim.get(item.primitive or ""), info.default,
                      self._unresolved, min(info.functions))
        return _first_in(candidates, info.functions)

    def severity(self, cls: str, function: str, quantum: str,
                 overrides: Mapping[str, str | None] | None = None) -> str | None:
        """Default severity (§5.9.8), or `overrides["<class>.<function>"]` when given."""
        key = f"{cls}.{function}"
        if overrides and key in overrides:
            return _severity_value(overrides[key])
        return self._default_severity(cls, function, quantum)

    def recommendation(self, function: str, cls: str, quantum: str, *,
                       ca_root: bool = False) -> str:
        """Replacement text (§5.9.7): target always; interim for classical broken/not_approved."""
        interim = self._needs_interim(cls, quantum)
        keys = (function, CA_ROOT) if ca_root else (function,)
        return " ".join(self._cell(key, interim) for key in keys if key in self._replacements)

    def _needs_interim(self, cls: str, quantum: str) -> bool:
        rules = self._rules
        return cls in rules["interim_for_classes"] and quantum != rules["target_only_quantum"]

    def bucket(self, cls: str) -> str:
        """`ready`, `not_ready` or `excluded` (§5.9.4)."""
        return self._classes[cls]["bucket"]

    def class_label(self, cls: str) -> str:
        """Human wording of a class (footnote 1: never a bare "not approved")."""
        return self._classes[cls]["label"]

    @property
    def class_ids(self) -> tuple[str, ...]:
        return tuple(self._classes)

    @property
    def in_scope_functions(self) -> frozenset[str]:
        return self._in_scope

    def in_scope(self, function: str) -> bool:
        return function in self._in_scope

    def row(self, row_id: int) -> Row:
        return self._rows[row_id]

    def alias(self, name: str) -> tuple[str, str | None] | None:
        """(family, parameter) for a curve, group, SSH/IKE name or OID; case-insensitive."""
        entry = self._aliases.get(name.casefold())
        return (entry["family"], entry["parameter"]) if entry else None

    def alias_parts(self, name: str) -> tuple[tuple[str, str | None], ...]:
        """The parts of a hybrid alias (`X25519MLKEM768` -> x25519 + ML-KEM-768), else ()."""
        entry = self._aliases.get(name.casefold()) or {}
        return tuple((p["family"], p["parameter"]) for p in entry.get("parts", ()))

    def quantum_level(self, item: CryptoItem, quantum: str) -> int | None:
        """NIST quantum security level for CycloneDX (kind `external`); 0 if Shor-vulnerable."""
        if quantum == SHOR:
            return 0
        return self._levels.get(_level_key(item.family, item.parameter))

    # ------------------------------------------------------------------ indexing

    def _index_rows(self, rows: Iterable[Mapping[str, Any]]) -> None:
        for raw in rows:
            for entry in raw["families"]:
                self._index_family(raw, entry)

    def _index_family(self, raw: Mapping[str, Any], entry: Mapping[str, Any]) -> None:
        name = norm(entry["name"])
        functions = _family_functions(raw, entry)
        for function in functions:
            self._groups.setdefault((name, function), _Group()).add(
                self._rows[raw["id"]], raw["parameter"])
        known = self._families.get(name, _Family())
        self._families[name] = known.merged(functions, raw.get("default_function"))

    @staticmethod
    def _index_levels(levels: Mapping[str, Any]) -> dict[str, int]:
        out = {}
        for key, value in levels["levels"].items():
            family, _, parameter = key.partition(":")
            out[_level_key(family, parameter)] = value
        return out

    def _computed_handlers(self) -> dict[int, Callable[[CryptoItem], _Outcome]]:
        handlers = {self._rules["hybrid"]: self._hybrid, self._rules["tls13"]: self._tls13,
                    self._rules["tls12"]: self._tls12}
        missing = _computed_rows(self._rows) - handlers.keys()
        if missing:
            raise PolicyError(f"computed rows without a rule: {missing}")
        return handlers

    # ------------------------------------------------------------------ classification

    def _detector_function(self, item: CryptoItem) -> str:
        return item.function or self._prim.get(item.primitive or "") or self._unresolved

    def _outcome(self, item: CryptoItem) -> tuple[str, _Outcome]:
        function = self.function_of(item)
        if function in self._computed_functions:
            return function, self._certificate(item)
        return function, self._by_rows(item, function)

    def _by_rows(self, item: CryptoItem, function: str) -> _Outcome:
        group = self._groups.get((norm(item.family), function))
        if group is None:
            return self._unknown(function, None, ("algorithm_not_visible",))
        rows = group.pick(self._parameter(item.parameter))
        if not rows:
            return self._unknown(function, group.quantum(), ())
        handler = self._handlers.get(rows[0].id)
        if handler:
            return handler(item)
        return _single(rows)

    def _unknown(self, function: str, quantum: str | None, flags: tuple[str, ...]) -> _Outcome:
        return _Outcome(UNKNOWN, quantum or self._default_quantum(function), (), False, flags)

    def _parameter(self, parameter: str | None) -> str | None:
        if parameter is None:
            return None
        return self._curves.get(norm(parameter), parameter)

    def _default_quantum(self, function: str) -> str:
        return SHOR if function in self._in_scope else SYM

    def _parts(self, item: CryptoItem) -> list[_Outcome]:
        return [self._outcome(part)[1] for part in item.parts]

    def _worst(self, classes: list[str]) -> str:
        """Rule V1: the worst known part; unknown beats a ready worst; not_covered ignored."""
        known = list(filter(self._rank.__contains__, classes))
        if not known:
            return _worst_unranked(classes)
        worst = min(known, key=self._rank.__getitem__)
        if UNKNOWN in classes and self.bucket(worst) == READY:
            return UNKNOWN
        return worst

    def _cap(self, cls: str, ceiling: str | None) -> str:
        if ceiling and self._rank.get(cls, -1) > self._rank[ceiling]:
            return ceiling
        return cls

    def _hybrid(self, item: CryptoItem) -> _Outcome:
        """Row 42: a hybrid outside TLS 1.3 takes its worst part (H1, V1)."""
        outs = self._parts(item)
        cls = self._worst(_classes(outs))
        return _Outcome(cls, _any_pq(outs), (self._rules["hybrid"], *_part_rows(outs)), True)

    def _hybrid13(self, item: CryptoItem) -> _Outcome:
        """Rows 40/41: a hybrid group inside TLS 1.3 (H1)."""
        outs = self._parts(item)
        worst = self._worst(_classes(outs))
        parts = _part_rows(outs)
        approved = self._rules["pq_target_row"] in parts and self._at_least_interim(worst)
        row = self._rules["tls13_hybrid_approved" if approved else "tls13_hybrid_other"]
        return _Outcome(self._h1_class(worst, row, approved), _any_pq(outs), (row, *parts), True)

    def _at_least_interim(self, cls: str) -> bool:
        return self._rank.get(cls, -1) >= self._rank[self._rules["tls12_ceiling"]]

    def _h1_class(self, worst: str, row: int, approved: bool) -> str:
        if worst == UNKNOWN or approved:
            return worst if worst == UNKNOWN else self._rows[row].cls
        return self._worst([self._rows[row].cls, worst])

    def _tls13(self, item: CryptoItem) -> _Outcome:
        return self._protocol(item, self._rules["tls13"], self._part13, None)

    def _tls12(self, item: CryptoItem) -> _Outcome:
        return self._protocol(item, self._rules["tls12"], self._outcome,
                              self._rules["tls12_ceiling"])

    def _part13(self, part: CryptoItem) -> tuple[str, _Outcome]:
        if self._family_row(part) == self._rules["hybrid"]:
            return KE, self._hybrid13(part)
        return self._outcome(part)

    def _family_row(self, part: CryptoItem) -> int | None:
        group = self._groups.get((norm(part.family), KE))
        return group.rows[0].id if group else None

    def _protocol(self, item: CryptoItem, row_id: int,
                  classify_part: Callable[[CryptoItem], tuple[str, _Outcome]],
                  ceiling: str | None) -> _Outcome:
        """T1/T2: worst over every visible group and suite part; a missing list is unknown."""
        parts = [classify_part(part) for part in item.parts]
        functions, outs = _split(parts)
        flags = _missing_parts(functions)
        cls = self._cap(self._worst([*_classes(outs), *[UNKNOWN] * len(flags)]), ceiling)
        return _Outcome(cls, _group_quantum(parts), (row_id, *_part_rows(outs)), True, flags)

    def _certificate(self, item: CryptoItem) -> _Outcome:
        """C1 (worst of key, signature, hash) and C2 (CA root below the base size)."""
        parts = item.parts or (replace(item, function=SIG, source_kind="key", parts=()),)
        outs = [self._outcome(part)[1] for part in parts]
        flags = (CA_ROOT,) if self._root_fires(item, parts[0]) else ()
        return _Outcome(self._worst(_classes(outs)), _cert_quantum(outs),
                        _part_rows(outs), True, flags)

    def _root_fires(self, item: CryptoItem, key: CryptoItem) -> bool:
        rule = self._rules[CA_ROOT]
        return item.source_kind == rule["source_kind"] and self._below_root_base(key, rule)

    def _below_root_base(self, key: CryptoItem, rule: Mapping[str, Any]) -> bool:
        family, parameter = norm(key.family), self._parameter(key.parameter)
        if family in rule["rsa_families"]:
            return _rsa_below(parameter, rule["rsa_min_bits"])
        return family in rule["ec_families"] and _curve_below(parameter, rule["ec_base_curves"])

    # ------------------------------------------------------------------ wording

    def _default_severity(self, cls: str, function: str, quantum: str) -> str | None:
        cells = self._severity.get(cls, {})
        for key in (quantum, self._columns.get(function, function), "any"):
            if key in cells:
                return cells[key]
        return None

    def _cell(self, key: str, interim: bool) -> str:
        cell, headers = self._replacements[key], self._replacements["columns"]
        text = f"{headers['target']}: {cell['target']}"
        return f"{text} {headers['interim']}: {cell['interim']}" if interim else text

    def _quotes(self, rows: tuple[int, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(q for rid in rows for q in self._rows[rid].quotes))

    def _category(self, out: _Outcome, function: str) -> str:
        if out.computed or not out.rows:
            return f"pqc.{function}"
        return self._rows[out.rows[0]].cwe or f"pqc.{function}"

    def _reasons(self, out: _Outcome, function: str) -> tuple[str, ...]:
        keys = [key for key, applies in _CLASS_REASONS if applies(out, function)]
        return tuple(self._reason_text[key] for key in (*keys, *out.flags))

    def _references(self, out: _Outcome) -> tuple[str, ...]:
        refs = tuple(f"{self.reference_prefix}{rid}" for rid in out.rows)
        return (*refs, self._rules[CA_ROOT]["reference"]) if CA_ROOT in out.flags else refs


# ---------------------------------------------------------------------- loading


def load_policy(path: Path | None = None) -> Policy:
    """Load and validate the policy file (default: the vendored one, read once per process).
    Raises PolicyError; a failed load is not remembered."""
    return _load(Path(path)) if path else _vendored()


@functools.cache
def _vendored() -> Policy:
    return _load(DEFAULT_POLICY)


def _load(path: Path) -> Policy:
    data = _read(path)
    try:
        doc = json.loads(data)
        _validate(doc, path)
        return Policy(doc, sha256=hashlib.sha256(data).hexdigest())
    except PolicyError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise PolicyError(f"malformed policy {path.name}: {type(exc).__name__}") from exc


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path.name}: {type(exc).__name__}") from exc


def _fail(message: str) -> None:
    raise PolicyError(message)


def _validate(doc: Mapping[str, Any], path: Path) -> None:
    if not isinstance(doc, dict) or set(REQUIRED_KEYS) - doc.keys():
        _fail("policy is not a JSON object with every required key")
    _check_source(doc["meta"], path)
    classes = _check_classes(doc["classes"])
    _check_rows(doc["rows"], classes, set(doc["functions"]["ids"]))
    _check_severity(doc["severity"]["table"], classes)
    _check_replacements(doc["replacements"], doc["functions"]["in_scope"])


def _check_source(meta: Mapping[str, Any], path: Path) -> None:
    """The advisory text sits next to the policy file and matches `meta.source_sha256`."""
    source = path.parent / Path(meta["source_file"]).name
    digest = hashlib.sha256(_read(source)).hexdigest()
    if digest != meta["source_sha256"] or not meta["policy_id"]:
        _fail("policy source text does not match meta.source_sha256")


def _check_classes(classes: list[Mapping[str, Any]]) -> set[str]:
    ids = set(_column(classes, "id"))
    if len(ids) != len(classes) or not set(_column(classes, "bucket")) <= BUCKETS:
        _fail("policy classes are duplicated or have an unknown bucket")
    return ids


def _check_rows(rows: list[Mapping[str, Any]], classes: set[str], functions: set[str]) -> None:
    ids = set(_column(rows, "id"))
    if len(ids) != len(rows):
        _fail("policy has duplicate row ids")
    for row in rows:
        _check_row(row, classes | {COMPUTED}, ids, functions)


def _check_row(row: Mapping[str, Any], classes: set[str], ids: set[int],
               functions: set[str]) -> None:
    if row["class"] not in classes or row["quantum"] not in QUANTA:
        _fail(f"row {row['id']}: unknown class or quantum")
    _check_row_functions(row, functions)
    for entry in row["provenance"]:
        _check_entry(entry, row, ids)


def _row_functions(row: Mapping[str, Any]) -> set[str]:
    return {f for entry in row["families"] for f in _family_functions(row, entry)}


def _check_row_functions(row: Mapping[str, Any], functions: set[str]) -> None:
    named = _row_functions(row)
    if not (row["provenance"] and named and named <= functions):
        _fail(f"row {row['id']}: no provenance or an unknown function")


def _check_entry(entry: Mapping[str, Any], row: Mapping[str, Any], ids: set[int]) -> None:
    kind = entry["kind"]
    if kind not in ALLOWED_CLASSES:
        _fail(f"row {row['id']}: unknown provenance kind {kind!r}")
    if kind == "derived":
        _check_derived(entry, row["id"], ids)
    elif row["class"] not in ALLOWED_CLASSES[kind] | {COMPUTED}:
        _fail(f"row {row['id']}: kind {kind} cannot give class {row['class']}")


def _check_derived(entry: Mapping[str, Any], row_id: int, ids: set[int]) -> None:
    named = set(entry.get("rows", ()))
    if not named or not named <= ids or row_id in named:
        _fail(f"row {row_id}: derived entry must name other existing rows")


def _check_severity(table: Mapping[str, Mapping[str, Any]], classes: set[str]) -> None:
    if not set(table) <= classes or not _cell_values(table) <= SEVERITIES:
        _fail("policy severity table has an unknown class or value")


def _cell_values(table: Mapping[str, Mapping[str, Any]]) -> set[Any]:
    return {value for cells in table.values() for value in cells.values()}


def _check_replacements(replacements: Mapping[str, Any], in_scope: list[str]) -> None:
    if any(not replacements[f]["target"] for f in in_scope):
        _fail("policy replacements lack a target for an in-scope function")
