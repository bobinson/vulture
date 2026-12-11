"""Detection in code and config: the pattern tables and the one line pass (design §5.5, D26).

Both tables (`algorithm_patterns.json`, `tls_patterns.json`) share one row schema, checked
here at load time; rows are indexed by language once per process. Per file, a row runs only
when one of its anchors occurs in the text (plain `in` checks); per line, only rows whose
anchor is on that line run their regex. Lines over 400 characters are not matched (the
snippet and L5 per-line cap) and are counted. A match must start a token: the character
before it is not a letter, digit or `_`, so `dsa.` inside `ecdsa.` is not DSA. A row may name
`not_on_line` words: a line holding one of them is not matched by that row.

A row may need another row to confirm it (`confirmed_by`, a row id, and `within`, a line
count): its hit is kept only when a hit of that row follows on the same line or within
`within` lines after it, and the item then takes its family from the confirming hit (Go
`x509.ParsePKCS8PrivateKey` and the `.(*ecdsa.PrivateKey)` type check that follows it). A
`marker` row only confirms: its hits never become items. With `in_call: true` the confirming
hit must also start inside the call the match opens: after the match's first `(` and before
the bracket that closes it. In `new Keyring({ ..., type: 'ethereum' })` a nested `{...}` is
inside, and a `type` after the call closes is not. Brackets in comment lines and strings are
not counted.

A row may instead name the marker row that makes what it is called on (`receiver`, a row id;
its regex has a `receiver` group: the name before the call, a dotted name such as `this.msg`
read whole). Its hit is kept only when a marker hit's line assigns that name before the call,
on an earlier line or to its left on the same line (`const m = new SiweMessage(text)`,
`const m: SiweMessage = ...`, `this.msg = ...`). When the group takes no part in the match (a
regex alternative for a call chained on the construction: `new SiweMessage(text).verify(`,
`(new SiweMessage(x)).verify(`), the hit is kept only when the match's first `(` closes just
before the chained call.

A row may declare its `provider` (§5.11): a catalog library name of the row's ecosystems,
`stdlib` (a language built-in, never linked to a library) or `jca` (a Java JCA call, linked to
a catalog JCA provider in the inventory). A row without one is never linked. A row that only
makes or loads a key sets `use_not_seen: true` (D34): its items carry `use_seen=False`.

A JS/TS row may name `imports`, the npm packages (`ethers`, `@polkadot/keyring`) a file must
import for the row to count: its common call names (`Wallet(`) are then precise. The row is
kept only when one of its names occurs in the text, one of its anchors does, and the file
imports one of its names (`imported`: the package of each `from` / `import` / `require`
specifier, a Deno `npm:` prefix, a subpath and an `@version` dropped, a relative path
ignored), read at most once per file. A file that reaches the library through its own module
(`from './chain'`) is not gated in; an import written in a comment or a string is.

A `label` row reads a bare quoted algorithm name (a JWT `alg` such as RS256): its item is a
label (`use_label=True`), not a call, unless its line calls a JWT library's sign / verify /
encode / decode method (`jwt.sign(...)` with the name among its arguments); a label counts for
a key's use only where no call is in reach (D34).

A `signer` row names the regex group that holds the variable a certificate is signed with
(`builder.sign(key, hashes.SHA256())`). A `call_signer` row (`x509.CreateCertificate(`) matches
only a call's opening parenthesis: its signer is the call's last argument, read forward to the
parenthesis that closes the call, across at most `CALL_LINES` lines (round 3d). The read skips
comment lines, masks the text of strings, and ends at a line over the line cap; only the
call's own text is read, so a second call on the line is never taken for it, and the last
argument must be a bare name. Either signer hit is kept only when an earlier line of the same
text assigns that name (`key, err := ...`, `key = ...`) from a row that only makes or loads a
key, and no later hit's line assigns it again; it then takes that key's family (never its
parameter, which was not read on the signing line), so the signing line is signature evidence
for the key (D34), and the line of that key (`CryptoItem.signed_with`). An unresolved signer
gives nothing.

Library code is not app use (D33): a hit that starts on the name a line defines
(`function name(`, `def name(`, `func (r *T) name(`, `fn name(`) is dropped, and so is a hit
that starts inside a string literal (`defined('OPENSSL_ALGO_SHA256')`), in the languages whose
quotes are known. A row that reads a quoted value starts its match outside the string (at the
call, or at the opening quote), so it still counts. Both checks run only on a line with hits.

The same pass collects the string literals that name a key file (`'keys/jwt.pub'`), so a key
file can take the use of the file that reads it (D34).
"""

from __future__ import annotations

import functools
import json
import re
import re._constants as sre_c  # type: ignore[import-not-found]
import re._parser as sre_parse  # type: ignore[import-not-found]
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import takewhile
from pathlib import Path
from typing import Any

from cbom_agent.core.catalog import ECOSYSTEM_OF_LANGUAGE, load_catalog
from cbom_agent.core.keys import KEY_HINT, PATH_LITERAL
from shared.language import detect_language
from shared.tools.file_scanner import COMMENT_INDICATORS
from shared.tools.snippet import _LINE_BUDGET_LINE_CHARS as LINE_CAP

DATA = Path(__file__).resolve().parent.parent / "data"
TABLES = (DATA / "algorithm_patterns.json", DATA / "tls_patterns.json")
KINDS = frozenset({"algorithm", "protocol", "group", "suite"})
CAPTURES = frozenset({"key_size", "curve", "mode", "version", "groups", "suites"})
ROW_KEYS = ("id", "kind", "family", "languages", "anchors", "regex", "ignore_case", "captures")
CONFIG = "config"
_CONFIG_SUFFIXES = frozenset({".conf", ".cnf", ".cfg"})
_REPEATS = frozenset({sre_c.MAX_REPEAT, sre_c.MIN_REPEAT, sre_c.POSSESSIVE_REPEAT})
STDLIB = "stdlib"
JCA = "jca"
USE_NOT_SEEN = "use_not_seen"
LABEL = "label"
SIGNER = "signer"
CALL_SIGNER = "call_signer"
FILE_EVIDENCE = "file_evidence"
IN_CALL = "in_call"
RECEIVER = "receiver"
NPM = "npm:"  # a Deno npm specifier prefix (`npm:ethers@6`)
CALL_LINES = 20  # how far a `call_signer` call is read forward for its closing parenthesis
_OPEN, _CLOSE = frozenset("([{"), frozenset(")]}")
_NAME = re.compile(r"[A-Za-z_]\w{0,63}")
# An import specifier (D26: bounded): `from 'p'`, `import 'p'`, `import('p')`, `require("p")`.
IMPORT_PATTERN = re.compile(r"(?:\bfrom|\bimport|\brequire)\s{0,8}\(?\s{0,8}"
                            r"['\"](?P<spec>[^'\"\n]{1,214})['\"]")
# An npm package name as a row's `imports` names it: lower case, an optional `@scope/`.
_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,213}/)?[a-z0-9][a-z0-9._-]{0,213}")
IMPORTS = "imports"
_IMPORT_LANGUAGES = frozenset({"javascript", "typescript"})
# A JWT library call on a label's line makes the quoted name a call (D34): `jwt.sign(`,
# `JWT.encode(`, `jws.verify(`, `JWT::decode(`.
_LABEL_CALL = re.compile(r"(?<![\w$])(?i:jwt|jws|jose|jsonwebtoken)[\w$]{0,24}(?:\.|::)"
                         r"(?i:sign|verify|encode|decode)\s{0,4}\(")
# The name a line assigns before a match: `key, err := `, `var key = `, `const m = `,
# `private_key = `.
_DECLARE = r"[ \t]{0,200}(?:(?:var|let|const)[ \t]{1,8}|)"
_BINDS = re.compile(_DECLARE + r"(?P<name>[A-Za-z_]\w{0,63})[ \t]{0,4}"
                    r"(?:,[ \t]{0,4}[A-Za-z_]\w{0,63}[ \t]{0,4}|):?=[ \t]{0,4}")
# The JS/TS name a line assigns before a `receiver` row's marker: `const m = `,
# `let m: SiweMessage = `, `this.msg = ` (a dotted name, kept whole).
_RECEIVES = re.compile(_DECLARE + r"(?P<name>[A-Za-z_$][\w$.]{0,127})[ \t]{0,4}"
                       r"(?::[ \t]{0,4}[\w$.]{1,64}[ \t]{0,4}|)=[ \t]{0,4}")
# A named definition: the keyword (`function`, `def`, `fn`, `func`, Kotlin `fun`), a Go
# receiver, the name, then `(`, `<` or `[` (D33 a).
_DEFINITION = re.compile(
    r"(?<![\w$])(?:function|def|fn|func|fun)(?:\s{1,8}|\s{0,8}\([^()\n]{0,120}\)\s{1,8})"
    r"&?(?P<name>[A-Za-z_$][\w$]{0,127})\s{0,8}[(<\[]")
# The characters that open a string literal, by language (D33 c); other languages (config
# files) have no string rule. Go and Java-family single quotes are characters, not strings.
QUOTES = {"php": "'\"", "python": "'\"", "ruby": "'\"", "javascript": "'\"",
          "typescript": "'\"", "go": "\"`", "java": "\"", "kotlin": "\"", "scala": "\"",
          "csharp": "\"", "rust": "\""}


class PatternError(ValueError):
    """A pattern table that breaks the row schema or the bounded-quantifier rule."""


@dataclass(frozen=True, slots=True)
class Row:
    """One validated table row."""

    id: str
    kind: str
    family: str
    primitive: str | None
    function: str | None
    anchors: tuple[str, ...]
    regex: re.Pattern[str]
    ignore_case: bool
    captures: Mapping[str, str]
    extra: Mapping[str, Any] = field(default_factory=dict)
    gate: tuple[tuple[str, str], ...] = ()

    def group(self, match: re.Match[str], capture: str) -> str | None:
        """The text of a declared capture, or None when undeclared or not matched."""
        name = self.captures.get(capture)
        return match.group(name) if name else None

    def family_for(self, match: re.Match[str]) -> str:
        """The `family_map` entry of the `alg` group, else the row's family."""
        families = self.extra.get("family_map")
        alg = match.group("alg") if families else None
        return self.family if alg is None else families[alg.lower()]

    @property
    def provider(self) -> str | None:
        """Who provides what the row matches: a catalog name, `stdlib`, `jca`, or None."""
        return self.extra.get("provider")

    @property
    def paired(self) -> bool:
        """A `marker` row, or one that needs a marker to confirm it or to name its receiver."""
        return bool(self.extra.get("marker") or self.extra.get("confirmed_by") or self.receiver)

    @property
    def receiver(self) -> str | None:
        """The marker row whose hits assign the name a match is called on (`receiver`)."""
        return self.extra.get(RECEIVER)

    def vetoed(self, line: str) -> bool:
        """A `not_on_line` word is on the line: the row does not match it."""
        return any(word in line for word in self.extra.get("not_on_line", ()))

    @property
    def use_seen(self) -> bool:
        """False for a row that only makes or loads a key (`use_not_seen`, D34)."""
        return not self.extra.get(USE_NOT_SEEN, False)

    @property
    def file_evidence(self) -> bool:
        """True when the row's items give a curve or a use only within their own file
        (`file_evidence`, 0111: new rows never change a finding in another file)."""
        return bool(self.extra.get(FILE_EVIDENCE))

    @property
    def signer(self) -> str | None:
        """The regex group holding the variable a certificate is signed with (D34)."""
        return self.extra.get(SIGNER)

    @property
    def call_signer(self) -> bool:
        """The signer is the last argument of the call the match opens (round 3d)."""
        return bool(self.extra.get(CALL_SIGNER))

    @property
    def signs(self) -> bool:
        """A row whose hit is a certificate signed with a named key (either signer form)."""
        return self.signer is not None or self.call_signer

    def is_label(self, line: str) -> bool:
        """A `label` row's match on a line that calls no JWT sign / verify method (D34)."""
        return bool(self.extra.get(LABEL)) and _LABEL_CALL.search(line) is None


@dataclass(frozen=True, slots=True)
class Hit:
    """One match of one row on one line; `via`: the hit that confirmed it (`confirmed_by`)."""

    row: Row
    match: re.Match[str]
    line: int
    via: Hit | None = None


@dataclass(slots=True)
class Scan:
    """What the line pass found in one text; `paths`: the string literals naming a key file,
    as `(literal, line)`."""

    hits: list[Hit] = field(default_factory=list)
    long_lines: int = 0
    paths: list[tuple[str, int]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _Pass:
    """What every line of one text is matched with: the rows in play, whether lines are
    lower-cased, the language's string quotes, and whether the text may name a key file."""

    rows: tuple[Row, ...]
    fold: bool
    quotes: str
    paths: bool


# ---------------------------------------------------------------- bounded quantifiers (D26)


def _repeat_problems(arg: Any, depth: int) -> Iterator[str]:
    low, high, sub = arg
    if high == sre_c.MAXREPEAT:
        yield "unbounded repeat"
    if depth:
        yield "nested quantifier"
    yield from problems(sub, depth + 1)


def _children(op: Any, arg: Any) -> list[Any]:
    """The sub-patterns of one node (none for a leaf)."""
    if op == sre_c.SUBPATTERN:
        return [arg[-1]]
    if op == sre_c.BRANCH:
        return list(arg[1])
    if op in (sre_c.ASSERT, sre_c.ASSERT_NOT):
        return [arg[1]]
    return [arg] if op == sre_c.ATOMIC_GROUP else []


def problems(tree: Any, depth: int = 0) -> Iterator[str]:
    """Unbounded or nested quantifiers anywhere in a parsed pattern."""
    for op, arg in tree:
        if op in _REPEATS:
            yield from _repeat_problems(arg, depth)
            continue
        for child in _children(op, arg):
            yield from problems(child, depth)


# ---------------------------------------------------------------- loading


def _flags(raw: Mapping[str, Any]) -> int:
    return re.IGNORECASE if raw["ignore_case"] else 0


def _schema_ok(raw: Mapping[str, Any]) -> bool:
    if any(key not in raw for key in ROW_KEYS):
        return False
    return all((raw["kind"] in KINDS, bool(raw["anchors"]), set(raw["captures"]) <= CAPTURES))


def _known_provider(raw: Mapping[str, Any]) -> bool:
    """No provider, `stdlib`, `jca`, or a catalog library in the ecosystem of every language
    of the row."""
    provider = raw.get("provider", STDLIB)
    if provider in (STDLIB, JCA):
        return True
    catalog = load_catalog()
    ecosystems = {ECOSYSTEM_OF_LANGUAGE.get(language, "") for language in raw["languages"]}
    return isinstance(provider, str) and all(catalog.named(eco, provider) for eco in ecosystems)


def _words_ok(raw: Mapping[str, Any]) -> bool:
    words = raw.get("not_on_line", [])
    return isinstance(words, list) and all(isinstance(w, str) and w for w in words)


def _confirm_ok(raw: Mapping[str, Any]) -> bool:
    """`confirmed_by` and `within` come together: a row id and a window of 1-20 lines."""
    if "confirmed_by" not in raw and "within" not in raw:
        return True
    within = raw.get("within")
    return isinstance(raw.get("confirmed_by"), str) and type(within) is int and 0 < within <= 20


def _receiver_ok(raw: Mapping[str, Any]) -> bool:
    """`receiver`, when present, is a row id (its regex group is checked with the captures)."""
    return RECEIVER not in raw or (isinstance(raw[RECEIVER], str) and bool(raw[RECEIVER]))


def _flag_ok(raw: Mapping[str, Any]) -> bool:
    """The flag keys, when present, are booleans."""
    return all(isinstance(raw.get(flag, False), bool)
               for flag in (USE_NOT_SEEN, LABEL, CALL_SIGNER, FILE_EVIDENCE, IN_CALL))


def _imports_ok(raw: Mapping[str, Any]) -> bool:
    """`imports`, when present: a non-empty list of npm names on a JS/TS-only row."""
    if IMPORTS not in raw:
        return True
    names = raw[IMPORTS]
    shape = (isinstance(names, list), bool(names), set(raw["languages"]) <= _IMPORT_LANGUAGES)
    return all(shape) and _npm_names(names)


def _npm_names(names: list[Any]) -> bool:
    return all(isinstance(name, str) and _NPM_NAME.fullmatch(name) for name in names)


_OPTIONAL_CHECKS = (_known_provider, _words_ok, _confirm_ok, _receiver_ok, _flag_ok, _imports_ok)


def _optional_ok(raw: Mapping[str, Any]) -> bool:
    """Every optional key, when present, is well formed (`_OPTIONAL_CHECKS`)."""
    return all(check(raw) for check in _OPTIONAL_CHECKS)


def _check(raw: Mapping[str, Any]) -> None:
    if not (_schema_ok(raw) and _optional_ok(raw)):
        raise PatternError(f"pattern row {raw.get('id')!r} breaks the row schema")
    if next(problems(sre_parse.parse(raw["regex"], _flags(raw))), None):
        raise PatternError(f"pattern row {raw['id']!r} has an unbounded or nested quantifier")


def _compiled(raw: Mapping[str, Any]) -> re.Pattern[str]:
    _check(raw)
    regex = re.compile(raw["regex"], _flags(raw))
    if not _groups(raw) <= regex.groupindex.keys():
        raise PatternError(f"pattern row {raw['id']!r} declares a capture with no group")
    return regex


def _groups(raw: Mapping[str, Any]) -> set[Any]:
    """The group names the row declares: its captures, its `signer` and, for a `receiver`
    row, the `receiver` group, when present."""
    signer = {raw[SIGNER]} if SIGNER in raw else set()
    return set(raw["captures"].values()) | signer | ({RECEIVER} if RECEIVER in raw else set())


def _anchors(raw: Mapping[str, Any]) -> tuple[str, ...]:
    """Anchors as compared: lower-cased for an ignore-case row."""
    return tuple(a.lower() for a in raw["anchors"]) if raw["ignore_case"] else tuple(raw["anchors"])


def _row(raw: Mapping[str, Any]) -> Row:
    regex = _compiled(raw)
    extra = {k: v for k, v in raw.items() if k not in ROW_KEYS}
    anchors = _anchors(raw)
    gate = tuple((_stem(name), name) for name in raw.get(IMPORTS, ()))
    return Row(raw["id"], raw["kind"], raw["family"], raw.get("primitive"), raw.get("function"),
               anchors, regex, raw["ignore_case"], dict(raw["captures"]), extra, gate)


def _stem(name: str) -> str:
    """The text a file must hold before `name` can occur: its `@scope/`, else the name. Rows
    of one scope share it, so the per-file text check runs once for all of them."""
    return name[: name.find("/") + 1] if name.startswith("@") else name


@functools.cache
def _table(path: Path) -> dict[str, Any]:
    """One table file, read once per process."""
    return json.loads(path.read_text(encoding="utf-8"))


@functools.cache
def suites() -> dict[str, dict[str, Any]]:
    """The fixed table of named TLS cipher suites (§5.7)."""
    return dict(_table(TABLES[1])["suites"])


@functools.cache
def rows_by_language() -> dict[str, tuple[Row, ...]]:
    """Every row of both tables, indexed by language, built once per process."""
    index: dict[str, list[Row]] = {}
    for raw in _unique_rows():
        row = _row(raw)
        for language in raw["languages"]:
            index.setdefault(language, []).append(row)
    return {language: tuple(rows) for language, rows in index.items()}


def _unique_rows() -> Iterator[Mapping[str, Any]]:
    """The raw rows of both tables; a repeated id is refused."""
    seen: set[str] = set()
    for raw in (raw for path in TABLES for raw in _table(path)["rows"]):
        if raw.get("id") in seen:
            raise PatternError(f"duplicate pattern row id {raw.get('id')!r}")
        seen.add(raw["id"])
        yield raw


def language_of(rel: str) -> str:
    """The table language of a root-relative path (`config` for server config files)."""
    language = detect_language(rel)
    if language == "unknown" and Path(rel).suffix.lower() in _CONFIG_SUFFIXES:
        return CONFIG
    return language


def imported(text: str) -> frozenset[str]:
    """The package name of every import specifier in the text (`import ... from 'p'`,
    `export ... from 'p'`, `import 'p'`, `import('p')`, `require('p')`); a relative or
    absolute path names no package."""
    return frozenset(filter(None, map(_package, IMPORT_PATTERN.findall(text))))


def _package(spec: str) -> str:
    """`@scope/name` or `name` from a specifier (a Deno `npm:` prefix, a subpath and an
    `@version` dropped: `npm:@noble/curves@1.4.0/secp256k1` is `@noble/curves`); empty for
    a path."""
    spec = spec.removeprefix(NPM)
    if spec.startswith((".", "/")):
        return ""
    parts = 2 if spec.startswith("@") else 1
    name = "/".join(spec.split("/", parts)[:parts])
    return name[:1] + name[1:].partition("@")[0]


# ---------------------------------------------------------------- the line pass


def _anchored(row: Row, text: str, folded: str) -> bool:
    """One of the row's anchors is in the text (`folded`: the text lower-cased, when some
    row in play ignores case, else the text itself)."""
    haystack = folded if row.ignore_case else text
    return any(anchor in haystack for anchor in row.anchors)


def _folds(rows: tuple[Row, ...]) -> bool:
    return any(row.ignore_case for row in rows)


def _starts_token(line: str, start: int) -> bool:
    before = line[start - 1:start]
    return not (before.isalnum() or before == "_")


def _row_hits(row: Row, line: str, folded: str, number: int) -> Iterator[Hit]:
    if not _anchored(row, line, folded) or row.vetoed(line):
        return iter(())
    return (Hit(row, m, number) for m in row.regex.finditer(line) if _starts_token(line, m.start()))


def _line_hits(rows: tuple[Row, ...], line: str, number: int, fold: bool) -> Iterator[Hit]:
    folded = line.lower() if fold else line
    for row in rows:
        yield from _row_hits(row, line, folded, number)


# ---------------------------------------------------------------- not a use (D33)


def _closed(line: str, opening: int) -> int:
    """Just past the `)` that closes the `(` at `opening`; the line's end when none does."""
    depth = 0
    for at in range(opening, len(line)):
        depth += (line[at] == "(") - (line[at] == ")")
        if depth == 0:
            return at + 1
    return len(line)


def _signature_end(line: str, name_end: int) -> int:
    """The end of the parameter list after a defined name (its default values are part of
    the definition, not a use); the name's end when no `(` follows."""
    opening = line.find("(", name_end)
    return name_end if opening < 0 else _closed(line, opening)


def definition_spans(line: str) -> Iterator[tuple[int, int]]:
    """From each definition keyword to the end of the parameter list of the name it defines
    (D33 a); the body after it (a one-line function) is code. An anonymous function
    (`func() {`, `function (x) {`) defines no name."""
    return ((m.start(), _signature_end(line, m.end("name"))) for m in _DEFINITION.finditer(line))


@functools.cache
def _opener(quotes: str) -> re.Pattern[str]:
    return re.compile("[" + re.escape(quotes) + "]")


def _escaped(line: str, at: int) -> bool:
    """An odd run of backslashes stands before `at`."""
    head = line[:at]
    return (len(head) - len(head.rstrip("\\"))) % 2 == 1


def _closing(line: str, start: int, quote: str) -> int:
    """The quote that closes a string whose text begins at `start`; the line's end when none."""
    at = line.find(quote, start)
    while at >= 0 and _escaped(line, at):
        at = line.find(quote, at + 1)
    return len(line) if at < 0 else at


def string_spans(line: str, quotes: str) -> Iterator[tuple[int, int]]:
    """(first character, closing quote) of each string literal on the line (D33 c); a string
    left open runs to the line's end. An escaped quote does not close a string, and a quote
    of the other kind inside it is text."""
    at = 0
    while (found := _opener(quotes).search(line, at)) is not None:
        end = _closing(line, found.end(), found.group())
        yield found.end(), end
        at = end + 1


Span = tuple[int, int]


def _interpolated(line: str, low: int, at: int) -> bool:
    """`at` is inside a `{...}` opened in the string after `low`: code that runs
    (`f"{md5(x)}"`, `"#{Digest::MD5.hexdigest(x)}"`, `$"{SHA1.Create()}"`)."""
    return line.rfind("{", low, at) > line.rfind("}", low, at)


def _hidden(line: str, at: int, definitions: list[Span], strings: list[Span]) -> bool:
    """A hit starting at `at` is no use: on a defined name or its parameters, or in the text
    of a string (not in an interpolation)."""
    if any(low <= at < high for low, high in definitions):
        return True
    return any(low <= at < high and not _interpolated(line, low, at) for low, high in strings)


def _uses(hits: list[Hit], line: str, quotes: str) -> list[Hit]:
    """The hits that are uses (`_hidden`); the spans are computed only on a line with hits,
    and strings only in a language whose quotes are known."""
    if not hits:
        return hits
    definitions = list(definition_spans(line))
    strings = list(string_spans(line, quotes)) if quotes else []
    return [hit for hit in hits if not _hidden(line, hit.match.start(), definitions, strings)]


def scan_text(text: str, language: str) -> Scan:
    """Hits of the rows for `language` in `text`; comment lines skipped. Long lines are counted
    only in a text some row is interested in (elsewhere they hide nothing). Text and lines are
    lower-cased only when a row in play ignores case."""
    scan = Scan()
    rows = _rows_in_play(text, language)
    if not rows:
        return scan
    run = _Pass(rows, _folds(rows), QUOTES.get(language, ""), KEY_HINT.search(text) is not None)
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        _scan_line(scan, run, line, number)
    scan.hits = _paired(scan.hits, run, lines)
    return scan


def _paired(hits: list[Hit], run: _Pass, lines: list[str]) -> list[Hit]:
    """The hits with markers resolved (`_confirmed`), then signers (`_signed`); each pass
    runs only when a row in play needs it."""
    text = _Text(lines, run.quotes)
    if any(row.paired for row in run.rows):
        hits = _confirmed(hits, text)
    return _signed(hits, text) if any(r.signs for r in run.rows) else hits


Place = tuple[int, int]  # (line, column)


@dataclass(frozen=True, slots=True)
class _Text:
    """The lines of one text and its language's string quotes, for reading a call forward."""

    lines: list[str]
    quotes: str


def _confirmed(hits: list[Hit], text: _Text) -> list[Hit]:
    """Marker hits dropped; a hit that needs confirming kept, with `via` set, only when a hit
    of its `confirmed_by` row confirms it (`_confirm`); a `receiver` hit kept only when its
    receiver was made by its marker (`_received`). One pass to index the markers by (row id,
    line) and the names they assign by (row id, name) with the first place, then at most
    `within + 1` lookups per hit."""
    markers: dict[tuple[str, int], Hit] = {}
    names: dict[tuple[str, str], Place] = {}
    for hit in hits:
        if hit.row.extra.get("marker"):
            markers.setdefault((hit.row.id, hit.line), hit)
            names.setdefault((hit.row.id, _assigned(hit)), (hit.line, hit.match.start()))
    return [found for hit in hits if (found := _resolve(hit, markers, names, text)) is not None]


def _resolve(hit: Hit, markers: Mapping[tuple[str, int], Hit],
             names: Mapping[tuple[str, str], Place], text: _Text) -> Hit | None:
    if hit.row.extra.get("marker"):
        return None
    needed = hit.row.extra.get("confirmed_by")
    if needed is not None:
        return _confirm(hit, needed, markers, text)
    return hit if _received(hit, names, text.quotes) else None


def _received(hit: Hit, names: Mapping[tuple[str, str], Place], quotes: str) -> bool:
    """No `receiver` row; or a chained call (the `receiver` group took no part) on one whole
    construction (`_chained`); or the receiver's name assigned from a hit of the `receiver`
    row before the match: on an earlier line, or to its left on the same line."""
    needed = hit.row.receiver
    if needed is None:
        return True
    name = hit.match.group(RECEIVER)
    if name is None:
        return _chained(hit.match, quotes)
    made = names.get((needed, name))
    return made is not None and made < (hit.line, hit.match.start())


def _chained(match: re.Match[str], quotes: str) -> bool:
    """The match's first `(` closes at its last `)`, string text not counted: the call is
    chained on one construction (`new SiweMessage(JSON.parse(x)).verify(`); or one `)`
    before it, when a `(` opens just before the match (`(new SiweMessage(x)).verify(`).
    The row's match starts at `new`, never at a `(`, so a line of brackets costs no more
    than any other line (ReDoS gate)."""
    line, start, end = _masked(match.string, quotes), match.start(), match.end()
    close, last = _closed(line, line.find("(", start, end)), line.rfind(")", start, end) + 1
    return close == last or (close == last - 1 and line[:start].rstrip().endswith("("))


def _confirm(hit: Hit, needed: str, markers: Mapping[tuple[str, int], Hit],
             text: _Text) -> Hit | None:
    """The hit with its first `needed` marker (`_first_marker`); with `in_call`, only when
    that marker starts inside the hit's call (`_inside`)."""
    via = _first_marker(hit, needed, markers)
    if via is None or (hit.row.extra.get(IN_CALL) and not _inside(hit, via, text)):
        return None
    return Hit(hit.row, hit.match, hit.line, via)


def _first_marker(hit: Hit, needed: str, markers: Mapping[tuple[str, int], Hit]) -> Hit | None:
    """The first `needed` marker hit on the hit's line or within `within` lines after."""
    window = range(hit.line, hit.line + hit.row.extra["within"] + 1)
    return next((markers[(needed, n)] for n in window if (needed, n) in markers), None)


def _inside(hit: Hit, via: Hit, text: _Text) -> bool:
    """`via` starts after the first `(` of the hit's match and before the bracket that closes
    it (`_call_args`); O(length) of the at most `within + 1` lines read."""
    opening = hit.match.string.find("(", hit.match.start()) + 1
    code = _code(text.lines[hit.line - 1:via.line], text.quotes)
    end = len(code) - len(via.match.string) + via.match.start()
    return opening <= end and _call_args(code[opening:end]) is None


def _signed(hits: list[Hit], text: _Text) -> list[Hit]:
    """Signer hits resolved (`via`: the key hit of the name they sign with), or dropped; one
    pass in line order, one dict lookup per hit."""
    keys: dict[str, Hit] = {}
    return [found for hit in hits if (found := _signing(hit, keys, text)) is not None]


def _signing(hit: Hit, keys: dict[str, Hit], text: _Text) -> Hit | None:
    """A signer hit with its key, or None; any other hit as it is, a key-making hit first
    bound to the name its line assigns."""
    if not hit.row.signs:
        _bind(hit, keys)
        return hit
    key = keys.get(_signer_name(hit, text) or "")
    return None if key is None else Hit(hit.row, hit.match, hit.line, key)


def _signer_name(hit: Hit, text: _Text) -> str | None:
    """The name a certificate is signed with: the row's `signer` group, else the last
    argument of the call the match opens (`call_signer`)."""
    group = hit.row.signer
    if group is not None:
        return hit.match.group(group)
    return _last_name(_call_args(_call_text(text, hit.line - 1, hit.match.end())))


def _call_text(text: _Text, index: int, start: int) -> str:
    """The code from `start` on line `index`: at most `CALL_LINES` lines, up to the first
    line over the line cap, comment lines left out, string text masked."""
    return _code(takewhile(_fits, text.lines[index:index + CALL_LINES]), text.quotes)[start:]


def _code(lines: Iterable[str], quotes: str) -> str:
    """The lines joined, a comment line left blank and string text masked, so a bracket or a
    comma in either is not code; every line keeps its place."""
    return "\n".join("" if COMMENT_INDICATORS.match(line) else _masked(line, quotes)
                     for line in lines)


def _fits(line: str) -> bool:
    return len(line) <= LINE_CAP


def _masked(line: str, quotes: str) -> str:
    """The line with the text of each string literal replaced by `_` (same length), so a
    bracket or comma inside a string is not code."""
    for low, high in string_spans(line, quotes) if quotes else ():
        line = line[:low] + "_" * (high - low) + line[high:]
    return line


def _call_args(text: str) -> list[str] | None:
    """The top-level arguments of a call whose text starts just past its `(`, split at the
    commas outside nested brackets; None when the call does not close in `text`."""
    depth, start, args = 1, 0, []
    for at, char in enumerate(text):
        depth += (char in _OPEN) - (char in _CLOSE)
        if depth == 0:
            return [*args, text[start:at]]
        if char == "," and depth == 1:
            args.append(text[start:at])
            start = at + 1
    return None


def _last_name(args: list[str] | None) -> str | None:
    """The last non-blank argument (a trailing comma leaves a blank one), when a bare name."""
    last = next((arg.strip() for arg in reversed(args or ()) if arg.strip()), "")
    return last if _NAME.fullmatch(last) else None


def _bind(hit: Hit, keys: dict[str, Hit]) -> None:
    """The name assigned before a match: bound to a key-making hit (`key, err :=
    rsa.GenerateKey(`), unbound by any other hit (`key, _ := ecdsa.GenerateKey(`)."""
    bound = _bound(hit)
    if bound is None:
        return
    if hit.row.use_seen:
        keys.pop(bound.group("name"), None)
    else:
        keys[bound.group("name")] = hit


def _bound(hit: Hit, binds: re.Pattern[str] = _BINDS) -> re.Match[str] | None:
    """The assignment just before the match on its line (`_BINDS`), or None."""
    return binds.fullmatch(hit.match.string, 0, hit.match.start())


def _assigned(hit: Hit) -> str:
    """The name a marker hit's line assigns just before the match (`_RECEIVES`), else ""."""
    bound = _bound(hit, _RECEIVES)
    return "" if bound is None else bound.group("name")


def _rows_in_play(text: str, language: str) -> tuple[Row, ...]:
    """The rows for `language` with an anchor somewhere in `text`; a row with `imports` only
    where the text names and imports one of its packages (`_gated`)."""
    split = _split(language)
    return _opening(split.rows, text) if split.quotes(text) else _anchored_rows(split, text)


def _anchored_rows(split: _Split, text: str) -> tuple[Row, ...]:
    """The ungated rows with an anchor somewhere in `text` (the path of every text that quotes
    no gated package), in table order: each distinct anchor is looked for once, the text is
    lower-cased only when an ignore-case row is among them."""
    found = _present(split.plain, text)
    if split.folded:
        found |= _present(split.folded, text.lower())
    return tuple(split.ungated[at] for at in sorted(found))


Anchors = tuple[tuple[str, tuple[int, ...]], ...]


def _present(anchors: Anchors, text: str) -> set[int]:
    """The positions of the rows with one of their anchors in `text`."""
    return {at for anchor, rows in anchors if anchor in text for at in rows}


def _anchor_index(rows: tuple[Row, ...], fold: bool) -> Anchors:
    """Each distinct anchor of the rows that do (`fold`) or do not ignore case, with the
    positions of the rows that have it."""
    index: dict[str, list[int]] = {}
    for at, anchor in _anchors_of(rows, fold):
        index.setdefault(anchor, []).append(at)
    return tuple((anchor, tuple(found)) for anchor, found in index.items())


def _anchors_of(rows: tuple[Row, ...], fold: bool) -> Iterator[tuple[int, str]]:
    """(position, anchor) of each anchor of the rows that do (`fold`) or do not ignore case."""
    return ((at, anchor) for at, row in enumerate(rows) if row.ignore_case == fold
            for anchor in row.anchors)


def _opening(rows: tuple[Row, ...], text: str) -> tuple[Row, ...]:
    """The rows with an anchor in `text`, a gated row also with one of its package names;
    then the gates (`_gated`)."""
    folded = text.lower() if _folds(rows) else text
    found = functools.cache(text.__contains__)
    return _gated(tuple(r for r in rows if _kept(r, found, text, folded)), text)


@dataclass(frozen=True, slots=True)
class _Split:
    """A language's rows, with the ungated ones apart (and the index of their anchors) and the
    patterns for a quoted package stem of any gated row. A gate opens only on a quoted name the reader finds, so a text
    without such a quote keeps the ungated rows alone: one search per quote character
    (a fixed first character searches several times faster than a choice of two) instead
    of one per name."""

    rows: tuple[Row, ...]
    ungated: tuple[Row, ...]
    quoted: tuple[re.Pattern[str], ...]
    plain: Anchors
    folded: Anchors

    @classmethod
    def of(cls, rows: tuple[Row, ...]) -> "_Split":
        ungated = tuple(row for row in rows if not row.gate)
        return cls(rows, ungated, _quoted(_stems(rows)), _anchor_index(ungated, False),
                   _anchor_index(ungated, True))

    def quotes(self, text: str) -> bool:
        """A gated row's package stem is quoted somewhere in `text` (a Deno `npm:` before it)."""
        return any(p.search(text) for p in self.quoted)


def _stems(rows: tuple[Row, ...]) -> str:
    """The gated rows' package stems, escaped, as one alternation ("" when none)."""
    return "|".join(sorted({re.escape(stem) for row in rows for stem, _ in row.gate}))


def _quoted(stems: str) -> tuple[re.Pattern[str], ...]:
    """One pattern per quote character for a quoted stem; none without stems."""
    return tuple(re.compile(f"{quote}(?:{NPM})?(?:{stems})") for quote in "'\"") if stems else ()


_SPLITS: dict[str, _Split] = {}


def _split(language: str) -> _Split:
    """The split of the language's rows: one per language, rebuilt when its row tuple is a
    new one (`rows_by_language` is cached; rebuilt, it gives new tuples)."""
    rows = rows_by_language().get(language, ())
    split = _SPLITS.get(language)
    if split is None or split.rows is not rows:
        split = _SPLITS[language] = _Split.of(rows)
    return split


def _kept(row: Row, found: Callable[[str], bool], text: str, folded: str) -> bool:
    """The cheap checks: (a) the row's package names, then (b) its anchors, in the text."""
    return _named(row, found) and _anchored(row, text, folded)


def _named(row: Row, found: Callable[[str], bool]) -> bool:
    """No gate, or one of its package names occurs in the text. `found` remembers each text
    check, so a stem or name shared by several rows is looked for once per file."""
    return not row.gate or any(found(stem) and found(name) for stem, name in row.gate)


def _gated(rows: tuple[Row, ...], text: str) -> tuple[Row, ...]:
    """The rows whose gate is open: the import reader runs once, only when a gated row is
    left after the cheap checks."""
    return _opened(rows, imported(text)) if any(row.gate for row in rows) else rows


def _opened(rows: tuple[Row, ...], names: frozenset[str]) -> tuple[Row, ...]:
    """The rows without a gate, and those sharing a name with the file's imports."""
    return tuple(row for row in rows if _open(row, names))


def _open(row: Row, names: frozenset[str]) -> bool:
    """No gate, or one of the row's package names is among the file's imports."""
    return not row.gate or any(name in names for _, name in row.gate)


def _scan_line(scan: Scan, run: _Pass, line: str, number: int) -> None:
    """One line: counted when too long to match (D26), skipped when a comment; its uses and
    the key file paths it names are kept."""
    if len(line) > LINE_CAP:
        scan.long_lines += 1
    elif not COMMENT_INDICATORS.match(line):
        scan.hits.extend(_uses(list(_line_hits(run.rows, line, number, run.fold)), line, run.quotes))
        scan.paths.extend(_key_paths(line, number) if run.paths else ())


def _key_paths(line: str, number: int) -> Iterator[tuple[str, int]]:
    """The string literals on the line that name a key file, with the line number."""
    return ((m.group("path"), number) for m in PATH_LITERAL.finditer(line))
