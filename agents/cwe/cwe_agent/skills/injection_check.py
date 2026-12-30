"""CWE injection vulnerability detection skill."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from cwe_agent.catalog import enrich_finding
from cwe_agent.skills._ast_head import (
    AstAnswer,
    ast_answers,
    ast_owns,
    ast_walk,
    emit_at,
    hint_groups,
    model_line,
    regex_row,
    unread_sinks,
)
from cwe_agent.skills._lexical import MAX_SCAN_CHARS
from cwe_agent.skills._literal_provenance import constant_sprintf
from shared.ast.consume import (
    FamilyRule,
    argument_lines,
    command_param,
    process_flow,
    sink_flows,
    sink_lines,
    statement_flow,
    statement_param,
)
from shared.ast.limits import MAX_STATEMENT_HEAD
from shared.ast.sql_shape import SQL_EDGE, opens_statement, sql_shape, statement_head
from shared.language import detect_language
from shared.lazy_exports import lazy_tools
from shared.tools.code_view import CodeView
from shared.tools.file_scanner import (
    SAFE_IMPORT_LINE,
    is_generated_file,
    is_non_code_line,
    is_prose_file,
    is_test_file,
    read_file_lines,
    read_file_safe,
    scan_code_files,
)
from shared.tools.framework_html import is_framework_style_injection
from shared.tools.obfuscation import check_obfuscation
from shared.tools.snippet import extract_snippet

if TYPE_CHECKING:
    from shared.ast.flow import Flow

# CWE-89: SQL Injection.
#
# All four common Python string-construction antipatterns are now
# matched, plus Go's Sprintf / direct concat:
#   - f-string with placeholder            f"SELECT ... {var}"
#   - .format(...)                          "SELECT ...".format(x)
#   - %-formatting                          "SELECT ... %s" % var       (NEW)
#   - + concatenation                       query = "SELECT " + var
#   - Sprintf                               fmt.Sprintf("SELECT %s", x)
# A DML verb, bounded on BOTH sides. The right-only `\b` in the original let
# `DROP` match inside "backdrop-filter" under re.IGNORECASE.
_SQL_VERB = r"(?<![A-Za-z0-9_$])(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b"

# The LOOSE clause: a DML-looking word plus an interpolation inside one template
# literal. This is weak evidence on its own — insert/update/select/delete are
# ordinary English verbs, so every interpolated log line qualifies — so findings
# from this clause alone must pass `_sql_evidence()`.
_JS_TEMPLATE_LOOSE = re.compile(
    r"`[^`]{0,400}" + _SQL_VERB + r"[^`]{0,400}\$\{", re.IGNORECASE
)



def _sql_clause(select_list: str, update_target: str) -> str:
    """A DML verb with its mandatory clause, adjacent: real SQL shape. ``select_list``
    spans SELECT to FROM, ``update_target`` is UPDATE's table."""
    return (
        rf"(?:SELECT{select_list}FROM\s"
        r"|INSERT\s+INTO\s"
        rf"|UPDATE\s+{update_target}\s+SET\s"
        r"|DELETE\s+FROM\s"
        r"|DROP\s+(?:TABLE|DATABASE)\s)"
    )


# The BIGRAM clause: a verb with its mandatory clause, adjacent. Real SQL shape,
# strong evidence. Quantifiers stay bounded so the alternation is ReDoS-safe.
_JS_TEMPLATE_BIGRAM = re.compile(
    r"`[^`]{0,400}?"
    # Identifier class accepts quoted/bracketed columns: the audited true
    # positive `SELECT "passwordHash" FROM users ...` failed the bigram without
    # the quote and bracket characters here.
    + _sql_clause(r"\s+[\w*.,\s()\"'\[\]]{1,120}?\s+", r"[\w.\"'\[\]]{1,60}")
    + r"[^`]{0,400}\$\{",
    re.IGNORECASE,
)

# The same shape for the formatting clauses (f-string, `.format`, `%`, Sprintf) is
# `sql_shape` in `shared.ast.sql_shape` (feature 0105); `SQL_EDGE` is imported from there.

# A SQL EXECUTION sink — the thing that turns a string into a query. Kept
# generous on purpose: a missing sink here costs a true positive.
#
# NEVER add `sql` to the tagged-template veto below: postgres.js exposes a real
# sink as sql`...`, and vetoing it would blind the detector to that whole
# library.
#
# Project wrappers are matched by what their name says they do, not by a list of
# names: any callee ending in `runSql` / `batchInsert` (`gatewayRunSql(`,
# `storeBatchInsert(`) executes the string it is handed.
_SQL_SINK = re.compile(
    r"\.\s*(?:query|execute|executemany|raw|unsafe|queryRaw|executeRaw"
    r"|QueryRow(?:Context)?|QueryContext|ExecContext|Query|Exec)\s*\("
    r"|\b\w*(?:runSql|batchInsert)\s*\(|\b(?:rawQuery|knex\.raw"
    r"|sequelize\.query|cursor\.execute)\s*\("
    r"|\$(?:queryRaw|executeRaw)\b",
    re.IGNORECASE,
)

# The formatting clauses run in every language, so their sinks are named by what
# a call does, not by one library: a member call (`.`, `->`, `::`) whose name
# starts query/execute/exec/prepare (`stmt.executeQuery(`, `$db->prepare(`,
# `cmd.ExecuteReader(`), a query factory (`em.createQuery(`), a function named
# `<api>_query` / `_exec` / `_execute` / `_prepare` (`mysqli_query(`,
# `pg_query(`), and a command object built from the string (`new SqlCommand(`).
# Without these a PHP or Java statement split over two lines lost its row.
_SQL_CALL_SINK = re.compile(
    r"(?:\.|->|::)\s*(?:query|execute|exec|prepare)\w*\s*\("
    r"|\bcreate\w{0,20}Query\s*\("
    r"|\b\w*?_(?:query|exec|execute|prepare)\s*\("
    r"|\bnew\s+\w{0,30}Command\s*\(",
    re.IGNORECASE,
)

# Contexts that consume a string for DISPLAY, not execution. Each of these
# produced a measured CRITICAL false positive.
_NON_SQL_CONSUMER = re.compile(
    r"console\s*\.\s*\w+\s*\("
    r"|\b(?:logger|log|winston|pino)\s*\.\s*"
    r"(?:trace|debug|info|warn|warning|error|fatal|log)\s*\("
    r"|\bnew\s+\w*Error\s*\("
    r"|\b\w+\s*=\s*\{\s*`"                      # JSX attribute: ariaLabel={`...`}
    r"|(?:styled(?:\.\w+|\([^)]*\))?|css|keyframes|createGlobalStyle"
    r"|gql|graphql|html|tw|cx|classNames)\s*`"  # tagged templates (NOT sql)
    r"|\bi18n\s*\.\s*t\s*\(|(?<![\w.])t\s*\(\s*`",
    re.IGNORECASE,
)

# How far back to look for the sink. The audited true positives put the sink on
# the line ABOVE the SQL (`await gatewayRunSql(` then the template literal), so a
# match-line-only check would drop them.
_SQL_EVIDENCE_LOOKBACK = 3


def _sql_require_sink() -> bool:
    """One-release rollback for the evidence gate."""
    return os.getenv("VULTURE_CWE_SQL_REQUIRE_SINK", "true").strip().lower() != "false"


# A SQL string-escaping helper. An interpolation that passes through one of
# these is quoted and escaped, so it is not injection -- and the escaper is
# frequently NOT on the flagged line: it can be one hop through a local
# (`const p = sqlStr(v)` then `${p}`), or in a sibling row-builder of the same
# call (`(values) => ... VALUES ${values}` beside `(r) => (${sqlStr(r.id)})`).
#
# `sqlStr` is here as a NAME SHAPE, not a nod to one project: the pattern
# matches the sql*/escape*/quote* family generally.
_SQL_ESCAPER = re.compile(
    r"\b(?:[A-Za-z_$][\w$]{0,40}\.)?"
    r"(?:sql[A-Z]\w{0,30}"
    r"|escape(?:Literal|Identifier|Like\w{0,20}|String|Sql\w{0,10})?"
    r"|quote(?:Literal|Identifier|Ident)?"
    r"|sanitize\w{0,20}"
    r")\s*\("
)

# Lines each side of the flagged template to search. MEASURED, not guessed:
# across 8 audited CWE-89 rows on one target, radius 6 separates all 5 escaped
# rows from all 3 genuinely-raw rows, while radius 3 misses one (the escaper
# sat in a row-builder 4 lines below). Calibrated on a single target -- widen
# only with new measurement.
_SQL_ESCAPER_RADIUS = 6


# Comments only -- NOT string literals. The escaper we are looking for lives
# INSIDE the template literal (`... WHERE id = ${sqlStr(x)}`), so blanking
# string literals would erase the evidence. A comment naming an escaper must
# still not excuse a raw interpolation, hence stripping comments.
_COMMENT_ONLY = re.compile(r"//[^\n]*$|#[^\n]*$|/\*.*?\*/")


def _strip_comments_only(line: str) -> str:
    """Remove comments, PRESERVING string and template literals."""
    return _COMMENT_ONLY.sub("", line)


def _sql_escaper_nearby(lines: Sequence[str], line_num: int) -> bool:
    """True if a SQL-escaping helper appears within the measured radius.

    ``line_num`` is 1-based, matching the callers in this module. Comments and
    string literals are stripped first, so a comment naming an escaper cannot
    excuse a raw interpolation.
    """
    lo = max(0, line_num - 1 - _SQL_ESCAPER_RADIUS)
    hi = min(len(lines), line_num + _SQL_ESCAPER_RADIUS)
    return any(
        _SQL_ESCAPER.search(_strip_comments_only(text))
        for text in lines[lo:hi]
    )


def _sql_evidence(line: str, line_num: int, lines: Sequence[str]) -> bool:
    """Whether a LOOSE-clause match has evidence it is really SQL.

    Tier 1 — a SQL execution sink WITHIN the window, looking both BACKWARD and
    FORWARD. The two directions are deliberately asymmetric:

      * the sink may be either side of the SQL. The commonest real shape hoists
        the query into a variable and executes it on the NEXT line:
            logger.info('looking up user');
            const q = `SELECT * FROM users WHERE id = ${id}`;
            return db.query(q);
        A backward-only sink probe misses `db.query` entirely while the log line
        above vetoes the finding — genuine injection, silently dropped. That
        regression was caught by an adversarial review, not by the FP corpus,
        because the measured target happened not to contain the shape.
      * the veto stays BACKWARD-only. A display consumer *above* the match is
        the wrapped-call continuation shape (`console.error(` on one line, the
        template literal on the next), which is 5 of the 15 measured false
        positives. A consumer *below* says nothing about this line.

    Tier 2 — no sink either way: veto on a display-only consumer, else require
    the verb+clause bigram (real SQL shape) on the line itself.
    """
    start = max(0, line_num - 1 - _SQL_EVIDENCE_LOOKBACK)
    veto_window = _joined(lines, start, line_num)
    sink_window = _joined(lines, start, line_num + _SQL_EVIDENCE_LOOKBACK)

    if _SQL_SINK.search(sink_window):
        return True
    if _NON_SQL_CONSUMER.search(veto_window):
        return False
    return bool(_JS_TEMPLATE_BIGRAM.search(line))


def _joined(lines: Sequence[str], start: int, end: int, sep: str = "\n") -> str:
    """``lines[start:end]`` joined, each cut at MAX_SCAN_CHARS so a window's cost is
    bounded whatever the file."""
    return sep.join(text[:MAX_SCAN_CHARS] for text in lines[max(0, start):end])


def _template_evidence(m: re.Match[str], line_num: int, lines: Sequence[str]) -> bool:
    return _sql_evidence(m.string, line_num, lines)


def _format_evidence(m: re.Match[str], line_num: int, lines: Sequence[str]) -> bool:
    """Whether a formatting-clause match (f-string, `.format`, `%`, Sprintf) is SQL.

    These clauses match a DML-looking word in any formatted string, and the word
    is ordinary English: `f"DELETE {ep} returned 200"` reported an HTTP method,
    `"Unable to delete volume '%s'" % v` a log message. Evidence it is SQL:

      * a SQL sink within the window either side (as for template literals, with
        the language-neutral sinks of `_SQL_CALL_SINK`);
      * else, unless the string is handed to a display consumer opened BEFORE it
        on the line (`log.info(f"DELETE ...")`), SQL shape on the line or a
        neighbour (a statement split over adjacent literals).

    Unlike the template-literal gate a consumer elsewhere vetoes nothing:
    `log.info("deleting %s", uid)` on the line above `q = f"DELETE FROM users
    ..."`, or `log.info(q)` after it on the same line, is a log call next to a
    query, not the query's consumer.
    """
    start = line_num - 1 - _SQL_EVIDENCE_LOOKBACK
    sinks = _joined(lines, start, line_num + _SQL_EVIDENCE_LOOKBACK)
    if _SQL_SINK.search(sinks) or _SQL_CALL_SINK.search(sinks):
        return True
    if _NON_SQL_CONSUMER.search(m.string, 0, _sql_text_start(m)):
        return False
    return sql_shape(_joined(lines, line_num - 2, line_num + 1, " "))


_DML_WORD = re.compile(r"SELECT|INSERT|UPDATE|DELETE|DROP", re.IGNORECASE)


def _sql_text_start(m: re.Match[str]) -> int:
    """Where the SQL-looking text of a clause match begins: its first DML word."""
    verb = _DML_WORD.search(m.string, m.start(), m.end())
    return m.start() if verb is None else verb.start()


# The formatting clauses. Each matches a DML-looking word plus a formatting
# construct, which English messages satisfy as readily as SQL does, so each needs
# `_format_evidence` (see `_SQL_EVIDENCE`).
# A verb in one literal and a `{` after it in the same literal. The first verb is
# committed to (atomic), then the literal is read to its first `{` or quote: the
# same matches as `f"[^"]*VERB[^"]*\{`, without re-splitting the literal per verb.
_FSTRING_DQ = re.compile(r'f"(?>[^"]*?(?:SELECT|INSERT|UPDATE|DELETE|DROP))[^"{]*+\{')
_FSTRING_SQ = re.compile(r"f'(?>[^']*?(?:SELECT|INSERT|UPDATE|DELETE|DROP))[^'{]*+\{")
_FORMAT_ARG = re.compile(r"\.format\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)", re.IGNORECASE)
# `.format(` called ON the SQL text: the first DML verb on the line, then the
# first `.format(` after it whose receiver (up to two blanks back) is a literal or
# a `)`; `_formats_a_literal` then checks that receiver and the later `.format(`
# calls. `.format(` is case-sensitive: Go's `time.Now().Format(` is another
# method. It was `VERB\s.*\.format\(` under IGNORECASE, which fired on a
# parameterised Go UPDATE whose argument list formats a timestamp, and on JS
# `moment().format(`. Anchored, atomic and possessive: one linear pass.
_RECEIVER_END = r"(?:(?<=[\"')])|(?<=[\"')][ \t])|(?<=[\"')][ \t]{2}))"
_NOT_RECEIVER_END = r"(?<![\"')])(?<![\"')][ \t])(?<![\"')][ \t]{2})"
_FORMAT_ON_LITERAL = re.compile(
    r"^(?>[^\n]*?" + SQL_EDGE + r"(?:SELECT|INSERT|UPDATE|DELETE)\s)"
    r"(?:[^.\n]++|\.(?!(?-i:format)\()|" + _NOT_RECEIVER_END + r"\.(?-i:format)\()*+"
    + _RECEIVER_END + r"\.(?-i:format)\(",
    re.IGNORECASE,
)
# Likewise `"...VERB..." % x`, committed to the first verb of the literal.
_PERCENT_FORMAT = re.compile(
    r'["\'](?>[^"\']*?(?:SELECT|INSERT|UPDATE|DELETE|DROP))[^"\']*+["\']\s*+%\s*+[\w(]',
    re.IGNORECASE,
)
_SPRINTF_SQL = re.compile(r'Sprintf\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)', re.IGNORECASE)

SQL_INJECTION_PATTERNS = [
    # f-strings
    _FSTRING_DQ,
    _FSTRING_SQ,
    # .format(...)
    _FORMAT_ARG,
    _FORMAT_ON_LITERAL,
    # %-formatting against a SQL string. Two complementary shapes
    # because the SQL keyword can be in either operand of `%`.
    _PERCENT_FORMAT,
    # The left-hand name is the evidence (`query = "..." % x`): no gate.
    re.compile(
        r'(?:query|sql|stmt)\s*=\s*["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE)[^"\']*["\']\s*%',
        re.IGNORECASE,
    ),
    # Sprintf (Go)
    _SPRINTF_SQL,
    # Concatenation
    re.compile(r'(?:query|sql|stmt)\s*=\s*["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE)[^"\']*["\']\s*\+',
               re.IGNORECASE),
    re.compile(r'(?:query|sql)\s*=\s*[f"\'"].*\+'),
    # JS/TS template literal with an interpolated value inside a DML
    # statement:  db.query(`SELECT ... WHERE id = ${req.params.id}`)
    #
    # Every pattern above is Python- or Go-shaped, so Node was entirely
    # uncovered: Node login and search routes that build SQL by template-literal
    # interpolation — textbook injection — produced zero CWE-89 findings.
    # Requiring BOTH a DML keyword and a `${` keeps static template
    # literals and parameterised calls (which use quotes, not backticks)
    # out of the results.
    # The DML verb needs a boundary on BOTH sides. With `\b` only on the right
    # and re.IGNORECASE, `DROP` matched inside "back*drop*-filter", so a
    # styled-components CSS interpolation was reported as CRITICAL SQL
    # injection. `$` is in the lookbehind class because `$` is a legal JS
    # identifier character.
    _JS_TEMPLATE_LOOSE,
    # Feature 0070: the previous clause-only branch was
    #   `[^`]*\$\{[^`]*\b(?:FROM|WHERE|VALUES|SET)\b[^`]*`
    # under re.IGNORECASE. English prose is full of those words, so it fired
    # on "instructions on how to *set* up and configure the Alchemy API" and
    # "the bonus points *from* this order will be added" — 3 CRITICAL false
    # positives in one sweep and zero true positives (both genuine SQLi
    # sites come from the verb branch above).
    #
    # A single clause keyword is not evidence of SQL. A *bigram* — verb plus
    # its mandatory clause, adjacent — is. Every quantifier below is bounded
    # so the alternation stays ReDoS-safe on adversarial input.
    _JS_TEMPLATE_BIGRAM,
]

_JS_TEMPLATE_CLAUSES = (_JS_TEMPLATE_LOOSE, _JS_TEMPLATE_BIGRAM)

# The clauses that need evidence their string is SQL, and the evidence each takes.
# The clauses not listed carry their own: an assignment to `query`/`sql`/`stmt`.
# The one-release rollback `VULTURE_CWE_SQL_REQUIRE_SINK=false` lifts every gate
# here; it does not restore the `.format(` receiver or the Go constant-Sprintf
# test, which define what the clauses match.
_SQL_EVIDENCE: dict[re.Pattern[str], Callable[[re.Match[str], int, Sequence[str]], bool]] = {
    **dict.fromkeys(_JS_TEMPLATE_CLAUSES, _template_evidence),
    **dict.fromkeys(
        (_FSTRING_DQ, _FSTRING_SQ, _FORMAT_ARG, _FORMAT_ON_LITERAL, _PERCENT_FORMAT, _SPRINTF_SQL),
        _format_evidence,
    ),
}

# CWE-78: OS Command Injection
#
# Real CWE-78 = passing user input to a shell. In Python that means the
# patterns below — os.system / os.popen / subprocess.* with shell=True.
# In Go, `exec.Command(name, arg, ...)` does NOT invoke a shell; argv
# concatenation there is a different vulnerability class (CWE-88 argument
# injection or CWE-94 code injection if the binary is an interpreter).
# We retain a narrow Go pattern that flags ONLY shell-binary invocations
# explicitly: exec.Command("sh"/"bash"/"/bin/sh"/etc., "-c", ...).
COMMAND_INJECTION_PATTERNS = [
    re.compile(r"os\.system\("),
    re.compile(r"os\.popen\("),
    re.compile(r"subprocess\.(?:call|run|Popen)\([^)]*shell\s*=\s*True"),
    re.compile(r'exec\.Command\(\s*"(?:sh|bash|zsh|/bin/(?:sh|bash|zsh))"\s*,'),
    # Feature 0060: cross-language OS-command sinks moved here from the
    # dangerous_function skill (were mis-attributed as CWE-676). Each is an
    # unambiguous shell/command-execution API — receiver-anchored so benign
    # same-named method calls (e.g. Statement.exec()) are not matched.
    re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),          # Java
    re.compile(r"\bnew\s+ProcessBuilder\s*\("),                 # Java
    re.compile(r"(?<![\w.>])(?:shell_exec|passthru|proc_open)\s*\("),  # PHP
]

# CWE-78's identity, defined once (feature 0102, LLD §9.3, D19): the regex body and the AST
# head both emit these strings. The AST tier owns the check on every file it parses cleanly;
# the regex body on every other file (D10). No gate; its one named heuristic is D25's
# ``command_param`` (A42 (1)): a parameter reaching a sink that shells it, or a built
# argument, with no caller in the file, reports. It reports the command flows E4 gives CWE-78
# (``process_flow``, feature 0105).
_RULE_78 = FamilyRule(
    family="command",
    check_id="cwe.injection.command",
    category="CWE-78",
    severity="critical",
    title="OS command injection",
    recommendation="Use subprocess with shell=False and list arguments",
    cwe_id="78",
    heuristic=command_param,
    accepts=process_flow,
)

# CWE-89's identity, defined once (feature 0105, LLD §4.6): the regex body's rows (``_check_sql``)
# and the AST head's rows of the command flows E4 gives CWE-89 (``statement_flow``: a call whose
# argument is statement text, or whose receiver is a data store), D25's heuristic under its
# own token (``statement_param``). The regex body runs on every line and wins: an AST row
# stands only where no regex row covers its flow (``_statement_rows``).
_RULE_89 = FamilyRule(
    family="command",
    check_id="cwe.injection.sql",
    category="CWE-89",
    severity="critical",
    title="SQL injection via string interpolation",
    recommendation="Use parameterized queries or prepared statements",
    cwe_id="89",
    heuristic=statement_param,
    accepts=statement_flow,
)

# Validation-guard patterns. If any of these match within the radius of
# an injection-pattern hit, the detector treats the call as guarded and
# does NOT emit a finding. Mirrors the `_has_safe_context` approach used
# by the XSS skill.
SAFE_VALIDATION_PATTERNS = re.compile(
    r"(?:"
    r"regexp\.MustCompile|"               # Go: precompiled regex
    r"\bre\.compile\s*\(|"                # Python: precompiled regex
    r"\.MatchString\s*\(|"                # Go: regexp.MatchString
    r"\.match\s*\(|"                      # Python: pattern.match()
    r"\bIsValid\w*|"                      # Go: IsValidX, IsValidPython, ...
    r"\bis_valid\w*|"                     # Python snake_case: is_valid_*
    r"\b[Vv]alidate\w+|"                  # validate_x / ValidateX
    r"\b[Ss]anitize\w+|"                  # sanitize_x / SanitizeX
    r"\bshlex\.(?:quote|split)\s*\(|"     # Python: command-escaping helpers
    r"\bshell_quote\s*\(|"                # custom shell-quote helpers
    r"\.isidentifier\s*\(|"               # Python: name.isidentifier()
    r"allowlist|allow_list|whitelist"     # allowlist-style guards
    r")",
)

# CWE-79: Cross-site Scripting (XSS)
#
# Feature 0070: the list knew React (`dangerouslySetInnerHTML`), Vue
# (`v-html`), jQuery and raw DOM — but no Angular idiom at all, so an
# Angular codebase was effectively unscanned for XSS. Two sinks added:
#
#   * `bypassSecurityTrust*` — the explicit "turn Angular's sanitizer off"
#     escape hatch. Every call is a deliberate trust decision worth a row.
#   * `[innerHTML]="expr"` template binding — Angular sanitizes HTML bindings,
#     but the binding is still the sink an attacker aims at and is routinely
#     paired with a `bypassSecurityTrustHtml` value, which is the common real
#     pairing. The negative lookahead drops pure-i18n bindings whose expression
#     is a `| translate` pipe over a literal message key: those render
#     developer-authored catalogue text, not request data.
_XSS_BYPASS_SANITIZER = re.compile(
    r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\("
)
_XSS_ANGULAR_BINDING = re.compile(
    r"\[innerHTML\]\s*=\s*([\"'])(?![^\"']*\|\s*translate)[^\"']*\1"
)

XSS_PATTERNS = [
    re.compile(r"\.innerHTML\s*="),
    re.compile(r"document\.write\("),
    re.compile(r"dangerouslySetInnerHTML"),
    re.compile(r"\$\(\s*['\"]#?\w+['\"]\s*\)\.html\("),
    re.compile(r"v-html\s*="),
    _XSS_BYPASS_SANITIZER,
    _XSS_ANGULAR_BINDING,
]

# Request-controlled sources reachable from an Angular component body. When the
# value handed to `bypassSecurityTrust*` traces to one of these, the sanitizer
# is being switched off on data the attacker supplies — a confirmed reflected
# XSS rather than a trust decision over server-owned markup — so the row is
# escalated to critical.
#
# Proximity alone is not enough. In one sweep a bare +/-15-line window
# escalated 3 of the 9 calls: `route.snapshot.queryParams` happens to sit
# within 15 lines of two bypasses whose arguments are unrelated
# (`tableData[i].description`, `results.data[0].orderId`). So the tainted
# *identifier* must actually appear in the call's argument, and appear
# unqualified — `results.data[0].orderId` is a property of a server response,
# not the local `orderId` that came off the query string.
_XSS_ROUTE_TAINT = re.compile(
    r"route\.snapshot\.(?:queryParams|params)|ActivatedRoute"
    r"|location\.search|window\.name"
)
_XSS_TAINT_ASSIGN = re.compile(
    r"(?:^|[\s;{(])(?:const\s+|let\s+|var\s+|this\.)?([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[\w<>\[\]|, ]+)?\s*=\s*[^=][^\n]*?(?:"
    r"route\.snapshot\.(?:queryParams|params)|ActivatedRoute"
    r"|location\.search|window\.name)"
)
_LINE_COMMENT = re.compile(r"//.*$")
_XSS_TAINT_RADIUS = 15

# The `[innerHTML]=` half of the Angular coverage lives in `.html` templates,
# and `.html` only reaches this skill through the scanner's extension
# whitelist. Surfaced in the finding text so a triager who sees the count drop
# knows which knob did it.
_XSS_WHITELIST_NOTE = (
    "Angular template sinks are only visible while the scanner extension "
    "whitelist is enabled; VULTURE_DISABLE_EXTENSION_WHITELIST=true removes "
    ".html from the scan set and blinds this check to template bindings."
)

# CWE-94: Code Injection.
#
# The previous `(?<!\w)exec\s*\(` pattern matched `.exec(` because the
# `.` between a method receiver and the method name is NOT a word
# character. That trapped JavaScript regex calls like
# `myRegex.exec(input)` (which is regex MATCHING, not code execution).
# Tighten to `(?<![\w.\]\)])` so any method-call shape — `.exec(`,
# `].exec(`, `).exec(` — is excluded.
#
# True positives still match: bare `eval(` / `exec(` at statement start,
# after assignment, after semicolons, after `if`, etc.
#
# Qualified eval/Function on global objects (`globalThis.eval`,
# `window.eval`, ...) are real code-exec calls but match the
# generic method-call shape the lookbehind excludes. Listed
# explicitly so they aren't silenced.
CODE_INJECTION_PATTERNS = [
    re.compile(r"(?<![\w.\]\)])eval\s*\("),
    re.compile(r"(?<![\w.\]\)])exec\s*\("),
    re.compile(r"\b(?:globalThis|window|self|global)\.eval\s*\("),
    re.compile(r"\b(?:globalThis|window|self|global)\.Function\s*\("),
    re.compile(r"new\s+Function\s*\("),
    re.compile(r"setTimeout\s*\(\s*['\"`]"),
    re.compile(r"setInterval\s*\(\s*['\"`]"),
]

# CWE-918: Server-Side Request Forgery (SSRF)
#
# Feature 0070. The old single list produced 29 rows in one sweep, all 29
# false, from one pattern:
#
#   re.compile(r"http\.Get\([^)]*(?:...|\+)", re.IGNORECASE)
#
# Two compounding defects. (a) `http.Get` is Go's stdlib client and is
# case-significant, but IGNORECASE made it match Angular's
# `return this.http.get(this.host + '/', { params })` — every service method
# in the frontend. (b) the bare `\+` alternative treated *any* string
# concatenation as taint, so even a fully static URL built from a version
# constant scored.
#
# Fixes: the namespace is now case-exact AND receiver-anchored (a negative
# lookbehind, the same shape that fixed CWE-754 in error_handling_check), and
# the `\+` alternative is gone — concatenation is a construction technique,
# not a source.
_SSRF_TAINT = r"(?:request|req|params|input|user|body|query)"

# Server-side-only client libraries. `requests`, `urllib` and `httpx` cannot
# run in a browser, so the file is server code by construction and no
# framework marker is required.
_SSRF_SERVER_ONLY_PATTERNS = [
    re.compile(rf"requests\.(?:get|post|put|delete|head|patch)\([^)]*{_SSRF_TAINT}", re.IGNORECASE),
    re.compile(rf"urllib\.request\.urlopen\([^)]*{_SSRF_TAINT}", re.IGNORECASE),
    re.compile(rf"httpx\.(?:get|post)\([^)]*{_SSRF_TAINT}", re.IGNORECASE),
]

# Sinks that exist in the browser too (`fetch`, and `http.get` which is both
# Go's `http.Get` and Node's `http.get`). A hit here is only SSRF if the file
# is server code, so these are gated on _SERVER_CONTEXT.
_SSRF_CLIENT_CAPABLE_PATTERNS = [
    # Case-exact on the namespace and receiver-anchored: `http.Get(` (Go) and
    # `http.get(` (Node) match; `this.http.get(` / `svc.http.get(` do not.
    re.compile(rf"(?<![\w.$])http\.(?:Get|get)\([^)]*{_SSRF_TAINT}"),
    re.compile(rf"(?<![\w.$])fetch\([^)]*{_SSRF_TAINT}", re.IGNORECASE),
]

SSRF_PATTERNS = _SSRF_SERVER_ONLY_PATTERNS + _SSRF_CLIENT_CAPABLE_PATTERNS

# Evidence that a file is server-side request-handling code: a server
# framework import, or a handler signature that takes a request object.
_SERVER_CONTEXT = re.compile(
    r"""(?:
        (?:from|require\s*\(\s*)\s*['"](?:express|koa|fastify|@nestjs/[\w-]+|next/server|hapi|@hapi/hapi|http|node:http|https|node:https)['"]
      | \bimport\s+(?:express|koa|fastify|Fastify)\b
      | \bexpress\s*\(\s*\)
      | \bfrom\s+(?:flask|django[\w.]*|fastapi|aiohttp|starlette|bottle|tornado[\w.]*)\s+import\b
      | \bimport\s+(?:flask|django|fastapi|aiohttp|tornado|bottle|webapp2)\b
      | \bnet/http\b
      | \bhttp\.(?:ResponseWriter|HandlerFunc|Handle(?:Func)?\s*\()
      | \(\s*(?:req|request)\s*(?::\s*\w|,|\))
      | \b(?:app|router|server)\.(?:get|post|put|patch|delete|use|all)\s*\(
    )""",
    re.VERBOSE,
)

# Feature 0070, item 3: one-hop taint. The shape that matters is
#   const url = req.body.imageUrl
#   const response = await fetch(url)      // a few lines later
# The sink argument is a bare identifier, so no pattern that inspects only the
# sink line can ever see the taint. Resolve exactly one assignment hop back.
_SSRF_BARE_ARG_SINK = re.compile(
    r"(?<![\w.$])(?:fetch|request)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]"
    r"|(?<![\w.$])(?:axios|http)\.(?:get|Get)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]"
)
_SSRF_REQ_SOURCE = r"req(?:uest)?\.(?:body|query|params)\b"
_SSRF_TAINT_LOOKBACK = 15

SAFE_SSRF_PATTERNS = re.compile(
    r"(?:allowlist|whitelist|allowed_hosts|allowed_urls|validate_url|urlparse|ALLOWED_DOMAINS)",
    re.IGNORECASE,
)

# Feature 0102, the AST tier's ``server_ctx`` gate (LLD §8.5, A40 (3), A41 (3)): the glued
# callee keys of the request sinks that exist in the browser too, which are SSRF only in a
# file with server context — the AST twin of ``_SSRF_CLIENT_CAPABLE_PATTERNS``. The key is the
# callee's GLUED last identifier (``Flow.sink_key``), never its last word: ``this.http.get(u)``
# and ``fetch(u)`` are gated; ``urlOpen(u)`` (key ``urlopen``) is not. A generic verb with no
# HTTP-client evidence (``map.get(k)``) is no request sink at all (A44 (1) (a)), so it never
# reaches the gate.
_BROWSER_SINK_KEYS = frozenset({"fetch", "get", "open", "do"})


def _server_gate(flow: Flow, server_ctx: bool) -> bool:
    """``_RULE_918``'s gate, a pure key predicate (A41 (3)): a sink keyed as a browser one is
    SSRF only with server context. ``family_spans`` hands it ``server_ctx`` or True in a profile
    that is never browser code, so only a browser-capable file is ever gated."""
    return server_ctx or flow.sink_key not in _BROWSER_SINK_KEYS


# CWE-918's identity, defined once (feature 0102, LLD §9.3, D19), as ``_RULE_78`` above, with
# the ``server_ctx`` gate.
_RULE_918 = FamilyRule(
    family="request",
    check_id="cwe.injection.ssrf",
    category="CWE-918",
    severity="high",
    title="Server-side request forgery (SSRF)",
    recommendation="Validate URLs against an allowlist of permitted hosts/schemes",
    cwe_id="918",
    gate=_server_gate,
)

# Audit #2: anchor to BARE exec/eval (code-injection, CWE-94) so it does not
# substring-match the command sinks `shell_exec("x")` / `Runtime….exec("x")` and
# silently suppress a real static-string shell invocation.
SAFE_STATIC_CALL = re.compile(r"""(?<![\w.>])(?:exec|eval)\(\s*(?:'[^']*'|"[^"]*")\s*[,)]""")
SHELL_FUNC_DEF = re.compile(r"^\s*\w+\s*\(\s*\)\s*\{")

# Feature 0060: bare `system(` is a shell sink in PHP/Ruby (Kernel#system /
# PHP system()) but a benign local call elsewhere (e.g. a Python def system()).
# Applied ONLY to PHP/Ruby files (receiver-anchored) to avoid cross-language FPs.
_BARE_SYSTEM = re.compile(r"(?<![\w.>])system\s*\(")
_PHP_RUBY_COMMAND_PATTERNS = COMMAND_INJECTION_PATTERNS + [_BARE_SYSTEM]

# Audit #1: a same-named function DEFINITION (Ruby `def system`, PHP
# `function system`) is a declaration, not a call — skip when a def keyword
# immediately precedes the matched command sink.
_CMD_DEF_BEFORE = re.compile(r"\b(?:def|function)\s+$")

# A TypeScript interface member named `eval`/`exec` is a SIGNATURE, not a
# call. Measured on a real target: 3 of the top-20 critical rows were this
# one shape in three files, a Redis client's declaration of the EVAL command
# (Lua scripts for atomic rate limiting):
#
#     interface RedisLikeClient {
#       eval(
#         script: string,
#         options: { keys: string[]; arguments: string[] },
#       ): Promise<unknown>;
#     }
#
# Nothing executes and there is no argument to taint, but
# `(?<![\w.\]\)])eval\s*\(` sees only an indent before `eval(`.
#
# The discriminator is syntactic and free: a parameter type annotation in the
# argument position is impossible in a call expression — `f(a: T)` is not
# valid JavaScript — so wherever one appears the construct is a declaration.
# Two shapes cover the family:
#
#   _DECL_PARAM_ANNOTATION   `eval(script: string`   and its `x?: T` optional
#   _DECL_RETURN_ANNOTATION  `eval(): Promise<void>` — a zero-arg member,
#                            which carries no parameter to annotate
#
# Neither can misread a real call. `eval(a ? b : a)` fails the parameter form
# (`?` is consumed, then `b` appears where `:` must be) and `eval({ m: 1 })`
# fails it too (an object literal opens with `{`, not an identifier).
#
# This is the TypeScript half of the class `_CMD_DEF_BEFORE` closed for
# Ruby/PHP.
_DECL_PARAM_ANNOTATION = re.compile(r"^\s*[A-Za-z_$][\w$]{0,63}\s*\??\s*:")
_DECL_RETURN_ANNOTATION = re.compile(r"^\s*\)\s*:")
# A signature's parameter list is formatted one-per-line; 3 is enough to
# reach the first parameter past the open paren without walking a body.
_DECL_LOOKAHEAD = 3


def _is_declaration_not_call(
    line: str, match_end: int, line_num: int, lines: Sequence[str],
) -> bool:
    """Whether the matched `eval(`/`exec(` opens a SIGNATURE, not a call.

    `match_end` is the offset just past the matched `(`. The argument text is
    whatever follows it on the same line; when the paren ends the line the
    argument is on a following one, so look ahead a bounded few.
    """
    candidates = [line[match_end:]]
    if not candidates[0].strip():
        for nxt in lines[line_num:line_num + _DECL_LOOKAHEAD]:
            if nxt.strip():
                candidates.append(nxt[:MAX_SCAN_CHARS])
                break
    for text in candidates:
        # Prefilter: both shapes require a colon. Cheaper than either regex
        # and skips the overwhelming majority of real calls outright.
        if ":" not in text:
            continue
        if _DECL_PARAM_ANNOTATION.search(text):
            return True
        if _DECL_RETURN_ANNOTATION.search(text):
            return True
    return False


def check_injection(source_path: str) -> dict:
    """Check for CWE injection vulnerabilities (SQL, command, XSS, code).

    Args:
        source_path: Path to source directory.

    Returns:
        Dict with 'findings' list of injection vulnerabilities.
    """
    findings: list[dict] = []

    with ast_walk(scan_code_files(source_path), _is_excluded_file, (_RULE_918, _RULE_78)) as files:
        for file_path in files:
            _analyze_file(file_path, findings)

    return {"findings": findings}


def _is_excluded_file(file_path: Path) -> bool:
    """Files this skill must not read.

    Feature 0070 P7 adds ``is_prose_file``: documentation is where sinks get
    *named*, not used. ``.md/.rst/.txt/.adoc`` reach this skill through the
    scanner's extension whitelist and ``COMMENT_INDICATORS`` cannot help
    (markdown body text carries no comment marker). Measured on a real tree: 5
    rows, all SKILLS.md / INSTRUCTIONS.md prose describing ``innerHTML =`` and
    ``eval(`` — every one false.
    """
    return (
        is_generated_file(file_path)
        or is_test_file(file_path)
        or is_prose_file(file_path)
    )


class _FileCtx(NamedTuple):
    """Per-file facts the line checks read, computed once; and the AST tier's CWE-918, CWE-78
    and CWE-89 answers for the file (feature 0102, LLD §9.3; feature 0105, LLD §4.6)."""

    file_path: Path
    lines: list[str]
    lang: str
    ext: str
    # Whether this is server-side request-handling code: gates the browser-capable SSRF sinks
    # (feature 0070), in both tiers (``_server_gate``).
    server_ctx: bool
    ssrf: AstAnswer
    command: AstAnswer
    # Feature 0105: the AST tier's CWE-89 answer (``_RULE_89``), whose rows ``_statement_rows``
    # emits after the line loop.
    statement: AstAnswer
    # The file's code view, masked on first use (by CWE-89's Go Sprintf test or a
    # CWE-94 candidate) and dropped with this context.
    code: CodeView
    # Feature 0104 A2: the file's group of hint-only CWE-78 rows (``_ast_head.hint_groups``).
    command_groups: tuple[int, ...] = ()


def _analyze_file(file_path: Path, findings: list[dict]) -> None:
    """Analyze a file for injection patterns."""
    lines = read_file_lines(file_path)
    if lines is None:
        return
    ctx = _file_context(file_path, lines)
    start = len(findings)
    for line_num, line in enumerate(lines, start=1):
        if _scanned(line):
            _check_line(ctx, line, line_num, findings)
    _statement_rows(ctx, findings, start)
    _check_obfuscation(file_path, lines, findings)


def _statement_rows(ctx: _FileCtx, findings: list[dict], start: int) -> None:
    """The file's AST CWE-89 rows (feature 0105, LLD §4.6), after its line loop,
    ``findings[start:]`` the rows the loop added. One row at each statement sink line the loop
    read (``unread_sinks``), unless a regex CWE-89 row covers the sink (``_regex_covered``): the
    regex body wins on every line it covers. Each row stands at its model line (``emit_at``,
    D21). The file's 0104 A2 group (``hint_groups``) leaves out the sink lines that get no
    row."""
    answer = ctx.statement
    if not answer.spans:
        return
    covered = _regex_covered(answer, _regex_sql_lines(findings, start))
    skipped = unread_sinks(answer, ctx.lines, _scanned) | covered
    groups = hint_groups(answer, _RULE_89, ctx.file_path, skipped)
    for line_num in sink_lines(answer.spans):
        if line_num not in skipped:
            emit_at(answer, _RULE_89, ctx.file_path, line_num, findings, groups=groups)


def _regex_sql_lines(findings: list[dict], start: int) -> frozenset[int]:
    """The lines of the regex CWE-89 rows among ``findings[start:]``, in the line loop's
    numbering (``str.splitlines``)."""
    rows = findings[start:]
    return frozenset(r["line_start"] for r in rows if r.get("check_id") == _RULE_89.check_id)


def _regex_covered(answer: AstAnswer, regex: frozenset[int]) -> frozenset[int]:
    """The sink lines of ``answer``'s spans a regex row at ``regex`` covers, each regex line
    read as the model's (``model_line``): a sink is covered when such a line is one of its
    cover lines (``_cover_lines``), read over every flow reported at it (feature 0105, LLD
    §4.6). The flows are grouped and the argument lines read once per file, and only for a
    file with a regex CWE-89 row (``_met_sinks``)."""
    if not regex:
        return frozenset()
    met = frozenset(model_line(answer, n) for n in regex)
    return _met_sinks(answer, met)


def _met_sinks(answer: AstAnswer, met: frozenset[int]) -> frozenset[int]:
    """The sink lines of ``answer``'s spans whose cover lines (``_cover_lines``) ``met`` meets,
    each sink read over every flow reported at its call (``consume.sink_flows`` of
    ``answer.reported``; its own flow alone when none is recorded), on its sink line, its
    program argument's lines and their arguments' lines (``consume.argument_lines``; feature
    0105, LLD §4.6)."""
    spans, nl_lines = answer.spans or {}, answer.nl_lines
    flows = sink_flows(spans, answer.reported)
    read = argument_lines(spans, nl_lines, flows)
    return frozenset(n for n, lines in read.items() if not met.isdisjoint(
        _cover_lines(flows[n], lines, nl_lines)))


def _cover_lines(
    flows: Sequence[Flow], lines: Sequence[int], nl_lines: Sequence[str]
) -> Iterable[int]:
    """The lines a regex CWE-89 row covers a sink on, ``flows`` every flow reported at it
    (feature 0105, LLD §4.6): ``lines``, its sink line, its program argument's lines and their
    arguments' lines (``consume.argument_lines``), never the whole call, whose lines hold a
    callback body and later arguments; and the hops of every one of ``flows`` too only when the
    statement is hoisted, ``lines`` carrying no statement text (``_carries_statement``), decided
    once for the sink. A statement built at the sink is decided by ``lines`` alone, whichever
    argument another flow hops through."""
    if _carries_statement(lines, nl_lines):
        return lines
    return chain(lines, (hop.line for flow in flows for hop in flow.hops))


# A quote that may open a string literal, where ``_carries_statement`` reads a statement's head.
_QUOTE = re.compile(r"[\"'`]")


def _carries_statement(lines: Sequence[int], nl_lines: Sequence[str]) -> bool:
    """The text of ``lines`` (a sink line, its program argument's and its flows' arguments';
    ``nl_lines``, the model's) carries statement text as the classifier reads it
    (``Calls._opens_statement``): a literal whose head opens a statement — from a quote, its
    first ``MAX_STATEMENT_HEAD`` characters as a statement would open them (``statement_head``)
    open one (``opens_statement``). The classifier's ``opens_one_statement`` needs the literal's
    end, which line text does not give. Whole lines are read, so another statement written on
    one of them counts (feature 0105, LLD §3.4, §4.6)."""
    text = "\n".join(nl_lines[n - 1] for n in lines)
    return any(_opens_at(text, m.start()) for m in _QUOTE.finditer(text))


def _opens_at(text: str, at: int) -> bool:
    """A statement opens at the head of the literal whose quote stands at ``at``."""
    return opens_statement(statement_head(text[at : at + MAX_STATEMENT_HEAD]))


def _check_obfuscation(file_path: Path, lines: list[str], findings: list[dict]) -> None:
    """Obfuscation detection across all lines."""
    content = read_file_safe(file_path) or ""
    obfuscation_findings = check_obfuscation(file_path, lines, content)
    findings.extend(obfuscation_findings)


def _file_context(file_path: Path, lines: list[str]) -> _FileCtx:
    """The file's facts, each resolved once: its language and extension, ``server_ctx``, and
    the AST tier's spans of each of its three rules (CWE-918, CWE-78, CWE-89) on the families
    it owns here. Each accepted flow is decided once per file (the two command rules accept
    disjoint flows; a flow neither accepts is never decided), so each decline is recorded once
    (A30), the prefilter reading the text once for both families. Passing ``server_ctx`` to
    the command rules changes nothing: neither has a gate. The file's 0104 A2 group of CWE-78
    rows, without the span lines the line loop never reads; CWE-89's group is made after the
    loop (``_statement_rows``)."""
    text = "\n".join(lines)
    server_ctx = bool(_SERVER_CONTEXT.search(text))
    ssrf, command, statement = ast_answers(
        file_path, text, (_RULE_918, _RULE_78, _RULE_89), server_ctx
    )
    lang = detect_language(str(file_path))
    return _FileCtx(
        file_path=file_path,
        lines=lines,
        lang=lang,
        ext=file_path.suffix.lower(),
        server_ctx=server_ctx,
        ssrf=ssrf,
        command=command,
        statement=statement,
        code=CodeView(lines, lang),
        command_groups=hint_groups(
            command, _RULE_78, file_path, unread_sinks(command, lines, _scanned)
        ),
    )


def _scanned(line: str) -> bool:
    """True for a line the per-line checks read: ``is_non_code_line`` with this skill's import
    shape (a safe import)."""
    return not is_non_code_line(line, SAFE_IMPORT_LINE)


def _check_line(ctx: _FileCtx, line: str, line_num: int, findings: list[dict]) -> None:
    """Every per-line check, in the order their rows are emitted."""
    file_path, lines = ctx.file_path, ctx.lines
    _check_sql(file_path, line, line_num, lines, findings, ctx.code)
    _check_command(ctx, line, line_num, findings)
    _check_xss(file_path, line, line_num, lines, findings)
    _check_code_injection(file_path, line, line_num, lines, findings, ctx.code)
    _check_ssrf(ctx, line, line_num, findings)
    _check_a05_specialisations(
        _LineCtx(file_path, ctx.ext, line, line_num, lines), findings
    )


def _check_sql(
    file_path: Path, line: str, line_num: int, lines: Sequence[str],
    findings: list[dict], view: CodeView | None = None,
) -> None:
    """Check for CWE-89 SQL injection. ``view`` is the file's code view; without
    one (a direct call) the Go constant-Sprintf test is skipped."""
    if not _sql_row(line[:MAX_SCAN_CHARS], line_num, lines, view):
        return
    findings.append(regex_row(
        _RULE_89, f"SQL query built with string formatting at line {line_num}", file_path,
        line_num, lines,
        verification_hints=[
            "Test with payload: ' OR 1=1--", "Check if input is reflected in SQL error",
        ],
        requires_context=True,
    ))


def _sql_row(line: str, line_num: int, lines: Sequence[str], view: CodeView | None) -> bool:
    """Whether a CWE-89 row stands on ``line`` (already cut at MAX_SCAN_CHARS): the
    first clause whose match survives its evidence and construct tests."""
    for pattern in SQL_INJECTION_PATTERNS:
        m = pattern.search(line)
        if m is not None and _sql_evidence_holds(pattern, m, line_num, lines) \
                and _sql_construct_holds(pattern, m, line_num, view):
            return True
    return False


def _sql_evidence_holds(pattern: re.Pattern[str], m: re.Match[str], line_num: int, lines: Sequence[str]) -> bool:
    """The clause's SQL evidence (when it needs any), then the JS escaper veto.

    A Tier-1 sink always wins, so gating a clause cannot lose a genuine query --
    only a string nobody executes. An escaped interpolation is not injection:
    measured, 5 of 8 CWE-89 rows on one target were false at CRITICAL because the
    value went through the project's own escaper (see _sql_escaper_nearby). The
    escaper veto applies whatever the rollback switch says, as it always has.
    """
    evidence = _SQL_EVIDENCE.get(pattern)
    if evidence is not None and _sql_require_sink() and not evidence(m, line_num, lines):
        return False
    return not (pattern in _JS_TEMPLATE_CLAUSES and _sql_escaper_nearby(lines, line_num))


def _sql_construct_holds(pattern: re.Pattern[str], m: re.Match[str], line_num: int, view: CodeView | None) -> bool:
    """The construct the clause names is there: `.format(` really is called on a
    literal, and a Go `fmt.Sprintf` holding the match splices in something that is
    not constant text (`_literal_provenance`)."""
    if pattern is _FORMAT_ON_LITERAL and not _formats_a_literal(m.string, m.end() - len(".format(")):
        return False
    return view is None or view.language != "go" or not constant_sprintf(view, line_num, m.start())


# A line formats with at most this many `.format(` calls before it is reading prose.
_FORMAT_CALLS = 32
_METHOD_BEFORE = re.compile(r"\.\s*\w+\s*$")


def _formats_a_literal(line: str, at: int) -> bool:
    """One of the `.format(` calls from ``at`` on is called on a literal."""
    for _ in range(_FORMAT_CALLS):
        if at < 0:
            return False
        if _receiver_holds_literal(line, at - 1):
            return True
        at = line.find(".format(", at + 1)
    return False


def _receiver_holds_literal(line: str, at: int) -> bool:
    """The receiver ending at ``at`` (blanks skipped) is a literal, a parenthesised
    group holding one, or a method chain on either: `("SELECT ... " "{}")`,
    `"SELECT ...".strip()` are; `moment()`, `arrow.now()` are not."""
    at = _last_char(line, at)
    while at >= 0 and line[at] == ")":
        holds, opened = _group_holds_literal(line, at)
        if holds:
            return True
        at = _last_char(line, _method_receiver_end(line, opened))
    return at >= 0 and line[at] in "\"'"


def _last_char(line: str, at: int) -> int:
    """The index of the last non-blank character at or before ``at``, else -1."""
    return len(line[:at + 1].rstrip()) - 1 if at >= 0 else -1


def _group_holds_literal(line: str, close: int) -> tuple[bool, int]:
    """Whether the group closed at ``close`` holds a quote, and where it opens (-1:
    not on the line)."""
    depth = 0
    for index in range(close, -1, -1):
        char = line[index]
        if char in "\"'":
            return True, index
        depth += (char == ")") - (char == "(")
        if depth == 0:
            return False, index
    return False, -1


def _method_receiver_end(line: str, opened: int) -> int:
    """For a call `recv.name(` opening at ``opened``, the end of `recv`; else -1."""
    if opened <= 0:
        return -1
    method = _METHOD_BEFORE.search(line, max(0, opened - 64), opened)
    return -1 if method is None else method.start() - 1


def _has_validation_context(lines: list[str], line_num: int, radius: int = 10) -> bool:
    """Check if a validation/sanitization guard appears within `radius`
    lines of `line_num`. The window covers the function body that contains
    the suspicious call — guards like `if !isValidX(arg) { return }` or
    `if not validate_module(name): return False` immediately preceding the
    call mitigate the injection risk and should suppress the finding.
    """
    start = max(0, line_num - 1 - radius)
    end = min(len(lines), line_num + radius)
    return bool(SAFE_VALIDATION_PATTERNS.search("\n".join(lines[start:end])))


def _check_command(ctx: _FileCtx, line: str, line_num: int, findings: list[dict]) -> None:
    """CWE-78 OS command injection: the AST tier's rows on a file it owns (feature 0102, LLD
    §9.3), else the regex body."""
    if not ast_owns(
        ctx.command, _RULE_78, ctx.file_path, line_num, findings, groups=ctx.command_groups
    ):
        _check_command_regex(ctx.file_path, line, line_num, ctx.lines, findings, ctx.lang)


def _check_command_regex(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict], lang: str,
) -> None:
    """Check for CWE-78 OS command injection by pattern. ``lang`` is the file's language
    (resolved once per file by the caller) — used to language-scope the bare
    PHP/Ruby ``system(`` sink."""
    if _command_sink_line(line, lang) and not _command_mitigated(line, line_num, lines):
        findings.append(regex_row(
            _RULE_78, f"Unsafe command execution at line {line_num}", file_path, line_num, lines,
            verification_hints=["Test with payload: ; id", "Check if command output is reflected"],
            requires_context=True,
        ))


def _command_sink_line(line: str, lang: str) -> bool:
    """The line is no shell function definition (``name() {``) and a command pattern of the
    file's language matches it, not as the definition of a same-named function. A plain loop:
    it runs on every line of every file the AST tier does not own."""
    if SHELL_FUNC_DEF.match(line):
        return False
    for pattern in _command_patterns(lang):
        if _called(pattern.search(line), line):
            return True
    return False


def _command_patterns(lang: str) -> list[re.Pattern]:
    """The command patterns of ``lang``: bare ``system(`` only in PHP and Ruby."""
    return _PHP_RUBY_COMMAND_PATTERNS if lang in ("php", "ruby") else COMMAND_INJECTION_PATTERNS


def _called(match: re.Match | None, line: str) -> bool:
    """A pattern's first match on the line, unless a def keyword precedes it: a same-named
    function DEFINITION (audit #1)."""
    return match is not None and not _CMD_DEF_BEFORE.search(line[:match.start()])


def _command_mitigated(line: str, line_num: int, lines: list[str]) -> bool:
    """A static-string call on the line, or a validation guard within the radius."""
    return bool(SAFE_STATIC_CALL.search(line)) or _has_validation_context(lines, line_num)


def _check_xss(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-79 cross-site scripting."""
    for pattern in XSS_PATTERNS:
        if not pattern.search(line):
            continue
        # Framework SSR CSS extraction is not an XSS sink. Shared with the xss
        # and asvs agents, which suppress the identical idiom -- CWE was the
        # last of the three still flagging it, which meant the false positive
        # never left the product: dedup was merely awarding those lines to the
        # xss agent's specialist row.
        if is_framework_style_injection(line, lines, line_num):
            return
        severity, title, description, recommendation = _xss_shape(
            pattern, line_num, lines
        )
        finding = {
            "severity": severity,
            "check_id": "cwe.injection.xss",
            "category": "CWE-79",
            "title": title,
            "description": description,
            "file_path": str(file_path),
            "line_start": line_num,
            "line_end": line_num,
            "recommendation": recommendation,
            "verification_hints": ["Check if input is reflected unescaped", "Test with payload: <script>alert(1)</script>"],
            "requires_context": True,
        }
        finding["code_snippet"] = extract_snippet(lines, line_num)
        findings.append(enrich_finding(finding, "79"))
        return


def _xss_shape(
    pattern: re.Pattern, line_num: int, lines: list[str],
) -> tuple[str, str, str, str]:
    """Return (severity, title, description, recommendation) for an XSS hit.

    Angular's two sinks get their own wording, and `bypassSecurityTrust*` is
    escalated to critical when a request-controlled source is visible in the
    same function body — at that point the sanitizer is being disabled on
    attacker input rather than on server-owned markup.
    """
    if pattern is _XSS_BYPASS_SANITIZER:
        tainted = _bypass_arg_is_route_tainted(lines[line_num - 1], lines, line_num)
        return (
            "critical" if tainted else "high",
            "Angular sanitizer bypassed on request-controlled value"
            if tainted
            else "Angular sanitizer explicitly bypassed",
            (
                f"bypassSecurityTrust* at line {line_num} disables Angular's "
                "output sanitizer on a value that a request-controlled source "
                f"(route params / location.search / window.name) reaches within "
                f"{_XSS_TAINT_RADIUS} lines."
                if tainted
                else f"bypassSecurityTrust* at line {line_num} disables Angular's "
                "output sanitizer for this value; anything attacker-influenced "
                "that reaches it is rendered verbatim."
            ),
            "Remove the bypass and let Angular sanitize, or sanitize the value "
            "with DomPurify before marking it trusted",
        )
    if pattern is _XSS_ANGULAR_BINDING:
        return (
            "high",
            "Angular [innerHTML] binding renders dynamic markup",
            f"[innerHTML] binding at line {line_num} renders an expression as "
            f"HTML. {_XSS_WHITELIST_NOTE}",
            "Bind with interpolation ({{ value }}) instead, or sanitize the "
            "expression before binding it to [innerHTML]",
        )
    return (
        "high",
        "Potential cross-site scripting (XSS)",
        f"Unescaped HTML output at line {line_num}",
        "Sanitize user input before rendering as HTML",
    )


def _bypass_arg_is_route_tainted(
    line: str, lines: list[str], line_num: int,
) -> bool:
    """True when the value passed to ``bypassSecurityTrust*`` traces to a
    request-controlled Angular source.

    Either the argument names the source directly, or it names a local that was
    assigned from one within ``_XSS_TAINT_RADIUS`` lines. The local must appear
    unqualified in the argument, so a same-named property of a server response
    (``results.data[0].orderId``) does not count as the query-string ``orderId``.
    """
    m = _XSS_BYPASS_SANITIZER.search(line)
    if m is None:
        return False
    arg = _LINE_COMMENT.sub("", line[m.end():])
    if _XSS_ROUTE_TAINT.search(arg):
        return True
    start = max(0, line_num - 1 - _XSS_TAINT_RADIUS)
    end = min(len(lines), line_num + _XSS_TAINT_RADIUS)
    for near in lines[start:end]:
        for ident in _XSS_TAINT_ASSIGN.findall(_LINE_COMMENT.sub("", near)):
            if re.search(rf"(?<![\w.$]){re.escape(ident)}\b", arg):
                return True
    return False


def _check_code_injection(
    file_path: Path, line: str, line_num: int, lines: Sequence[str],
    findings: list[dict], view: CodeView | None = None,
) -> None:
    """Check for CWE-94 code injection.

    ``view`` is the file's code view; a direct call without one builds it here.
    """
    if _code_injection_site(line[:MAX_SCAN_CHARS], line_num, lines, file_path, view):
        findings.append(_code_injection_row(file_path, line_num, lines))


def _code_injection_site(
    line: str, line_num: int, lines: Sequence[str], file_path: Path, view: CodeView | None,
) -> bool:
    """Whether ``line`` (cut at MAX_SCAN_CHARS) makes a dynamic-execution call.

    The construct is a CALL, so a match counts only where the file's code view
    shows its first character as code: `eval(` in a comment, a docstring or a
    message string is text (a self-scan reported all three at CRITICAL), while a
    call inside an interpolation (`f"{eval(x)}"`, `${eval(x)}`) is code. The
    first pattern with a match in code decides; the view is built only once a
    pattern matches the raw line.
    """
    code = None
    for pattern in CODE_INJECTION_PATTERNS:
        if not pattern.search(line):
            continue
        code = code if code is not None else _code_line(view, lines, line_num, file_path)
        m = _code_match(pattern, line, code)
        if m is not None:
            return not _code_call_vetoed(m, line, line_num, lines)
    return False


def _code_line(view: CodeView | None, lines: Sequence[str], line_num: int, file_path: Path) -> str:
    return (view or CodeView(lines, detect_language(str(file_path)))).line(line_num)


def _code_match(pattern: re.Pattern[str], line: str, code: str) -> re.Match[str] | None:
    """The first match of ``pattern`` on ``line`` that starts in code (``code`` is
    the line's masked view: a blanked column is a comment or literal text)."""
    return next((m for m in pattern.finditer(line) if code[m.start()] != " "), None)


def _code_call_vetoed(m: re.Match[str], line: str, line_num: int, lines: Sequence[str]) -> bool:
    """The matched call runs nothing a caller supplies: a static string argument,
    or it is a declaration (a signature), not a call."""
    return bool(SAFE_STATIC_CALL.match(line, m.start())) or _is_declaration_not_call(
        line, m.end(), line_num, lines,
    )


def _code_injection_row(file_path: Path, line_num: int, lines: Sequence[str]) -> dict:
    finding = {
        "severity": "critical",
        "check_id": "cwe.injection.code",
        "category": "CWE-94",
        "title": "Code injection via dynamic execution",
        "description": f"Dynamic code execution at line {line_num}",
        "file_path": str(file_path),
        "line_start": line_num,
        "line_end": line_num,
        "recommendation": "Avoid eval/exec; use safe alternatives or whitelisted operations",
    }
    finding["code_snippet"] = extract_snippet(lines, line_num)
    return enrich_finding(finding, "94")


def _ssrf_taint_hop(line: str, line_num: int, lines: list[str]) -> str | None:
    """One-hop taint resolution for a sink whose argument is a bare identifier.

    Returns the identifier when it was assigned from ``req.body`` /
    ``req.query`` / ``req.params`` within the preceding
    ``_SSRF_TAINT_LOOKBACK`` lines of the same file, else ``None``.

    This is what recovers the common real SSRF shape: the request value is
    parked in a local (`const url = req.body.imageUrl`) five lines above
    `await fetch(url)`, so nothing that inspects the sink line alone can see it.
    """
    m = _SSRF_BARE_ARG_SINK.search(line)
    if m is None:
        return None
    ident = m.group(1) or m.group(2)
    if not ident:
        return None
    assign = re.compile(
        rf"(?<![\w.$]){re.escape(ident)}\s*=\s*[^=][^\n]{{0,120}}?{_SSRF_REQ_SOURCE}"
    )
    start = max(0, line_num - 1 - _SSRF_TAINT_LOOKBACK)
    for prev in lines[start:line_num - 1]:
        if assign.search(prev):
            return ident
    return None


def _check_ssrf(ctx: _FileCtx, line: str, line_num: int, findings: list[dict]) -> None:
    """CWE-918 server-side request forgery: the AST tier's rows on a file it owns, behind the
    same ``server_ctx`` gate (feature 0102, LLD §9.3), else the regex body."""
    if not ast_owns(ctx.ssrf, _RULE_918, ctx.file_path, line_num, findings):
        _check_ssrf_regex(ctx.file_path, line, line_num, ctx.lines, findings, ctx.server_ctx)


def _check_ssrf_regex(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict], server_ctx: bool = True,
) -> None:
    """Check for CWE-918 server-side request forgery by pattern.

    ``server_ctx`` says whether the file looks like server-side
    request-handling code (resolved once per file by the caller). Sinks that
    also exist in the browser — ``fetch``, ``http.get`` — only count as SSRF
    inside server code; without that gate every Angular service method scored.
    """
    # Check surrounding context for URL validation
    context_start = max(0, line_num - 4)
    context_end = min(len(lines), line_num + 3)
    context = "\n".join(lines[context_start:context_end])
    if SAFE_SSRF_PATTERNS.search(context):
        return

    reason = _ssrf_reason(line, line_num, lines, server_ctx)
    if reason is None:
        return
    findings.append(regex_row(_RULE_918, f"{reason} at line {line_num}", file_path, line_num, lines))


def _ssrf_reason(
    line: str, line_num: int, lines: list[str], server_ctx: bool,
) -> str | None:
    """Return a description fragment when the line is an SSRF sink, else None."""
    for pattern in _SSRF_SERVER_ONLY_PATTERNS:
        if pattern.search(line):
            return "User-controlled URL in server request"
    if not server_ctx:
        return None
    for pattern in _SSRF_CLIENT_CAPABLE_PATTERNS:
        if pattern.search(line):
            return "User-controlled URL in server request"
    ident = _ssrf_taint_hop(line, line_num, lines)
    if ident is not None:
        return (
            f"Request-controlled value `{ident}` (assigned from req.body/query/"
            f"params above) is fetched as a URL"
        )
    return None


# ---------------------------------------------------------------------------
# Feature 0070 P7 — A05 injection specialisations
#
# Six reviewed detectors that share one dispatch: a per-extension arm table
# plus a predicate, emitted through a single spec-driven routine (no six
# near-identical `_check_*` functions).
#
# Two rules govern all of them:
#
#  * **Qualified taint only.** A bare word `request` inside a +/-4-line window
#    means "the word request is nearby"; measured across four codebases it
#    contributed ZERO recall at 69 argv-spawn sites while carrying the whole
#    FP surface. Every taint test below names the accessor.
#  * **No row stacking.** Skill findings are not cross-deduplicated
#    (`_deduplicate_findings` is LLM-vs-skill only), so a child specialisation
#    must yield to the sibling that already owns the line: CWE-564 stands down
#    when a CWE-89 pattern matches, CWE-88 when the line is the CWE-78
#    `new ProcessBuilder(` / shell-argv[0] shape, CWE-470 when
#    `obfuscation.computed_import` already reports the `__import__(var)` form.
# ---------------------------------------------------------------------------

_JS_EXTENSIONS = frozenset({
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
})
_JVM_EXTENSIONS = frozenset({".java", ".kt", ".kts"})
_PHP_EXTENSIONS = frozenset({".php", ".phtml"})
_MARKUP_EXTENSIONS = frozenset({
    ".html", ".htm", ".hbs", ".handlebars", ".ejs", ".mustache", ".twig",
    ".liquid", ".njk", ".vue", ".svelte", ".astro", ".pug", ".jade",
})

# Extension-keyed arms: (extensions, pattern). A rule is only allowed to look
# at a line whose language can express it — per-rule scoping, never a
# module-wide extension widening.
_ExtArms = tuple[tuple[frozenset[str], re.Pattern], ...]


@dataclass(frozen=True)
class _LineCtx:
    """One line of one file, with the file context a predicate may consult."""

    path: Path
    ext: str
    line: str
    line_num: int
    lines: list[str]


def _window_text(lines: list[str], line_num: int, radius: int) -> str:
    """Text of the +/-``radius`` line window centred on ``line_num``."""
    start = max(0, line_num - 1 - radius)
    return "\n".join(lines[start:min(len(lines), line_num + radius)])


def _matches_arm(ctx: _LineCtx, arms: _ExtArms) -> bool:
    """True when an arm whose extension set contains this file's extension
    matches the line."""
    for extensions, pattern in arms:
        if ctx.ext in extensions and pattern.search(ctx.line):
            return True
    return False


# Request-controlled accessors, named rather than guessed.
_QUALIFIED_TAINT = re.compile(
    r"req(?:uest)?\.(?:body|query|params|args|form|files|GET|POST)"
    r"|getParameter\s*\("
    r"|\$_(?:GET|POST|REQUEST)\b"
    r"|\br\.(?:URL|FormValue|PostFormValue)\b"
    r"|\bc\.(?:Query|Param|PostForm)\s*\("
)
_TAINT_RADIUS = 4


def _has_request_taint(ctx: _LineCtx) -> bool:
    """True when a qualified request accessor is visible on the line or within
    ``_TAINT_RADIUS`` lines of it."""
    return bool(
        _QUALIFIED_TAINT.search(
            _window_text(ctx.lines, ctx.line_num, _TAINT_RADIUS)
        )
    )


# ── CWE-564: SQL injection through Hibernate / JPA query construction ──
#
# `createQuery` / `createNativeQuery` / `createSQLQuery` / Spring Data `@Query`
# with a concatenated operand. None of the CWE-89 patterns above match these
# shapes (they key on a `query|sql|stmt =` assignment, `.format(`, `Sprintf` or
# a backtick literal), so this is new detection rather than a relabel.
_HQL_SINK = re.compile(
    r"\b(?:createQuery|createNativeQuery|createSQLQuery)\s*\(|@Query\s*\("
)
# The generic-DAO idiom: the concatenated operand is derived from the entity
# TYPE, not from a request. `createQuery("from " + entityClass.getSimpleName())`
# is a standard Hibernate base class and is not injectable.
_HQL_TYPE_DERIVED = re.compile(
    r"\.getSimpleName\s*\(|\.getName\s*\(|\.class\b"
    r"|\bentityName\b|\bpersistentClass\b|\bentityClass\b"
)
_HQL_OPERAND = re.compile(r"\+\s*([A-Za-z_$][\w$.]*)")
_HQL_CONSTANT_OPERAND = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _cwe89_owns_line(ctx: _LineCtx) -> bool:
    """True when ``_check_sql`` emits a CWE-89 row for the line, so the 564
    specialisation must not stack on it. The same decision, not a pattern match:
    a clause its evidence gate drops must leave the line to CWE-564."""
    return _sql_row(ctx.line[:MAX_SCAN_CHARS], ctx.line_num, ctx.lines, None)


def _hql_has_dynamic_operand(line: str) -> bool:
    """True when the query text is extended by an interpolation or by a
    concatenated operand that is not an UPPER_CASE constant."""
    if "${" in line:
        return True
    return any(
        not _HQL_CONSTANT_OPERAND.match(operand.split(".")[0])
        for operand in _HQL_OPERAND.findall(line)
    )


def _is_hql_injection(ctx: _LineCtx) -> bool:
    """CWE-564: a Hibernate/JPA query sink with a non-constant, non-type-derived
    concatenated operand (or a `${}` template interpolation)."""
    if not _HQL_SINK.search(ctx.line) or _cwe89_owns_line(ctx):
        return False
    if _HQL_TYPE_DERIVED.search(ctx.line):
        return False
    return _hql_has_dynamic_operand(ctx.line)


# ── CWE-80: template escape hatches ──
#
# Every "non-literal argument" lookahead excludes `)` as well as whitespace and
# quotes. Without it `mark_safe()` / `template.HTML()` match, which turns a
# remediation string ("Remove |safe filter or mark_safe() call") into a
# finding — measured, in a sibling skill's own source.
#
# `.jinja` / `.j2` are in neither CODE_EXTENSIONS nor WHITELIST_EXTENSIONS, so
# Jinja files only reach this rule via VULTURE_EXTRA_EXTENSIONS.
_TPL_SAFE_FILTER = re.compile(r"\{\{\s*[^}\n]{0,200}\|\s*(?:safe|raw)\b")
_TPL_MARK_SAFE = re.compile(r"\bmark_safe\s*\(\s*(?![\s'\")])[A-Za-z_$]")
_TPL_GO_HTML = re.compile(
    r"\btemplate\.(?:HTML|JS|CSS|URL|HTMLAttr)\s*\(\s*(?![\s\"`)])[A-Za-z_$]"
)
_TPL_RUBY_RAW = re.compile(r"<%=\s*raw\s+[A-Za-z_@$]|\.html_safe\b")
_TPL_HANDLEBARS_RAW = re.compile(r"\{\{\{\s*[A-Za-z_$]")
_TPL_BLADE_RAW = re.compile(r"\{!!\s*\S")

_TPL_ARMS: _ExtArms = (
    (frozenset({".html", ".htm", ".twig", ".njk", ".liquid", ".jinja", ".j2"}),
     _TPL_SAFE_FILTER),
    (frozenset({".py"}), _TPL_MARK_SAFE),
    (frozenset({".go"}), _TPL_GO_HTML),
    (frozenset({".erb", ".rb"}), _TPL_RUBY_RAW),
    (frozenset({".hbs", ".handlebars", ".mustache"}), _TPL_HANDLEBARS_RAW),
)

# i18n carve-out. The pipe form covers Jinja/Twig; the call form covers the
# actual measured FP shape, Rails `t('welcome.body').html_safe`, which has no
# pipe at all — a catalogue message is developer-authored, not request data.
_TPL_I18N = re.compile(
    r"\|\s*(?:translate|trans|t)\b"
    r"|(?:\bI18n\.t|\bt|\btranslate)\s*\(\s*['\"][^'\"]{1,80}['\"]"
    r"[^)]{0,80}\)\s*\.html_safe"
)


def _is_template_escape_hatch(ctx: _LineCtx) -> bool:
    """CWE-80: output rendered through a template auto-escaping escape hatch."""
    if _TPL_I18N.search(ctx.line):
        return False
    # Blade is gated on the FULL filename: `Path('x.blade.php').suffix` is
    # `.php`, so an extension gate would apply Blade syntax to every PHP file.
    if ctx.path.name.endswith(".blade.php"):
        return bool(_TPL_BLADE_RAW.search(ctx.line))
    return _matches_arm(ctx, _TPL_ARMS)


# ── CWE-88: argument injection ──
#
# argv-LIST sinks only: a shell string is CWE-78 and already emitted. The Java
# `new ProcessBuilder(` sink is deliberately absent — it is character-for-
# character an existing COMMAND_INJECTION_PATTERNS entry.
_ARGV_SINK_ARMS: _ExtArms = (
    (frozenset({".py"}), re.compile(
        r"\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\(\s*\["
    )),
    (_JS_EXTENSIONS, re.compile(
        r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*[^,\n]{1,60},\s*\["
    )),
    (frozenset({".go"}), re.compile(r"\bexec\.Command(?:Context)?\s*\(")),
    (_JVM_EXTENSIONS, re.compile(r"\.command\s*\(")),
)

# argv[0] naming a shell, or an explicit shell flag, means the weakness is
# CWE-78 command injection and this rule must stand down.
_ARGV_SHELL_ARGV0 = re.compile(
    r"""["'](?:sh|bash|zsh|/bin/(?:sh|bash|zsh)|cmd(?:\.exe)?|powershell)["']"""
)
_ARGV_SHELL_FLAG = re.compile(r"shell\s*=\s*True|shell\s*:\s*true")
# `--` terminates option parsing, so a built element after it cannot be read as
# a flag by the callee.
_ARGV_SEPARATOR = re.compile(r"""["']--["']""")
_ARGV_NUMERIC_CAST = re.compile(
    r"\bint\s*\(|\bparseInt\s*\(|\bNumber\s*\(|strconv\.Atoi|Integer\.parseInt"
)
# The process's own argv is not request data.
_ARGV_SELF_ARGS = re.compile(r"sys\.argv|process\.argv|os\.Args")
_ARGV_VETOES = (
    _ARGV_SHELL_ARGV0, _ARGV_SHELL_FLAG, _ARGV_SEPARATOR,
    _ARGV_NUMERIC_CAST, _ARGV_SELF_ARGS,
)

# An argv element that is BUILT. The option-flag shape is the injectable one
# (`"--output=" + name` lets an attacker rewrite the flag); the generic shape is
# the fallback. Applied to the argument TEXT, so it is defined for variadic Go
# and Java calls that have no bracketed list.
_ARGV_OPTION_BUILT = re.compile(
    r"""["'`]-{1,2}[A-Za-z][\w.-]{0,30}=?["'`]?\s*(?:\+|\$\{)"""
)
_ARGV_GENERIC_BUILT = re.compile(
    r"\+\s*[A-Za-z_$]|\$\{|\.format\s*\(|Sprintf\s*\("
)


def _argv_sink_text(ctx: _LineCtx) -> str | None:
    """Argument text of an argv-list spawn on this line, else None."""
    for extensions, pattern in _ARGV_SINK_ARMS:
        if ctx.ext not in extensions:
            continue
        match = pattern.search(ctx.line)
        if match is not None:
            return ctx.line[match.start():]
    return None


def _argv_vetoed(ctx: _LineCtx, text: str) -> bool:
    """True when the line belongs to CWE-78, is validated, or is not attacker
    reachable."""
    if "new ProcessBuilder" in ctx.line:
        return True
    if _has_validation_context(ctx.lines, ctx.line_num):
        return True
    return any(pattern.search(text) for pattern in _ARGV_VETOES)


def _argv_is_built(text: str) -> bool:
    """True when some argv element is assembled rather than literal."""
    return bool(
        _ARGV_OPTION_BUILT.search(text) or _ARGV_GENERIC_BUILT.search(text)
    )


def _is_argument_injection(ctx: _LineCtx) -> bool:
    """CWE-88: a request value is concatenated into an argv element."""
    text = _argv_sink_text(ctx)
    if text is None or _argv_vetoed(ctx, text):
        return False
    if not _argv_is_built(text):
        return False
    return _has_request_taint(ctx)


# ── CWE-470: unsafe reflection ──
#
# Anchored on class/module SELECTORS only. `.newInstance()` / `.getMethod()` are
# the invocation, not the selection: they take no arguments in the canonical
# `Class.forName(x).newInstance()` pair, so anchoring on them both fires on
# every no-arg reflective instantiation and double-reports the pair.
_REFLECT_ARMS: _ExtArms = (
    (_JVM_EXTENSIONS, re.compile(
        r"\b(?:Class\.forName|ClassLoader\s*\.\s*loadClass|\.loadClass)"
        r"\s*\(\s*(?![\s\"])[A-Za-z_$]"
    )),
    (frozenset({".py"}), re.compile(
        r"\b(?:importlib\.import_module|__import__)\s*\(\s*(?![\s'\")])[A-Za-z_$]"
        r"|\bgetattr\s*\(\s*\w+\s*,\s*(?![\s'\")])[A-Za-z_$]"
    )),
    (_PHP_EXTENSIONS, re.compile(
        r"\bnew\s+\$\w+\b|\bcall_user_func(?:_array)?\s*\(\s*\$"
    )),
    (_JS_EXTENSIONS, re.compile(r"\brequire\s*\(\s*(?![\s'\")])[A-Za-z_$]")),
)
# `shared.tools.obfuscation` already emits `obfuscation.computed_import` for
# exactly this shape, and `check_obfuscation` runs on every file here.
_REFLECT_OBFUSCATION_OWNED = re.compile(r"__import__\s*\(\s*[a-zA-Z_]\w*\s*\)")
# Registry / allowlist / enum lookup and configuration reads: the selector is
# constrained to a known set, so the reflective call is not attacker-directed.
_REFLECT_SAFE = re.compile(
    r"allow(?:ed|list|_list)|whitelist|registry|\bvalueOf\s*\("
    r"|getProperty\s*\(|os\.environ|process\.env|\bsettings\.",
    re.IGNORECASE,
)


def _is_unsafe_reflection(ctx: _LineCtx) -> bool:
    """CWE-470: a class/module selector driven by a request value."""
    if _REFLECT_OBFUSCATION_OWNED.search(ctx.line):
        return False
    if not _matches_arm(ctx, _REFLECT_ARMS):
        return False
    if _REFLECT_SAFE.search(_window_text(ctx.lines, ctx.line_num, _TAINT_RADIUS)):
        return False
    return _has_request_taint(ctx)


# ── CWE-98: PHP file inclusion ──
_PHP_INCLUDE = re.compile(r"\b(?:include|include_once|require|require_once)\b")
_PHP_SUPERGLOBAL = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[")
# A superglobal used only as a map KEY selects from a fixed table — the path
# itself is constant. Generalised: any `$map[$_GET[...]]`, not one hardcoded
# variable name.
_PHP_MAP_KEY = re.compile(r"\$\w+\s*\[\s*\$_(?:GET|POST|REQUEST|COOKIE)")
_PHP_INCLUDE_SAFE = re.compile(
    r"\bbasename\s*\(|\bin_array\s*\(|\brealpath\s*\(|\bswitch\s*\("
    r"|allow(?:ed|list|_list)|whitelist",
    re.IGNORECASE,
)
_PHP_HOP_ASSIGN = re.compile(
    r"\$(\w+)\s*=\s*[^;\n]{0,120}\$_(?:GET|POST|REQUEST|COOKIE)\s*\["
)
_PHP_HOP_LOOKBACK = 10


def _php_include_vetoed(line: str) -> bool:
    """True for the declared-safe shapes: basename/in_array/realpath/switch
    guards, or a superglobal used only as a map key."""
    return bool(_PHP_INCLUDE_SAFE.search(line) or _PHP_MAP_KEY.search(line))


def _php_var_is_path(expr: str, var: str) -> bool:
    """True when ``$var`` appears in the include expression somewhere other than
    as an array subscript. `include $map[$tpl];` uses the tainted value as a
    KEY, which is safe; `include $tpl;` uses it as the path."""
    for match in re.finditer(rf"\${re.escape(var)}\b", expr):
        if not expr[:match.start()].rstrip().endswith("["):
            return True
    return False


def _php_hop_vars(line: str) -> list[str]:
    """Locals assigned from a superglobal on this line.

    Empty when the value is sanitised AT the assignment — `$t =
    basename($_GET['t']);` two lines above `include "tpl/" . $t;` is the
    canonical safe form, and a veto that only inspects the include line cannot
    see it (measured: 1 of 3 clean twins flagged).
    """
    if _PHP_INCLUDE_SAFE.search(line):
        return []
    return _PHP_HOP_ASSIGN.findall(line)


def _php_one_hop_taint(ctx: _LineCtx, expr: str) -> bool:
    """True when the include path names a local assigned from a superglobal
    within the preceding ``_PHP_HOP_LOOKBACK`` lines."""
    start = max(0, ctx.line_num - 1 - _PHP_HOP_LOOKBACK)
    for previous in ctx.lines[start:ctx.line_num - 1]:
        for var in _php_hop_vars(previous):
            if _php_var_is_path(expr, var):
                return True
    return False


def _is_php_file_inclusion(ctx: _LineCtx) -> bool:
    """CWE-98: an include/require whose path is request-controlled, directly or
    through one assignment hop."""
    match = _PHP_INCLUDE.search(ctx.line)
    if match is None or _php_include_vetoed(ctx.line):
        return False
    expr = ctx.line[match.end():]
    if _PHP_SUPERGLOBAL.search(expr):
        return True
    return _php_one_hop_taint(ctx, expr)


# ── CWE-83: script in an attribute ──
#
# The quote class is BACKREFERENCE-relative so nested quotes are crossable:
# `onclick="doThing('${userName}')"` is the commonest real spelling, and a
# `[^"']` class can never reach the interpolation inside it.
_ATTR_EVENTS = (
    r"click|dblclick|change|input|submit|load|error|focus|blur|mouseover"
    r"|mouseout|mouseenter|mouseleave|keyup|keydown|keypress|drop|paste|toggle"
)
_ATTR_INLINE_HANDLER = re.compile(
    rf"\bon(?:{_ATTR_EVENTS})\s*=\s*([\"'])(?:(?!\1)[^\n]){{0,200}}?"
    r"(?:\$\{|\{\{|<%=|<%-|#\{|\{%)"
)
# The interpolated expression must name a plausibly external value...
_ATTR_EXTERNAL_VALUE = re.compile(
    r"param|query|search|user|name|email|title|comment|message|body|input"
    r"|req|request|\.get\(",
    re.IGNORECASE,
)
# ...and must not be a render counter. A loop index passed to an inline handler
# is a per-row idiom in every server-rendered template and is structurally
# identical to a true positive, so it is suppressed by name.
_ATTR_COUNTER = re.compile(r"loop\.|forloop\.|\bindex\b|\bidx\b|\bi\b|\bcounter\b")
_ATTR_EXPR_END = re.compile(r"\}\}|%>|\}|\)")
_ATTR_LOOKAHEAD = 80
# A literal second argument is not a weakness: `setAttribute('onclick',
# 'toggle()')` is static markup.
_ATTR_SET_ATTRIBUTE = re.compile(
    # The lookahead must reject whitespace as well as a quote: with a bare
    # `(?!["'])` the preceding `\s*` simply matches zero characters and the
    # lookahead passes on the space, so `setAttribute('onclick', 'toggle()')`
    # — a literal handler, not a weakness — matched.
    r"\.setAttribute\s*\(\s*[\"']on[a-z]{3,15}[\"']\s*,\s*(?![\s\"'])"
)
_ATTR_JS_SCHEME = re.compile(
    r"""["'`]\s*javascript:[^\n]{0,80}?(?:\$\{|\{\{|<%=|#\{|["'`]\s*\+\s*[A-Za-z_$])"""
)
_ATTR_EXTENSIONS = _JS_EXTENSIONS | _MARKUP_EXTENSIONS | _PHP_EXTENSIONS | frozenset(
    {".erb", ".jinja", ".j2"}
)


def _attr_interpolation_is_external(line: str, match: re.Match) -> bool:
    """True when the interpolation names an external value and is not a render
    counter."""
    tail = line[match.end():match.end() + _ATTR_LOOKAHEAD]
    end = _ATTR_EXPR_END.search(tail)
    expression = tail[: end.start()] if end else tail
    if _ATTR_COUNTER.search(expression):
        return False
    return bool(_ATTR_EXTERNAL_VALUE.search(tail))


def _is_script_in_attribute(ctx: _LineCtx) -> bool:
    """CWE-83: a script-bearing attribute (or `javascript:` URL) assembled from
    a dynamic value."""
    if _ATTR_SET_ATTRIBUTE.search(ctx.line) or _ATTR_JS_SCHEME.search(ctx.line):
        return True
    match = _ATTR_INLINE_HANDLER.search(ctx.line)
    return match is not None and _attr_interpolation_is_external(ctx.line, match)


# ── spec table + single emitter ──


@dataclass(frozen=True)
class _A05Spec:
    """One A05 specialisation: where it may look, what proves it, what it says.

    ``category`` is a LITERAL `CWE-N` string. Building it with an f-string would
    detect correctly and still be reported unreachable — the coverage extractor
    only sees literals.
    """

    category: str
    check_id: str
    severity: str
    title: str
    description: str
    recommendation: str
    extensions: frozenset[str]
    predicate: Callable[[_LineCtx], bool]


_A05_SPECS: tuple[_A05Spec, ...] = (
    _A05Spec(
        category="CWE-564",
        check_id="cwe.injection.hql",
        severity="high",
        title="SQL injection via Hibernate/JPA query concatenation",
        description="HQL/JPQL query assembled by string concatenation",
        recommendation=(
            "Use a named or positional parameter (setParameter) instead of "
            "concatenating the value into the query text"
        ),
        extensions=_JVM_EXTENSIONS,
        predicate=_is_hql_injection,
    ),
    _A05Spec(
        category="CWE-80",
        check_id="cwe.injection.template_escape",
        severity="medium",
        title="Template auto-escaping bypassed for rendered output",
        description="Output marked safe / rendered raw, bypassing HTML escaping",
        recommendation=(
            "Render the value through the template's default escaping, or "
            "sanitize the HTML before marking it safe"
        ),
        extensions=frozenset({".py", ".go", ".erb", ".rb", ".hbs", ".handlebars",
                              ".mustache", ".html", ".htm", ".twig", ".njk",
                              ".liquid", ".jinja", ".j2", ".php", ".phtml"}),
        predicate=_is_template_escape_hatch,
    ),
    _A05Spec(
        category="CWE-88",
        check_id="cwe.injection.argument",
        severity="high",
        title="Argument injection into a spawned process",
        description="Request value concatenated into an argv element",
        recommendation=(
            "Pass the value as its own argv element, place it after a `--` "
            "option terminator, and validate it against an allowlist"
        ),
        extensions=frozenset({".py", ".go"}) | _JS_EXTENSIONS | _JVM_EXTENSIONS,
        predicate=_is_argument_injection,
    ),
    _A05Spec(
        category="CWE-470",
        check_id="cwe.injection.reflection",
        severity="high",
        title="Unsafe reflection: class/module selected from request data",
        description="Reflective class or module selector driven by request data",
        recommendation=(
            "Map the request value to a class through an explicit allowlist "
            "instead of resolving it reflectively"
        ),
        extensions=frozenset({".py"}) | _JS_EXTENSIONS | _JVM_EXTENSIONS
        | _PHP_EXTENSIONS,
        predicate=_is_unsafe_reflection,
    ),
    _A05Spec(
        category="CWE-98",
        check_id="cwe.injection.php_include",
        severity="critical",
        title="PHP file inclusion with a request-controlled path",
        description="include/require path derived from a superglobal",
        recommendation=(
            "Resolve the value through a fixed map of allowed templates; never "
            "pass request data to include/require"
        ),
        extensions=_PHP_EXTENSIONS,
        predicate=_is_php_file_inclusion,
    ),
    _A05Spec(
        category="CWE-83",
        check_id="cwe.injection.attr_script",
        severity="medium",
        title="Script-bearing attribute built from a dynamic value",
        description=(
            "Event-handler attribute or javascript: URL assembled from an "
            "interpolated value"
        ),
        recommendation=(
            "Bind the handler in script (addEventListener) and pass the value "
            "as data, JavaScript-escaping it if it must be inlined"
        ),
        extensions=_ATTR_EXTENSIONS,
        predicate=_is_script_in_attribute,
    ),
)


def _a05_finding(spec: _A05Spec, ctx: _LineCtx) -> dict:
    """Build the finding dict for a matched spec."""
    return {
        "severity": spec.severity,
        "check_id": spec.check_id,
        "category": spec.category,
        "title": spec.title,
        "description": f"{spec.description} at line {ctx.line_num}",
        "file_path": str(ctx.path),
        "line_start": ctx.line_num,
        "line_end": ctx.line_num,
        "recommendation": spec.recommendation,
        "requires_context": True,
        "code_snippet": extract_snippet(ctx.lines, ctx.line_num),
    }


def _check_a05_specialisations(ctx: _LineCtx, findings: list[dict]) -> None:
    """Emit at most ONE A05 specialisation row for this line (P5: skill
    findings are not deduplicated against each other, so the specs are ordered
    and the first match wins)."""
    for spec in _A05_SPECS:
        if ctx.ext not in spec.extensions or not spec.predicate(ctx):
            continue
        findings.append(
            enrich_finding(_a05_finding(spec, ctx), spec.category.split("-")[1])
        )
        return


__getattr__ = lazy_tools(globals(), {"check_injection_tool": "check_injection"})
