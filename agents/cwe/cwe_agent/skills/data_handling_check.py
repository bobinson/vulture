"""Data handling and type safety vulnerability detection skill."""

import re
from pathlib import Path

from cwe_agent.catalog import enrich_finding
from shared.lazy_exports import lazy_tools
from shared.tools.file_scanner import (
    COMMENT_INDICATORS,
    SCANNER_DEF_LINE,
    is_generated_file,
    is_prose_file,
    is_test_file,
    read_file_lines,
    scan_code_files,
)
from shared.tools.snippet import extract_snippet

# CWE-134: Use of Externally-Controlled Format String
FORMAT_STRING_PATTERNS = [
    re.compile(r"printf\s*\(\s*(?:argv|args|request|req|params|input|user)", re.IGNORECASE),
    re.compile(r"sprintf\s*\(\s*\w+\s*,\s*(?:argv|args|request|params|user)", re.IGNORECASE),
    re.compile(r"fprintf\s*\(\s*\w+\s*,\s*(?:argv|args|request|params)", re.IGNORECASE),
    re.compile(r"syslog\s*\(\s*\w+\s*,\s*(?:argv|args|request|user)", re.IGNORECASE),
    re.compile(r"fmt\.(?:Printf|Sprintf|Fprintf)\s*\(\s*(?:r\.|req\.|request|params|input)", re.IGNORECASE),
    re.compile(r"logging\.(?:info|debug|warning|error)\s*\(\s*(?:request|req|user)", re.IGNORECASE),
]

SAFE_FORMAT_PATTERNS = re.compile(
    r"(?:%[dsifu]|%v|%s.*(?:sanitize|escape|validate)|format\s*\()",
    re.IGNORECASE,
)

# CWE-681: Incorrect Conversion between Numeric Types
# A conversion is a call of the type itself, so each name starts at a word
# boundary: without it `int(` matched the tail of `fmt.Sprint(err)` and of
# `keys.isdisjoint(found)`. A qualified name (`C.int(n)`, `strconv.Atoi(s)`)
# still matches.
NUMERIC_CONVERSION_PATTERNS = [
    re.compile(r"\b(?:int8|int16|int32|uint8|uint16|uint32)\s*\(\s*\w+\s*\)"),  # sized narrow cast
    re.compile(r"\((?:byte|short|char)\)\s*\w+"),  # Java narrowing cast
    # `int(` / `float(` as a whole name, or as the last segment of one (`parseInt(`).
    re.compile(
        r"(?:\b(?:int|float)|(?-i:(?<=[a-z])(?:Int|Float)))\s*\(\s*(?:request|req|params|input|user)",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:atoi|atol|strtol)\s*\([^)]*(?:argv|args|input|buf)", re.IGNORECASE),
]

# Go's bare `int(x)` narrows only an operand wider than int, and only Go spells a
# conversion that way: Python's `int(x)` has no width to lose. The operand counts
# as wide when its declaration, earlier in the same function, names a wide type
# (`n int64`, `secs, _ := v.(float64)`); a field such as `st.Uid` (uint32) is
# not visible and is not reported.
_GO_BARE_INT = re.compile(r"\bint\s*\(\s*([A-Za-z_]\w{0,63})\s*\)")
_GO_WIDE_TYPE = re.compile(r"\b(?:u?int64|uint|uintptr|float32|float64)\b")
_GO_FUNC = re.compile(r"^func\b")
_GO_DECL_LOOKBACK = 200

SAFE_CONVERSION_PATTERNS = re.compile(
    r"(?:try|catch|except|if.*err|overflow|bounds|range|clamp|saturating)",
    re.IGNORECASE,
)

# CWE-704: Incorrect Type Conversion or Cast
UNSAFE_CAST_PATTERNS = [
    re.compile(r"\(\s*\*\s*\w+\s*\)\s*\(\s*(?:unsafe\.Pointer|void\s*\*)"),  # Go/C unsafe cast
    re.compile(r"reinterpret_cast\s*<"),  # C++
    re.compile(r"\(\s*(?:void|char)\s*\*\s*\)\s*\w+"),  # C void* cast
    re.compile(r"(?:as\s+any|<any>)\s*\w+"),  # TypeScript any cast
]

# CWE-838: Inappropriate Encoding for Output Context
ENCODING_MISMATCH_PATTERNS = [
    re.compile(r"\.encode\s*\(\s*['\"](?:ascii|latin-?1|iso-8859)['\"]", re.IGNORECASE),
    re.compile(r"\.decode\s*\(\s*['\"](?:ascii|latin-?1|iso-8859)['\"].*errors\s*=\s*['\"]ignore", re.IGNORECASE),
    re.compile(r"(?:innerHTML|textContent|\.html\()\s*.*\.(?:encode|decode)", re.IGNORECASE),
    re.compile(r"(?:write|send|response)\s*\(.*\.encode\s*\(\s*['\"]ascii", re.IGNORECASE),
]

SAFE_ENCODING_PATTERNS = re.compile(
    r"(?:utf-?8|unicode|errors\s*=\s*['\"](?:replace|strict)|html\.escape|markupsafe)",
    re.IGNORECASE,
)

# CWE-1321: Improperly Controlled Modification of Object Prototype Attributes
PROTOTYPE_POLLUTION_PATTERNS = [
    re.compile(r"\[\s*(?:__proto__|constructor|prototype)\s*\]"),
    re.compile(r"Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?:req|request|params|body|input)", re.IGNORECASE),
    re.compile(r"(?:merge|extend|assign|defaults)\s*\([^)]*(?:req|request|body|params|input)", re.IGNORECASE),
    re.compile(r"for\s*\(\s*(?:let|var|const)\s+\w+\s+in\s+(?:req|request|body|params|input)", re.IGNORECASE),
    re.compile(r"\{\s*\.\.\.(?:req|request|body|params|input)", re.IGNORECASE),
]

SAFE_PROTOTYPE_PATTERNS = re.compile(
    r"(?:Object\.create\s*\(\s*null|hasOwnProperty|Object\.keys|JSON\.parse|"
    r"(?:joi|yup|zod|ajv|schema|validate))",
    re.IGNORECASE,
)

# CWE-915: Improperly Controlled Modification of Dynamically-Determined
# Object Attributes (mass assignment).
#
# Sibling of the CWE-1321 rule above: 1321 is about reaching the
# *prototype*, 915 is about reaching *any* attribute the caller was never
# meant to set (`role: 'admin'`, `isAdmin: true`, `deluxeToken`).
#
# Two shapes, both observed in real applications:
#
#   1. The request body spread wholesale into render locals or a model
#      write. The spread alone is
#      not enough — `{...req.body}` copied into a local and then read
#      key-by-key is harmless — so a sink must be present within the
#      enclosing few lines.
#   2. An auto-generated CRUD resource that binds every model attribute
#      to request input (an auto-generated REST resource loop; this is the
#      classic privilege-escalation vector — POST /api/Users with
#      `role: 'admin'`).
BODY_SPREAD = re.compile(r"\.\.\.\s*(?:req|request)\s*\.\s*(?:body|query|params)\b")

# Sinks that turn a wholesale copy into an assignment: a template render,
# an ORM write, or a constructor.
MASS_ASSIGNMENT_SINK = re.compile(
    r"(?:\.render\s*\(|"
    r"\.(?:create|update|updateAll|upsert|build|save|insert|bulkCreate|set)\s*\(|"
    r"new\s+\w+\s*\()",
    re.IGNORECASE,
)

AUTO_CRUD_PATTERNS = [
    # finale-rest / epilogue-js auto REST over a Sequelize model.
    re.compile(r"\b(?:finale|epilogue)\s*\.\s*resource\s*\("),
    # Rails: permit! waives the strong-parameters allowlist entirely.
    re.compile(r"\bparams\s*(?:\[[^\]]*\]\s*)?\.\s*permit!"),
    # Django ModelForm / DRF serializer binding every model field.
    re.compile(r"^\s*fields\s*=\s*['\"]__all__['\"]"),
]

# An allowlist or schema in the immediate neighbourhood means the payload
# is no longer attacker-shaped.
SAFE_MASS_ASSIGNMENT_PATTERNS = re.compile(
    r"(?:joi|yup|zod|ajv|superstruct|class-transformer|schema|validate|"
    r"\bpick\s*\(|permitted|allow(?:ed)?_?(?:list|attributes)|whitelist)",
    re.IGNORECASE,
)

# CWE-922: Insecure Storage of Sensitive Information.
#
# Browser web storage is readable by any script on the origin and
# survives the tab, so an auth token there is one XSS away from account
# takeover (a JWT parked in localStorage is the common instance).
#
# Precision note: an Angular app writes to web storage constantly
# (`itemTotal`, `walletTotal`, `deliveryMethodId`, `guestBasket`), so the
# rule requires a SENSITIVE KEY NAME and deliberately ignores the value
# expression — `sessionStorage.setItem('bid', authentication.bid)` has
# "auth" in the value and stores nothing sensitive.
WEB_STORAGE_WRITE_PATTERNS = [
    # localStorage.setItem('token', x) — capture the key argument only.
    re.compile(
        r"(?:local|session)Storage\s*\.\s*setItem\s*\(\s*([^,]+?)\s*,",
        re.IGNORECASE,
    ),
    # localStorage['token'] = x  /  localStorage.token = x
    re.compile(
        r"(?:local|session)Storage\s*(?:\[\s*([^\]]+?)\s*\]|\.\s*(\w+))\s*=(?!=)",
        re.IGNORECASE,
    ),
]

SENSITIVE_STORAGE_KEY = re.compile(
    r"(?:token|jwt|auth|session|credential|secret|passw|pwd|"
    r"api[_-]?key|cvv|iban|credit[_-]?card|creditcard|card[_-]?(?:no|number|pan))",
    re.IGNORECASE,
)

IMPORT_LINE = re.compile(r"^\s*(?:from|import|require|use)\s")


def _should_skip(file_path: Path) -> bool:
    """True for files whose data-handling patterns cannot be real instances.

    ``is_prose_file`` is the third arm: a style guide's "never write
    ``printf(user_input)``" example is the advice, not the defect. Measured
    on a prose file that only quotes anti-patterns: 2 false CWE-134 rows.
    """
    return is_generated_file(file_path) or is_test_file(file_path) or is_prose_file(file_path)


def check_data_handling(source_path: str) -> dict:
    """Check for data handling and type safety vulnerabilities.

    Args:
        source_path: Path to source directory.

    Returns:
        Dict with 'findings' list of data handling issues.
    """
    findings: list[dict] = []

    for file_path in scan_code_files(source_path):
        if _should_skip(file_path):
            continue
        _analyze_file(file_path, findings)

    return {"findings": findings}


def _analyze_file(file_path: Path, findings: list[dict]) -> None:
    """Analyze a file for data handling issues."""
    lines = read_file_lines(file_path)
    if lines is None:
        return
    for line_num, line in enumerate(lines, start=1):
        if COMMENT_INDICATORS.match(line):
            continue
        if IMPORT_LINE.match(line):
            continue
        if SCANNER_DEF_LINE.search(line):
            continue
        _check_format_string(file_path, line, line_num, lines, findings)
        _check_numeric_conversion(file_path, line, line_num, lines, findings)
        _check_unsafe_cast(file_path, line, line_num, lines, findings)
        _check_encoding_mismatch(file_path, line, line_num, lines, findings)
        _check_web_storage(file_path, line, line_num, lines, findings)
        # A wholesale body copy is reported once: as mass assignment when
        # that fires, otherwise the prototype-pollution rule gets a look.
        if _check_mass_assignment(file_path, line, line_num, lines, findings):
            continue
        _check_prototype_pollution(file_path, line, line_num, lines, findings)


def _check_format_string(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-134 externally-controlled format string."""
    if SAFE_FORMAT_PATTERNS.search(line):
        return
    for pattern in FORMAT_STRING_PATTERNS:
        if pattern.search(line):
            finding = {
                "severity": "high",
                "check_id": "cwe.data_handling.format_string",
                "category": "CWE-134",
                "title": "Externally-controlled format string",
                "description": f"User input used as format string at line {line_num}",
                "file_path": str(file_path),
                "line_start": line_num,
                "line_end": line_num,
                "recommendation": "Never pass user input as format string; use it as an argument instead",
            }
            finding["code_snippet"] = extract_snippet(lines, line_num)
            findings.append(enrich_finding(finding, "134"))
            return


def _check_numeric_conversion(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-681 incorrect numeric conversion."""
    context_start = max(0, line_num - 3)
    context_end = min(len(lines), line_num + 3)
    context = "\n".join(lines[context_start:context_end])
    if SAFE_CONVERSION_PATTERNS.search(context):
        return
    if not _converts(file_path, line, line_num, lines):
        return
    finding = {
        "severity": "medium",
        "check_id": "cwe.data_handling.numeric_conversion",
        "category": "CWE-681",
        "title": "Potentially unsafe numeric type conversion",
        "description": f"Narrowing or unchecked numeric conversion at line {line_num}",
        "file_path": str(file_path),
        "line_start": line_num,
        "line_end": line_num,
        "recommendation": "Check for overflow/truncation before narrowing casts",
    }
    finding["code_snippet"] = extract_snippet(lines, line_num)
    findings.append(enrich_finding(finding, "681"))


def _converts(file_path: Path, line: str, line_num: int, lines: list[str]) -> bool:
    """A narrowing conversion on ``line``: a sized cast or an untrusted value
    anywhere, or Go's bare ``int(x)`` of a visibly wide operand."""
    if any(pattern.search(line) for pattern in NUMERIC_CONVERSION_PATTERNS):
        return True
    return file_path.suffix == ".go" and _narrows_go_int(line, line_num, lines)


def _narrows_go_int(line: str, line_num: int, lines: list[str]) -> bool:
    return any(_wide_operand(line, line_num, lines, m) for m in _GO_BARE_INT.finditer(line))


def _wide_operand(line: str, line_num: int, lines: list[str], m: re.Match) -> bool:
    """The operand is declared wide before the conversion: earlier on its own line
    (`func conv(n uint64) int { return int(n) }`) or above it in its function."""
    declared = re.compile(rf"\b{re.escape(m.group(1))}\b")
    return _names_wide_type(line[:m.start()], declared) or _declared_wide(lines, line_num, declared)


def _declared_wide(lines: list[str], line_num: int, declared: re.Pattern) -> bool:
    """True when the name ``declared`` matches is declared with a wide type on a
    line above ``line_num`` in its function."""
    for row in reversed(lines[max(0, line_num - _GO_DECL_LOOKBACK):line_num - 1]):
        if _names_wide_type(row, declared):
            return True
        if _GO_FUNC.match(row):
            return False
    return False


def _names_wide_type(row: str, declared: re.Pattern) -> bool:
    m = declared.search(row)
    return m is not None and _GO_WIDE_TYPE.search(row, m.end()) is not None


def _check_unsafe_cast(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-704 incorrect type conversion or cast."""
    for pattern in UNSAFE_CAST_PATTERNS:
        if pattern.search(line):
            finding = {
                "severity": "high",
                "check_id": "cwe.data_handling.unsafe_cast",
                "category": "CWE-704",
                "title": "Unsafe type cast",
                "description": f"Unsafe or unvalidated type cast at line {line_num}",
                "file_path": str(file_path),
                "line_start": line_num,
                "line_end": line_num,
                "recommendation": "Avoid unsafe casts; use type-safe conversions or validate before casting",
            }
            finding["code_snippet"] = extract_snippet(lines, line_num)
            findings.append(enrich_finding(finding, "704"))
            return


def _check_encoding_mismatch(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-838 inappropriate encoding for output."""
    if SAFE_ENCODING_PATTERNS.search(line):
        return
    for pattern in ENCODING_MISMATCH_PATTERNS:
        if pattern.search(line):
            finding = {
                "severity": "medium",
                "check_id": "cwe.data_handling.encoding_mismatch",
                "category": "CWE-838",
                "title": "Inappropriate encoding for output context",
                "description": f"Encoding mismatch or lossy encoding at line {line_num}",
                "file_path": str(file_path),
                "line_start": line_num,
                "line_end": line_num,
                "recommendation": "Use UTF-8 encoding; avoid lossy encoding with errors='ignore'",
            }
            finding["code_snippet"] = extract_snippet(lines, line_num)
            findings.append(enrich_finding(finding, "838"))
            return


def _mass_assignment_hit(line: str, line_num: int, lines: list[str]) -> str | None:
    """Return a title if the line is a mass-assignment site, else None."""
    for pattern in AUTO_CRUD_PATTERNS:
        if pattern.search(line):
            return "Auto-generated CRUD endpoint binds every model attribute"
    if not BODY_SPREAD.search(line):
        return None
    # The spread must land in a sink (render locals, ORM write, ctor).
    # Look at the current line and the few lines opening the call.
    window = "\n".join(lines[max(0, line_num - 4):line_num])
    if not MASS_ASSIGNMENT_SINK.search(window):
        return None
    return "Request body assigned wholesale (mass assignment)"


def _check_mass_assignment(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> bool:
    """Check for CWE-915 mass assignment. Returns True if a finding was added."""
    title = _mass_assignment_hit(line, line_num, lines)
    if title is None:
        return False
    context = "\n".join(lines[max(0, line_num - 4):min(len(lines), line_num + 2)])
    if SAFE_MASS_ASSIGNMENT_PATTERNS.search(context):
        return False
    finding = {
        "severity": "high",
        "check_id": "cwe.data_handling.mass_assignment",
        "category": "CWE-915",
        "title": title,
        "description": (
            f"Attacker-controlled keys are written straight onto an object or "
            f"model at line {line_num}, so any attribute the model exposes "
            f"(role, isAdmin, price, verified) can be set by the request"
        ),
        "file_path": str(file_path),
        "line_start": line_num,
        "line_end": line_num,
        "recommendation": (
            "Bind an explicit allowlist of fields instead of the whole payload "
            "(pick/permit the keys, or validate against a schema)"
        ),
    }
    finding["code_snippet"] = extract_snippet(lines, line_num)
    findings.append(enrich_finding(finding, "915"))
    return True


def _storage_key(line: str) -> str | None:
    """Return the web-storage key expression written on this line."""
    for pattern in WEB_STORAGE_WRITE_PATTERNS:
        match = pattern.search(line)
        if match:
            return next((g for g in match.groups() if g), None)
    return None


def _check_web_storage(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-922 sensitive data persisted in browser web storage."""
    key = _storage_key(line)
    if key is None or not SENSITIVE_STORAGE_KEY.search(key):
        return
    finding = {
        "severity": "high",
        "check_id": "cwe.data_handling.web_storage",
        "category": "CWE-922",
        "title": "Sensitive data stored in browser web storage",
        "description": (
            f"Credential or payment material is written to localStorage/"
            f"sessionStorage under key {key.strip()} at line {line_num}; web "
            f"storage is readable by any script on the origin, so one XSS is "
            f"enough to exfiltrate it"
        ),
        "file_path": str(file_path),
        "line_start": line_num,
        "line_end": line_num,
        "recommendation": (
            "Keep session tokens in an HttpOnly, Secure, SameSite cookie; keep "
            "payment data server-side and reference it by an opaque handle"
        ),
    }
    finding["code_snippet"] = extract_snippet(lines, line_num)
    findings.append(enrich_finding(finding, "922"))


def _check_prototype_pollution(
    file_path: Path, line: str, line_num: int, lines: list[str],
    findings: list[dict],
) -> None:
    """Check for CWE-1321 prototype pollution."""
    context_start = max(0, line_num - 4)
    context_end = min(len(lines), line_num + 3)
    context = "\n".join(lines[context_start:context_end])
    if SAFE_PROTOTYPE_PATTERNS.search(context):
        return
    for pattern in PROTOTYPE_POLLUTION_PATTERNS:
        if pattern.search(line):
            finding = {
                "severity": "high",
                "check_id": "cwe.data_handling.prototype_pollution",
                "category": "CWE-1321",
                "title": "Prototype pollution vulnerability",
                "description": f"User input merged into object without prototype protection at line {line_num}",
                "file_path": str(file_path),
                "line_start": line_num,
                "line_end": line_num,
                "recommendation": "Use Object.create(null), validate keys, or use a schema validator",
            }
            finding["code_snippet"] = extract_snippet(lines, line_num)
            findings.append(enrich_finding(finding, "1321"))
            return


__getattr__ = lazy_tools(globals(), {"check_data_handling_tool": "check_data_handling"})
