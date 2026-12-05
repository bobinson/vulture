"""0110 §5.5 — detection of cryptography in code, through ``analyze()``.

Covers: the design-named code shapes (one row per shape), exact key-size capture
at the RSA and DH edges, "a parameter is captured only when its literal is on the
matched line", comment lines, test and generated files (root-relative, F25),
whole-token matching (no DSA inside ECDSA), the 400-character line cap (D26, F10),
the pattern-table row schema, the bounded-quantifier rule and the ReDoS gate.

Detection only: classes and severities belong to the policy tests, so nothing
here asserts a CNSA class. Field spellings the design leaves to the builder
(parameter format, family spelling outside the D16 check_ids) are read through
the tolerant helpers below.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core.analyze import analyze
from shared.testing.timing import budget
from shared.tools.file_scanner import tree_files

AGENT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = AGENT_DIR / "cbom_agent" / "data"
PATTERN_TABLES = (DATA_DIR / "algorithm_patterns.json", DATA_DIR / "tls_patterns.json")

LINE_CAP = 400  # D26


# --------------------------------------------------------------------------
# helpers (public interfaces only)
# --------------------------------------------------------------------------


def _config() -> Any:
    """Default ``CbomConfig``. The plan names the type in ``analyze``'s signature
    but not its module; it is looked up in ``model`` first, then ``analyze``."""
    from cbom_agent.core import model

    cls = getattr(model, "CbomConfig", None) or getattr(sys.modules[analyze.__module__], "CbomConfig")
    return cls()


def _scan(root: Path, files: list[Path] | None = None) -> Any:
    listed = sorted(tree_files(root)) if files is None else files
    return analyze(listed, root, _config())


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _rel(item: Any, root: Path) -> str:
    path = Path(str(item.path))
    if path.is_absolute():
        path = path.relative_to(root)
    return path.as_posix()


def _in_file(inv: Any, root: Path, rel: str) -> list[Any]:
    return [item for item in inv.items if _rel(item, root) == rel]


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _label(item: Any) -> str:
    return _norm(item.family) + _norm(item.parameter)


def _unknown(param: Any) -> bool:
    return _norm(param) in ("", "unknown")


def _has_number(param: Any, number: int) -> bool:
    return re.search(rf"(?<!\d){number}(?!\d)", str(param)) is not None


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


# --------------------------------------------------------------------------
# design-named code shapes (§5.5, §10.1 E2E 1-7, §10.4)
# --------------------------------------------------------------------------

PREAMBLE = "{c} header line\n{c} second header line\n"

# (rel path, comment marker, code line, family (exact, D16 check_id) or None,
#  family prefix (normalised), function, parameter token (normalised) or None)
SHAPES = [
    ("app/keys.py", "#", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
     "rsa", "rsa", "key_establishment", "2048"),
    ("app/legacy.py", "#", "key = RSA.generate(3072)",
     "rsa", "rsa", "key_establishment", "3072"),
    ("app/ec_keys.py", "#", "key = ec.generate_private_key(ec.SECP384R1())",
     None, "", "key_establishment", "p384"),
    ("cmd/sign256.go", "//", "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
     "ecdsa", "ecdsa", "signature", "p256"),
    ("cmd/sign384.go", "//", "priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)",
     "ecdsa", "ecdsa", "signature", "p384"),
    ("cmd/edkey.go", "//", "pub, priv, _ := ed25519.GenerateKey(rand.Reader)",
     "eddsa", "eddsa", "signature", None),
    ("cmd/kex.go", "//", "k, _ := ecdh.P256().GenerateKey(rand.Reader)",
     "ecdh", "ecdh", "key_establishment", "p256"),
    ("cmd/pq.go", "//", "dk, _ := mlkem.GenerateKey1024()",
     None, "mlkem", "key_establishment", "1024"),
    ("web/digest.js", "//", "const h = crypto.createHash('md5');",
     "md5", "md5", "hash", None),
    ("src/Enc.java", "//", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");',
     "aes", "aes", "symmetric", None),
    ("app/edpy.py", "#", "key = Ed25519PrivateKey.generate()",
     "eddsa", "eddsa", "signature", None),
]


@pytest.mark.parametrize(
    ("rel", "marker", "code", "family", "prefix", "function", "token"),
    SHAPES,
    ids=[row[0] for row in SHAPES],
)
def test_design_named_shape_is_detected(
    neutral_dir: Path, rel: str, marker: str, code: str, family: str | None,
    prefix: str, function: str, token: str | None,
) -> None:
    root = _root(neutral_dir)
    _write(root, rel, PREAMBLE.format(c=marker) + code + "\n")
    inv = _scan(root)
    hits = [i for i in _in_file(inv, root, rel) if i.function == function]
    assert len(hits) == 1, [(i.family, i.parameter, i.function) for i in _in_file(inv, root, rel)]
    item = hits[0]
    assert item.line == 3
    if family is not None:
        assert item.family == family
    assert _norm(item.family).startswith(prefix)
    if token is not None:
        assert token in _label(item)


def test_md5_primitive_is_the_cyclonedx_hash(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "web/digest.js", "const h = crypto.createHash('md5');\n")
    (item,) = _in_file(_scan(root), root, "web/digest.js")
    assert item.primitive == "hash"


@pytest.mark.parametrize(
    ("code", "wanted", "unwanted"),
    [
        ("d = hashlib.sha256(data).hexdigest()", ("sha", "256"), ("sha3",)),
        ("d = hashlib.sha3_384(data).hexdigest()", ("sha3", "384"), ("sha256",)),
    ],
    ids=["sha256", "sha3_384"],
)
def test_python_hash_calls(
    neutral_dir: Path, code: str, wanted: tuple[str, ...], unwanted: tuple[str, ...],
) -> None:
    root = _root(neutral_dir)
    _write(root, "app/digest.py", "import hashlib\n" + code + "\n")
    hits = [i for i in _in_file(_scan(root), root, "app/digest.py") if i.function == "hash"]
    assert len(hits) == 1
    assert hits[0].line == 2
    label = _label(hits[0])
    assert all(token in label for token in wanted), label
    assert not any(token in label for token in unwanted), label


# --------------------------------------------------------------------------
# parameter capture: exact sizes at the edges, unseen sizes (§5.5, D12)
# --------------------------------------------------------------------------

RSA_EDGES = (1024, 2047, 2048, 3071, 3072, 4096)


@pytest.mark.parametrize("bits", RSA_EDGES)
def test_rsa_key_size_captured_exactly(neutral_dir: Path, bits: int) -> None:
    root = _root(neutral_dir)
    _write(root, "app/keys.py",
           f"key = rsa.generate_private_key(public_exponent=65537, key_size={bits})\n")
    (item,) = _in_file(_scan(root), root, "app/keys.py")
    assert item.family == "rsa"
    assert _has_number(item.parameter, bits)
    for other in RSA_EDGES:
        if other != bits:
            assert not _has_number(item.parameter, other)


DH_EDGES = (2047, 2048, 3071, 3072)


@pytest.mark.parametrize("bits", DH_EDGES)
def test_dh_key_size_captured_exactly(neutral_dir: Path, bits: int) -> None:
    # Finite-field DH (rows 35-37). The design names no DH code shape; this is
    # the pyca API next to the design-named rsa.generate_private_key.
    root = _root(neutral_dir)
    _write(root, "app/dh.py", f"params = dh.generate_parameters(generator=2, key_size={bits})\n")
    (item,) = _in_file(_scan(root), root, "app/dh.py")
    assert item.function == "key_establishment"
    family = _norm(item.family)
    assert not family.startswith("ec")
    assert "dh" in family or "diffie" in family
    assert _has_number(item.parameter, bits)


def test_unseen_size_leaves_parameter_unknown(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "app/keys.py",
           "KEY_BITS = 4096\n"
           "key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n")
    (item,) = _in_file(_scan(root), root, "app/keys.py")
    assert item.family == "rsa"
    assert item.line == 2
    assert _unknown(item.parameter)


def test_parameter_on_another_line_is_not_captured(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "app/keys.py",
           "key = rsa.generate_private_key(\n"
           "    public_exponent=65537,\n"
           "    key_size=4096,\n"
           ")\n"
           "small = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    items = sorted(_in_file(_scan(root), root, "app/keys.py"), key=lambda i: i.line)
    assert [i.line for i in items] == [1, 5]
    assert _unknown(items[0].parameter)
    assert _has_number(items[1].parameter, 2048)


# --------------------------------------------------------------------------
# comment lines, test and generated files (§5.5), F25
# --------------------------------------------------------------------------

COMMENTED = [
    ("app/keys.py", "# key = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
     "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"),
    ("cmd/sign.go", "// priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
     "priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)"),
    ("web/digest.js", "// const h = crypto.createHash('md5');",
     "const h = crypto.createHash('md5');"),
    ("src/Enc.java", '// Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");',
     'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");'),
]


@pytest.mark.parametrize(("rel", "comment", "live"), COMMENTED, ids=[r[0] for r in COMMENTED])
def test_comment_line_is_skipped_live_line_is_kept(
    neutral_dir: Path, rel: str, comment: str, live: str,
) -> None:
    root = _root(neutral_dir)
    _write(root, rel, comment + "\n" + live + "\n")
    items = _in_file(_scan(root), root, rel)
    assert items, "the live line must be detected"
    assert {i.line for i in items} == {2}


SKIPPED_PATHS = (
    "tests/crypto_util.py",
    "app/test_keys.py",
    "app/keys_test.py",
    "e2e/keys.py",
    "lib/skills/rsa_check.py",
)


def test_test_and_generated_files_are_not_inventoried(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    line = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    for rel in SKIPPED_PATHS:
        _write(root, rel, line)
    _write(root, "cmd/keys_test.go", "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n")
    _write(root, "web/digest.spec.js", "const h = crypto.createHash('md5');\n")
    _write(root, "app/keys.py", line)
    inv = _scan(root)
    assert {_rel(i, root) for i in inv.items} == {"app/keys.py"}


@pytest.mark.parametrize("parent", ["tests", "skills", "e2e"])
def test_root_under_a_test_named_directory_is_still_inventoried(
    neutral_dir: Path, parent: str,
) -> None:
    # F25: classification is root-relative, so the checkout's own location
    # never turns every file into a test or generated file.
    root = neutral_dir.resolve() / parent / "repo"
    root.mkdir(parents=True)
    _write(root, "app/keys.py",
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    _write(root, "app/size_check.py",
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    _write(root, "lib/skills/rsa_check.py",
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    inv = _scan(root)
    assert {_rel(i, root) for i in inv.items} == {"app/keys.py", "app/size_check.py"}
    assert inv.complete is True


# --------------------------------------------------------------------------
# whole-token matching
# --------------------------------------------------------------------------


def test_dsa_is_not_found_inside_ecdsa(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "cmd/sign.go",
           "priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)\n"
           "sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest)\n")
    items = _in_file(_scan(root), root, "cmd/sign.go")
    families = {_norm(i.family) for i in items}
    assert "ecdsa" in families
    assert "dsa" not in families


def test_identifier_containing_an_anchor_is_not_a_match(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "app/keys.py",
           "key = myrsa.generate_private_key_stub(public_exponent=65537, key_size=1024)\n"
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    items = _in_file(_scan(root), root, "app/keys.py")
    assert [i.line for i in items] == [2]


# --------------------------------------------------------------------------
# the 400-character line cap (D26, F10)
# --------------------------------------------------------------------------


def _padded(code: str, length: int) -> str:
    pad = length - len(code) - len("  # ")
    assert pad > 0
    return f"{code}  # {'x' * pad}"


def _long_count(inv: Any, rel: str) -> int:
    value = inv.long_lines_skipped
    if isinstance(value, int):
        return value
    if isinstance(value, Mapping):
        return int(sum(n for key, n in value.items() if Path(str(key)).as_posix().endswith(rel)))
    raise AssertionError(f"long_lines_skipped has no count: {value!r}")


def test_lines_over_the_cap_are_not_matched_and_counted(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    call = "key = rsa.generate_private_key(public_exponent=65537, key_size={})"
    over_a = _padded(call.format(1024), LINE_CAP + 1)
    over_b = _padded(call.format(3072), LINE_CAP + 200)
    at_cap = _padded(call.format(4096), LINE_CAP)
    assert (len(over_a), len(over_b), len(at_cap)) == (401, 600, 400)
    text = "\n".join([call.format(2048), over_a, over_b, at_cap])  # cap line last, no newline
    _write(root, "app/keys.py", text)
    _write(root, "app/short.py", call.format(2048) + "\n")
    inv = _scan(root)
    sizes = sorted(
        bits for i in _in_file(inv, root, "app/keys.py")
        for bits in (1024, 2048, 3072, 4096) if _has_number(i.parameter, bits)
    )
    assert sizes == [2048, 4096]
    assert _long_count(inv, "app/keys.py") == 2
    entries = [e for e in inv.not_scanned if "app/keys.py" in repr(e)]
    assert entries and all("long_lines_skipped" in repr(e) for e in entries)
    assert not [e for e in inv.not_scanned if "app/short.py" in repr(e)]
    assert len(_in_file(inv, root, "app/short.py")) == 1


def test_no_long_lines_means_no_long_line_entry(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "app/keys.py",
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    inv = _scan(root)
    assert len(_in_file(inv, root, "app/keys.py")) == 1
    assert not [e for e in inv.not_scanned if "long_lines_skipped" in repr(e)]
    if isinstance(inv.long_lines_skipped, int):
        assert inv.long_lines_skipped == 0
    else:
        assert not any(inv.long_lines_skipped.values())


# --------------------------------------------------------------------------
# pattern tables: row schema and bounded quantifiers (§5.5, D26)
# --------------------------------------------------------------------------

ROW_KEYS = {"id", "kind", "family", "languages", "anchors", "regex", "ignore_case", "captures"}
KINDS = {"algorithm", "protocol", "group", "suite"}
CAPTURES = {"key_size", "curve", "mode", "version", "groups", "suites"}
PRIMITIVES = {
    "pke", "signature", "kem", "key-agree", "ae", "block-cipher", "stream-cipher",
    "hash", "mac", "kdf", "drbg",
}
# §5.5 names 13 code shapes and §5.7 about 28 TLS directive shapes; rows may
# combine shapes, so the floor is well under that sum but far above zero.
MIN_PATTERNS = 20


def _rows(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    lists = [v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
    assert len(lists) == 1, f"{path.name}: expected one list of rows"
    return lists[0]


def _all_rows() -> list[tuple[str, dict[str, Any]]]:
    return [(p.name, row) for p in PATTERN_TABLES for row in _rows(p)]


def _flags(row: dict[str, Any]) -> int:
    return re.IGNORECASE if row["ignore_case"] else 0


def test_pattern_tables_are_not_vacuous() -> None:
    rows = _all_rows()
    assert len(rows) >= MIN_PATTERNS
    assert {name for name, _ in rows} == {p.name for p in PATTERN_TABLES}


def test_every_row_follows_the_one_schema() -> None:
    seen: set[str] = set()
    for table, row in _all_rows():
        where = f"{table}:{row.get('id')}"
        assert ROW_KEYS <= set(row), where
        assert row["id"] not in seen, where
        seen.add(row["id"])
        assert row["kind"] in KINDS, where
        assert row["anchors"] and all(isinstance(a, str) and a for a in row["anchors"]), where
        assert row["languages"] and all(isinstance(lang, str) for lang in row["languages"]), where
        assert isinstance(row["ignore_case"], bool), where
        if row.get("primitive") is not None:
            assert row["primitive"] in PRIMITIVES, where
        compiled = re.compile(row["regex"], _flags(row))
        assert set(row["captures"]) <= CAPTURES, where
        for key, group in row["captures"].items():
            name = group if isinstance(group, str) else key
            assert name in compiled.groupindex, f"{where}: capture {key} has no group"


def _unbounded(tree: Any, depth: int = 0) -> Iterator[str]:
    import re._constants as c  # type: ignore[import-not-found]

    for op, arg in tree:
        if op in (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT):
            low, high, sub = arg
            if high == c.MAXREPEAT:
                yield "unbounded repeat"
            if depth:
                yield "nested quantifier"
            yield from _unbounded(sub, depth + 1)
        elif op == c.SUBPATTERN:
            yield from _unbounded(arg[-1], depth)
        elif op == c.ATOMIC_GROUP:
            yield from _unbounded(arg, depth)
        elif op == c.BRANCH:
            for branch in arg[1]:
                yield from _unbounded(branch, depth)
        elif op in (c.ASSERT, c.ASSERT_NOT):
            yield from _unbounded(arg[1], depth)
        elif op == c.GROUPREF_EXISTS:
            for branch in arg[1:]:
                if branch is not None:
                    yield from _unbounded(branch, depth)


def test_every_pattern_uses_bounded_quantifiers_only() -> None:
    import re._parser as sre_parse  # type: ignore[import-not-found]

    # The checker itself first, so an empty table can never read as clean.
    for pattern in (r"a.*b", r"\s+x", r"(?:a{1,3})+", r"x{2,}"):
        assert list(_unbounded(sre_parse.parse(pattern))), pattern
    assert list(_unbounded(sre_parse.parse(r"(?>a+)b")))
    assert list(_unbounded(sre_parse.parse(r"(a)?(?(1)b+|c)")))
    for pattern in (r"rsa\s{0,8}\([^)\n]{0,200}\)", r"(?>a{1,3})b", r"(?:x|y{0,4})z"):
        assert not list(_unbounded(sre_parse.parse(pattern))), pattern
    rows = _all_rows()
    assert len(rows) >= MIN_PATTERNS
    bad = {}
    for table, row in rows:
        problems = sorted(set(_unbounded(sre_parse.parse(row["regex"], _flags(row)))))
        if problems:
            bad[f"{table}:{row['id']}"] = problems
    assert not bad


# --------------------------------------------------------------------------
# ReDoS gate (§5.5, 0087 form). Timed test: one child process, hard timeout.
# --------------------------------------------------------------------------

INPUT_BYTES = 512 * 1024
SEARCH_BUDGET_MS = budget(10.0)
SEARCHES_PER_CASE = 4  # one warm-up on 4 KB (counted in full), then best of 3


def _child_timeout(rows: int) -> float:
    """Every search at the budget still finishes, so only a pathological
    pattern (seconds, not milliseconds) reaches the backstop."""
    return 30.0 + 2.0 * rows * 8 * SEARCHES_PER_CASE * SEARCH_BUDGET_MS / 1000.0

_CHILD = r"""
import json, re, sys, time
tables, out = sys.argv[1:-1], sys.argv[-1]
rows = []
for path in tables:
    data = json.load(open(path, encoding="utf-8"))
    if isinstance(data, dict):
        data = next(v for v in data.values()
                    if isinstance(v, list) and v and isinstance(v[0], dict))
    rows.extend(data)
size = 512 * 1024
inputs = {}
for name, unit in (("spaces", " "), ("tabs", "\t"), ("parens", "("), ("letters", "a")):
    inputs[name] = unit * size
    inputs[name + "_400"] = unit * 400
with open(out, "w", encoding="utf-8") as fh:
    for row in rows:
        pat = re.compile(row["regex"], re.IGNORECASE if row["ignore_case"] else 0)
        for name, subject in inputs.items():
            fh.write(json.dumps({"id": row["id"], "input": name, "status": "start"}) + "\n")
            fh.flush()
            pat.search(subject[:4096])
            best = None
            for _ in range(3):
                t = time.perf_counter()
                pat.search(subject)
                d = (time.perf_counter() - t) * 1000.0
                best = d if best is None else min(best, d)
            fh.write(json.dumps({"id": row["id"], "input": name, "ms": best}) + "\n")
            fh.flush()
"""


def test_redos_gate_every_table_pattern(neutral_dir: Path) -> None:
    rows = _all_rows()
    assert len(rows) >= MIN_PATTERNS
    out = neutral_dir / "redos.jsonl"
    args = [sys.executable, "-I", "-c", _CHILD, *map(str, PATTERN_TABLES), str(out)]
    timed_out = False
    try:
        subprocess.run(args, check=True, timeout=_child_timeout(len(rows)))
    except subprocess.TimeoutExpired:
        timed_out = True
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    done = {(r["id"], r["input"]): r["ms"] for r in records if "ms" in r}
    started = [(r["id"], r["input"]) for r in records if r.get("status") == "start"]
    hung = [key for key in started if key not in done]
    assert not timed_out and not hung, f"pathological pattern: {hung}"
    assert len(done) == len(rows) * 8
    slow = {key: round(ms, 2) for key, ms in done.items() if ms >= SEARCH_BUDGET_MS}
    assert not slow, f"over {SEARCH_BUDGET_MS:.1f} ms per 512 KB search: {slow}"
