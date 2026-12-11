"""0110 round 3, R1 / D33 (a) + (b) (RED): library code is not app use (§5.4, §5.5).

Found by scanning WordPress: `wp-includes/sodium_compat/` is a copy of paragonie/sodium_compat
(its own `composer.json` names it; there is no `composer.lock`). The library's own code gave
118 findings, among them 77 `function sodium_crypto_box(` definition lines
(`lib/php72compat.php`, `lib/php84compat.php`), the `return ParagonIE_Sodium_Compat::crypto_*(`
forwarders and the library's internal calls.

(a) A match on the name a line defines is never a use, in any language: PHP / JS
`function name(`, PHP methods (`public static function name(`), Python `def name(`, Go
`func name(` and `func (r *T) name(`, Rust `fn name(`. Generic in the line pass, not per row:
pinned with the shipped rows (PHP, Python) and with one synthetic row that every language
reads. [V] Only the defined name is dropped: a use inside a one-line body still counts (the
frozen `test_0110_use_detection.py` already needs `func mint(...) { return ... "ES256" ... }`),
and an anonymous function (`func() {`, `function (x) {`) defines no name.

(b) A directory below the scan root whose own manifest (composer.json `name`, package.json
`name`, pyproject.toml `[project].name` / `[tool.poetry].name`, Cargo.toml `[package].name`,
go.mod `module`) names a crypto-catalog library (exact or prefix entry, same ecosystem) is a
vendored copy. Owner, 2026-12-11: no such folder is skipped. Its files (code, keys,
certificates, TLS) are read like the app's own and give the same items, notes and findings as
the same tree without the manifest; in `vulture check` they are scanned like any file; the
library is listed once as a library component (purl from the manifest's name and version,
property `vulture:vendored_path=<dir>`), and the app's calls whose row names that library as
provider link to it. The outermost vendored directory wins. The scan root's own manifest never
makes the repository vendored. A sub-project whose manifest only depends on a catalog library
is the app's own code, not a copy ([V]: "names" read as the manifest's own name). Without a
manifest a copy cannot be told apart (documented limit): the same tree without the manifest is
the twin that every vendored test compares with.

[V] also pinned, not stated by D33: a manifest without `version` gives a purl without one; the
copy's library sits in `Inventory.libraries` beside the lock-file libraries; the manifest that
marks the copy is not in the twin, so its own note and bucket are not compared; in `vulture
check` it may count as scanned or skipped, never as not scanned.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cbom_agent.core import detect
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from cbom_agent.core.vendored import is_manifest
from shared.sbom.component import purl
from shared.tools.file_scanner import clear_caches, tree_files

VENDORED_PATH = "vulture:vendored_path"
SODIUM = "paragonie/sodium_compat"

# --------------------------------------------------------------------------- helpers


def _root(neutral_dir: Path, name: str = "repo") -> Path:
    root = neutral_dir.resolve() / name
    root.mkdir()
    return root


def _write(root: Path, files: Mapping[str, str | bytes]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def _show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def _at(inv: Any, rel: str, line: int) -> list[Any]:
    return [i for i in inv.items if i.path == rel and i.line == line]


def _inside(path: str, folder: str) -> bool:
    return path.startswith(folder.rstrip("/") + "/")


def _item_paths(inv: Any) -> set[str]:
    return {i.path for i in inv.items}


def _line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def _libraries(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "library"]


def _props(component: dict) -> dict[str, Any]:
    return {p.get("name"): p.get("value") for p in component.get("properties", []) or []}


def _vendored_paths(doc: dict) -> set[str]:
    return {str(_props(c)[VENDORED_PATH]).rstrip("/") for c in _libraries(doc)
            if VENDORED_PATH in _props(c)}


def _with_purl(doc: dict, wanted: str) -> list[dict]:
    return [c for c in _libraries(doc) if c.get("purl") == wanted]


def _provides(doc: dict, ref: str) -> set[str]:
    return {p for d in doc.get("dependencies", []) if d.get("ref") == ref
            for p in d.get("provides", [])}


def _inside_folder(inv: Any, out: Any, folder: str) -> tuple[set, set, set]:
    """The items, notes and findings of the files inside `folder` (manifests left out)."""
    items = {(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items
             if _inside(i.path, folder)}
    notes = {(n.path, n.reason) for n in inv.not_scanned
             if _inside(n.path, folder) and not is_manifest(Path(n.path))}
    findings = {(f["file_path"], f.get("line_start"), f["title"]) for f in out.findings
                if _inside(f["file_path"], folder)}
    return items, notes, findings


def _assert_read_like_twin(scanned: tuple[Any, Any], twin: tuple[Any, Any], folder: str) -> None:
    """Every file inside `folder` is read: the same items, notes and findings as the twin
    (the same tree without the manifest), and the twin has items there."""
    expected = _inside_folder(*twin, folder)
    assert expected[0], ("control: the twin has items in the folder", _show(twin[0]))
    assert _inside_folder(*scanned, folder) == expected, _show(scanned[0])


# --------------------------------------------------------------------------- key material


@pytest.fixture(scope="module")
def material() -> dict[str, bytes]:
    """An RSA private key (PEM) and a self-signed CA certificate (PEM), made at test time."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.example.invalid")])
    start = datetime(2026, 1, 1, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(7)
        .not_valid_before(start).not_valid_after(start + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return {"key": private, "cert": cert.public_bytes(serialization.Encoding.PEM)}


# --------------------------------------------------------------------------- (a) shipped rows

# Synthetic, the shape of sodium_compat's lib/php72compat.php (written for this test).
POLYFILL = """\
<?php
if (!is_callable('sodium_crypto_box')) {
    /**
     * @see ParagonIE_Sodium_Compat::crypto_box()
     */
    function sodium_crypto_box($message, $nonce, $keypair)
    {
        return ParagonIE_Sodium_Compat::crypto_box($message, $nonce, $keypair);
    }
}
if (!is_callable('sodium_crypto_sign_detached')) {
    function sodium_crypto_sign_detached($message, $secretKey)
    {
        return ParagonIE_Sodium_Compat::crypto_sign_detached($message, $secretKey);
    }
}
"""


def test_php_polyfill_definition_lines_are_not_uses(neutral_dir: Path) -> None:
    """No manifest here, so the file is scanned: the forwarders are calls and count."""
    root = _root(neutral_dir)
    rel = "site/includes/compat/php72compat.php"
    _write(root, {rel: POLYFILL})
    inv, _ = _scan(root)
    for needle in ("function sodium_crypto_box(", "function sodium_crypto_sign_detached("):
        assert not _at(inv, rel, _line_of(POLYFILL, needle)), _show(inv)
    box = _at(inv, rel, _line_of(POLYFILL, "return ParagonIE_Sodium_Compat::crypto_box("))
    sign = _at(inv, rel, _line_of(POLYFILL, "::crypto_sign_detached("))
    assert {i.family for i in box} == {"x25519"}, _show(inv)
    assert {i.family for i in sign} == {"eddsa"}, _show(inv)


METHODS = """\
<?php
class Sodium_Shim
{
    public static function sodium_crypto_box_seal($message, $publicKey)
    {
        return sodium_crypto_box_seal($message, $publicKey);
    }

    private function md5($data)
    {
        return md5($data);
    }

    protected static function sha1($data)
    {
        return sha1($data);
    }
}
"""


def test_php_method_definition_lines_are_not_uses(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "src/Shim.php"
    _write(root, {rel: METHODS})
    inv, _ = _scan(root)
    for needle in ("function sodium_crypto_box_seal(", "function md5(", "function sha1("):
        assert not _at(inv, rel, _line_of(METHODS, needle)), (needle, _show(inv))
    for needle, family in (("return sodium_crypto_box_seal(", "x25519"), ("return md5(", "md5"),
                           ("return sha1(", "sha-1")):
        found = {i.family for i in _at(inv, rel, _line_of(METHODS, needle))}
        assert found == {family}, (needle, _show(inv))


PY_DEFS = """\
class Signer:
    def sign(self, msg, pad=padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)):
        return self._key.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())

    async def verify(self, sig, msg, pad=padding.PKCS1v15()):
        self._pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())


def HKDF(length, salt):
    return hkdf.HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=None)
"""


def test_python_definition_lines_are_not_uses(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    rel = "app/signer.py"
    _write(root, {rel: PY_DEFS})
    inv, _ = _scan(root)
    for needle in ("def sign(", "async def verify(", "def HKDF("):
        assert not _at(inv, rel, _line_of(PY_DEFS, needle)), (needle, _show(inv))
    for needle, family in (("self._key.sign(", "rsa"), ("self._pub.verify(", "rsa"),
                           ("hkdf.HKDF(", "hkdf")):
        found = {i.family for i in _at(inv, rel, _line_of(PY_DEFS, needle))}
        assert found == {family}, (needle, _show(inv))


# --------------------------------------------------------------------------- (a) any language

SYNTHETIC_LANGUAGES = ("php", "javascript", "typescript", "python", "go", "rust")
SYNTHETIC_ROW = {
    "id": "t-round3-makesig", "kind": "algorithm", "family": "rsa", "primitive": "signature",
    "function": "signature", "languages": list(SYNTHETIC_LANGUAGES), "anchors": ["MakeSig("],
    "regex": r"MakeSig\(", "ignore_case": False, "captures": {},
}


@pytest.fixture
def synthetic_row(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every language's rows plus one synthetic row matching `MakeSig(`: the definition rule
    must hold for any row, so it cannot live in the shipped table."""
    real = detect.rows_by_language()
    row = detect._row(SYNTHETIC_ROW)
    index = {lang: real.get(lang, ()) + ((row,) if lang in SYNTHETIC_LANGUAGES else ())
             for lang in set(real) | set(SYNTHETIC_LANGUAGES)}
    monkeypatch.setattr(detect, "rows_by_language", lambda: index)
    yield


# (language, file, definition line, call line)
DEFINITIONS = [
    ("php", "src/sig.php", "function MakeSig($m) {", "$s = MakeSig($m);"),
    ("php", "src/sig.php", "public static function MakeSig($m) {", "return self::MakeSig($m);"),
    ("php", "src/sig.php", "private function MakeSig($m)", "$s = $this->MakeSig($m);"),
    ("javascript", "web/sig.js", "function MakeSig(m) {", "const s = MakeSig(m);"),
    ("javascript", "web/sig.js", "export function MakeSig(m) {", "const s = MakeSig(m);"),
    ("javascript", "web/sig.js", "async function MakeSig(m) {", "const s = await MakeSig(m);"),
    ("typescript", "web/sig.ts", "export async function MakeSig(m: Buffer): Promise<Buffer> {",
     "const s = await MakeSig(m);"),
    ("python", "app/sig.py", "def MakeSig(m):", "s = MakeSig(m)"),
    ("python", "app/sig.py", "    def MakeSig(self, m):", "s = self.MakeSig(m)"),
    ("python", "app/sig.py", "async def MakeSig(m):", "s = await MakeSig(m)"),
    ("go", "cmd/sig.go", "func MakeSig(m []byte) []byte {", "s := MakeSig(m)"),
    ("go", "cmd/sig.go", "func (k *Key) MakeSig(m []byte) []byte {", "s := k.MakeSig(m)"),
    ("go", "cmd/sig.go", "func (k Key) MakeSig(m []byte) []byte {", "s := k.MakeSig(m)"),
    ("rust", "src/sig.rs", "fn MakeSig(m: &[u8]) -> Vec<u8> {", "let s = MakeSig(&m);"),
    ("rust", "src/sig.rs", "pub fn MakeSig(m: &[u8]) -> Vec<u8> {", "let s = MakeSig(&m);"),
]
DEFINITION_IDS = ["php-function", "php-public-static", "php-private", "js-function",
                  "js-export", "js-async", "ts-export-async", "py-def", "py-method",
                  "py-async-def", "go-func", "go-pointer-receiver", "go-value-receiver",
                  "rust-fn", "rust-pub-fn"]


@pytest.mark.usefixtures("synthetic_row")
@pytest.mark.parametrize(("language", "rel", "definition", "call"), DEFINITIONS,
                         ids=DEFINITION_IDS)
def test_a_defined_name_is_never_a_use_in_any_language(
    neutral_dir: Path, language: str, rel: str, definition: str, call: str,
) -> None:
    root = _root(neutral_dir)
    _write(root, {rel: f"{definition}\n{call}\n"})
    assert detect.language_of(rel) == language
    inv, _ = _scan(root)
    assert _at(inv, rel, 2), ("control: the call is a use", _show(inv))
    assert not _at(inv, rel, 1), ("a definition is not a use", _show(inv))


# A use inside a one-line body, or inside an anonymous function, still counts.
BODIES = [
    ("cmd/sig.go", "func wrap(m []byte) []byte { return MakeSig(m) }"),
    ("cmd/sig.go", "go func() { done <- MakeSig(m) }()"),
    ("web/sig.js", "function wrap(m) { return MakeSig(m); }"),
    ("web/sig.js", "items.map(function (m) { return MakeSig(m); });"),
    ("src/sig.php", "function wrap($m) { return MakeSig($m); }"),
    ("src/sig.php", "$f = function ($m) { return MakeSig($m); };"),
    ("app/sig.py", "def wrap(m): return MakeSig(m)"),
    ("app/sig.py", "f = lambda m: MakeSig(m)"),
    ("src/sig.rs", "fn wrap(m: &[u8]) -> Vec<u8> { MakeSig(m) }"),
]


@pytest.mark.usefixtures("synthetic_row")
@pytest.mark.parametrize(("rel", "line"), BODIES,
                         ids=["go-one-line", "go-anonymous", "js-one-line", "js-anonymous",
                              "php-one-line", "php-closure", "py-one-line", "py-lambda",
                              "rust-one-line"])
def test_a_call_inside_a_body_is_still_a_use(neutral_dir: Path, rel: str, line: str) -> None:
    """Guard: only the name being defined is dropped, never the line."""
    root = _root(neutral_dir)
    _write(root, {rel: line + "\n"})
    inv, _ = _scan(root)
    assert _at(inv, rel, 1), _show(inv)


# --------------------------------------------------------------------------- (b) the WordPress shape

ADMIN = """\
<?php
function check_update_signature( $sig, $msg, $pk ) {
\tif ( function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
\t\treturn sodium_crypto_sign_verify_detached( $sig, $msg, $pk );
\t}
\treturn ParagonIE_Sodium_Compat::crypto_sign_verify_detached( $sig, $msg, $pk );
}
$legacy = md5( $x );
"""
SODIUM_DIR = "site/sodium_compat"
SODIUM_JSON = json.dumps({"name": SODIUM, "description": "Pure PHP implementation of libsodium",
                          "version": "1.21.1", "license": "ISC"})
SODIUM_PURL = purl("composer", SODIUM, "1.21.1")
LONG_LINE = "$table = [" + ", ".join(f"'{n:04d}'" for n in range(70)) + "];"


def _sodium_tree(material: Mapping[str, bytes]) -> dict[str, str | bytes]:
    """A vendored copy without its manifest (the twin), plus the app around it."""
    return {
        # sorts before composer.json: a GREEN that reads the manifest late still skips it
        f"{SODIUM_DIR}/a_first.php": "<?php\n$c = sodium_crypto_box_seal($m, $pk);\n"
                                     "$h = md5($x);\n",
        f"{SODIUM_DIR}/lib/php72compat.php": POLYFILL,
        f"{SODIUM_DIR}/src/Core/Ed25519.php": (
            "<?php\nclass ParagonIE_Sodium_Core_Ed25519\n{\n"
            "    public static function verify($sig, $msg, $pk)\n    {\n"
            "        $ok = sodium_crypto_sign_verify_detached($sig, $msg, $pk);\n"
            "        return ParagonIE_Sodium_Compat::crypto_sign_verify_detached($sig, $msg, $pk);\n"
            "    }\n}\n"),
        f"{SODIUM_DIR}/src/Core/Table.php": f"<?php\n{LONG_LINE}\n$h = sha1($x);\n",
        f"{SODIUM_DIR}/certs/ca.pem": material["cert"],
        f"{SODIUM_DIR}/keys/signing.pem": material["key"],
        f"{SODIUM_DIR}/conf/nginx.conf": "server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n",
        # a sibling whose name only starts like the vendored directory is not inside it
        "site/sodium_compat_extra/app.php": "<?php\n$ct = sodium_crypto_box_seal($m, $pk);\n",
        "site/admin/verify.php": ADMIN,
    }


VENDORED_KINDS = {
    f"{SODIUM_DIR}/a_first.php", f"{SODIUM_DIR}/lib/php72compat.php",
    f"{SODIUM_DIR}/src/Core/Ed25519.php", f"{SODIUM_DIR}/src/Core/Table.php",
    f"{SODIUM_DIR}/certs/ca.pem", f"{SODIUM_DIR}/keys/signing.pem",
    f"{SODIUM_DIR}/conf/nginx.conf",
}


def _sodium(neutral_dir: Path, material: Mapping[str, bytes], *, manifest: str | None,
            name: str = "repo") -> Path:
    files = _sodium_tree(material)
    if manifest is not None:
        files[f"{SODIUM_DIR}/composer.json"] = manifest
    return _write(_root(neutral_dir, name), files)


def test_twin_without_a_manifest_is_scanned(neutral_dir: Path, material: dict) -> None:
    """Guard (passes today): every kind of material in the copy is found when nothing says
    it is vendored, so the vendored tests below cannot pass by finding nothing."""
    inv, out = _scan(_sodium(neutral_dir, material, manifest=None))
    assert VENDORED_KINDS - {f"{SODIUM_DIR}/src/Core/Table.php"} <= _item_paths(inv), _show(inv)
    assert f"{SODIUM_DIR}/src/Core/Table.php" in {n.path for n in inv.not_scanned}
    assert any(_inside(f["file_path"], SODIUM_DIR) for f in out.findings)
    assert _vendored_paths(out.document) == set()


def test_vendored_copy_is_read_and_listed(neutral_dir: Path, material: dict) -> None:
    """Owner, 2026-12-11: the copy's files are read like the app's own; the library is listed."""
    twin = _scan(_sodium(neutral_dir, material, manifest=None, name="twin"))
    inv, out = _scan(_sodium(neutral_dir, material, manifest=SODIUM_JSON))
    _assert_read_like_twin((inv, out), twin, SODIUM_DIR)
    assert _vendored_paths(out.document) == {SODIUM_DIR}
    # Live controls: the app and the look-alike sibling are still inventoried.
    assert "site/admin/verify.php" in _item_paths(inv), _show(inv)
    assert "site/sodium_compat_extra/app.php" in _item_paths(inv), _show(inv)


def test_vendored_library_is_listed_once_with_version_and_path(
    neutral_dir: Path, material: dict,
) -> None:
    inv, out = _scan(_sodium(neutral_dir, material, manifest=SODIUM_JSON))
    assert [lib.purl for lib in inv.libraries].count(SODIUM_PURL) == 1, inv.libraries
    found = _with_purl(out.document, SODIUM_PURL)
    assert len(found) == 1, [c.get("purl") for c in _libraries(out.document)]
    assert found[0].get("version") == "1.21.1"
    assert _props(found[0]).get(VENDORED_PATH, "").rstrip("/") == SODIUM_DIR
    assert _vendored_paths(out.document) == {SODIUM_DIR}


def test_app_call_links_to_the_vendored_library(neutral_dir: Path, material: dict) -> None:
    inv, out = _scan(_sodium(neutral_dir, material, manifest=SODIUM_JSON))
    rel = "site/admin/verify.php"
    compat = [i for i in _at(inv, rel, _line_of(ADMIN, "ParagonIE_Sodium_Compat::"))
              if i.family == "eddsa"]
    builtin = [i for i in _at(inv, rel, _line_of(ADMIN, "return sodium_crypto_sign_verify"))
               if i.family == "eddsa"]
    assert compat and {i.library for i in compat} == {SODIUM_PURL}, _show(inv)
    assert builtin and {i.library for i in builtin} == {None}, _show(inv)  # stdlib never links
    eddsa = [c["bom-ref"] for c in out.document["components"]
             if c.get("type") == "cryptographic-asset" and c["bom-ref"].startswith("crypto/eddsa/")]
    assert eddsa and set(eddsa) & _provides(out.document, SODIUM_PURL), out.document["dependencies"]


def test_vendored_manifest_without_a_version(neutral_dir: Path, material: dict) -> None:
    """`version` is optional in composer.json: [V] the purl then has none."""
    manifest = json.dumps({"name": SODIUM, "license": "ISC"})
    twin = _scan(_sodium(neutral_dir, material, manifest=None, name="twin"))
    inv, out = _scan(_sodium(neutral_dir, material, manifest=manifest))
    _assert_read_like_twin((inv, out), twin, SODIUM_DIR)
    found = _with_purl(out.document, purl("composer", SODIUM, None))
    assert len(found) == 1, [c.get("purl") for c in _libraries(out.document)]
    assert _props(found[0]).get(VENDORED_PATH, "").rstrip("/") == SODIUM_DIR
    assert "site/admin/verify.php" in _item_paths(inv)


# --------------------------------------------------------------------------- (b) every manifest kind

# (id, folder, manifest file, manifest text, inner file, inner code, purl, app file, app code)
ECOSYSTEMS = [
    ("npm", "web/static/forge", "package.json",
     json.dumps({"name": "node-forge", "version": "1.3.1", "main": "lib/index.js"}),
     "lib/rsa.js", "const kp = forge.pki.rsa.generateKeyPair(1024);\n",
     purl("npm", "node-forge", "1.3.1"),
     "web/app.js", "const kp = forge.pki.rsa.generateKeyPair(3072);\n"),
    ("pyproject-project", "py/ext/cryptography", "pyproject.toml",
     '[project]\nname = "cryptography"\nversion = "42.0.5"\n',
     "src/cryptography/keys.py",
     "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
     purl("pypi", "cryptography", "42.0.5"),
     "py/app/main.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"),
    ("pyproject-poetry", "py/ext/nacl", "pyproject.toml",
     '[tool.poetry]\nname = "pynacl"\nversion = "1.5.0"\ndescription = "bindings"\n',
     "src/nacl/hash.py", "d = hashlib.sha512(data).digest()\n",
     purl("pypi", "pynacl", "1.5.0"), None, None),
    ("cargo", "rs/ring", "Cargo.toml",
     '[package]\nname = "ring"\nversion = "0.17.8"\nedition = "2021"\n',
     "src/agreement.rs", "let alg = &agreement::X25519;\n",
     purl("cargo", "ring", "0.17.8"),
     "src/main.rs", "let alg = &agreement::X25519;\n"),
    ("go-mod", "ext/circl", "go.mod", "module github.com/cloudflare/circl\n\ngo 1.21\n",
     "sign/ed.go", "package sign\n\nfunc S() { sig := ed25519.Sign(priv, msg) }\n",
     purl("golang", "github.com/cloudflare/circl", None), None, None),
    ("composer-prefix", "lib-ext/constant_time", "composer.json",
     json.dumps({"name": "paragonie/constant_time_encoding", "version": "2.7.0"}),
     "src/Encoding.php", "<?php\n$h = sha1($x);\n",
     purl("composer", "paragonie/constant_time_encoding", "2.7.0"), None, None),
]


def _eco_files(case: tuple, *, manifest: bool) -> dict[str, str]:
    _, folder, mfile, mtext, inner, code, _, app, app_code = case
    files = {f"{folder}/{inner}": code, "ctl/control.php": "<?php\n$h = md5($x);\n"}
    if manifest:
        files[f"{folder}/{mfile}"] = mtext
    if app:
        files[app] = app_code
    return files


@pytest.mark.parametrize("case", ECOSYSTEMS, ids=[c[0] for c in ECOSYSTEMS])
def test_each_manifest_kind_marks_its_directory_vendored(neutral_dir: Path, case: tuple) -> None:
    folder, inner, wanted = case[1], case[4], case[6]
    twin = _scan(_write(_root(neutral_dir, "twin"), _eco_files(case, manifest=False)))
    assert f"{folder}/{inner}" in _item_paths(twin[0]), ("control", _show(twin[0]))
    inv, out = _scan(_write(_root(neutral_dir, "repo"), _eco_files(case, manifest=True)))
    _assert_read_like_twin((inv, out), twin, folder)
    assert "ctl/control.php" in _item_paths(inv), _show(inv)
    found = _with_purl(out.document, wanted)
    assert len(found) == 1, [c.get("purl") for c in _libraries(out.document)]
    assert _props(found[0]).get(VENDORED_PATH, "").rstrip("/") == folder


@pytest.mark.parametrize("case", [c for c in ECOSYSTEMS if c[7]],
                         ids=[c[0] for c in ECOSYSTEMS if c[7]])
def test_app_call_of_the_providers_row_links_to_the_vendored_copy(
    neutral_dir: Path, case: tuple,
) -> None:
    app, wanted = case[7], case[6]
    twin_inv, _ = _scan(_write(_root(neutral_dir, "twin"), _eco_files(case, manifest=False)))
    assert [i for i in twin_inv.items if i.path == app], _show(twin_inv)
    assert {i.library for i in twin_inv.items if i.path == app} == {None}  # nothing to link to
    inv, _ = _scan(_write(_root(neutral_dir, "repo"), _eco_files(case, manifest=True)))
    linked = {i.library for i in inv.items if i.path == app}
    assert linked == {wanted}, _show(inv)


# --------------------------------------------------------------------------- (b) not vendored

INNER = "pkg/inner/src/Crypt.php"
INNER_CODE = "<?php\n$ct = sodium_crypto_box_seal($m, $pk);\n"

# (id, manifest file, manifest text)
NOT_VENDORED = [
    ("not-crypto", "composer.json", json.dumps({"name": "monolog/monolog", "version": "3.5.0"})),
    ("npm-name-in-composer", "composer.json", json.dumps({"name": "node-forge", "version": "1.3.1"})),
    ("pypi-name-in-package-json", "package.json",
     json.dumps({"name": "cryptography", "version": "42.0.5"})),
    ("no-name", "composer.json", json.dumps({"description": "no name", "version": "1.0.0"})),
    ("not-json", "composer.json", "{ this is not json\n"),
    # A sub-project that DEPENDS on a catalog library is the app's own code, not a copy of it.
    ("app-depends-npm", "package.json", json.dumps(
        {"name": "admin-ui", "version": "0.1.0", "dependencies": {"node-forge": "^1.3.1"}})),
    ("app-requires-composer", "composer.json", json.dumps(
        {"name": "acme/site", "require": {"paragonie/sodium_compat": "^1.21"}})),
    ("app-depends-pypi", "pyproject.toml",
     '[project]\nname = "acme-tools"\nversion = "0.1.0"\ndependencies = ["cryptography>=42"]\n'),
    ("app-depends-cargo", "Cargo.toml",
     '[package]\nname = "acme-cli"\nversion = "0.1.0"\n\n[dependencies]\nring = "0.17"\n'),
    ("app-requires-golang", "go.mod",
     "module example.com/acme/tool\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.21.0\n"),
]


@pytest.mark.parametrize(("manifest", "text"), [c[1:] for c in NOT_VENDORED],
                         ids=[c[0] for c in NOT_VENDORED])
def test_a_manifest_that_is_no_catalog_library_vendors_nothing(
    neutral_dir: Path, manifest: str, text: str,
) -> None:
    root = _write(_root(neutral_dir), {f"pkg/inner/{manifest}": text, INNER: INNER_CODE})
    inv, out = _scan(root)
    assert INNER in _item_paths(inv), _show(inv)
    assert _vendored_paths(out.document) == set()


ROOT_MANIFESTS = [
    ("composer", "composer.json", json.dumps({"name": SODIUM, "version": "1.21.1"}),
     "lib/php72compat.php", POLYFILL, "return ParagonIE_Sodium_Compat::crypto_box(",
     "function sodium_crypto_box("),
    ("npm", "package.json", json.dumps({"name": "node-forge", "version": "1.3.1"}),
     "lib/rsa.js",
     "function generate(bits) {\n  return forge.pki.rsa.generateKeyPair(bits || 2048);\n}\n",
     "forge.pki.rsa.generateKeyPair(", None),
]


@pytest.mark.parametrize(("manifest", "text", "rel", "code", "use", "definition"),
                         [c[1:] for c in ROOT_MANIFESTS], ids=[c[0] for c in ROOT_MANIFESTS])
def test_the_scan_roots_own_manifest_never_vendors_the_repository(
    neutral_dir: Path, manifest: str, text: str, rel: str, code: str, use: str,
    definition: str | None,
) -> None:
    """Scanning the library's own repository: its calls are uses (its definitions are not)."""
    root = _write(_root(neutral_dir), {manifest: text, rel: code})
    inv, out = _scan(root)
    assert _at(inv, rel, _line_of(code, use)), _show(inv)
    if definition:
        assert not _at(inv, rel, _line_of(code, definition)), _show(inv)
    assert _vendored_paths(out.document) == set()


def test_the_outermost_vendored_directory_wins(neutral_dir: Path) -> None:
    outer, inner = "ext/phpseclib", "ext/phpseclib/deps/sodium_compat"
    files = {
        f"{outer}/composer.json": json.dumps({"name": "phpseclib/phpseclib", "version": "3.0.37"}),
        f"{outer}/phpseclib/Crypt/RSA.php": "<?php\n$h = sha1($x);\n",
        f"{inner}/composer.json": SODIUM_JSON,
        f"{inner}/src/Compat.php": INNER_CODE,
        "app/index.php": "<?php\n$h = md5($x);\n",
    }
    inv, out = _scan(_write(_root(neutral_dir), files))
    assert _item_paths(inv) == {f"{outer}/phpseclib/Crypt/RSA.php", f"{inner}/src/Compat.php",
                                "app/index.php"}, _show(inv)  # both copies are read
    assert _vendored_paths(out.document) == {outer}
    assert len(_with_purl(out.document, purl("composer", "phpseclib/phpseclib", "3.0.37"))) == 1


# --------------------------------------------------------------------------- (b) `vulture check`


def _check_report(root: Path, capsys: pytest.CaptureFixture[str]) -> dict:
    from shared.offline.check import main

    clear_caches()
    capsys.readouterr()
    try:
        main(["--types", "cbom", "--root", str(root)])
    except SystemExit:
        pass
    return json.loads(capsys.readouterr().out)


def test_vendored_files_count_as_scanned_in_check(
    neutral_dir: Path, material: dict, capsys: pytest.CaptureFixture[str],
) -> None:
    """Owner, 2026-12-11: the copy's files sit in the same buckets as in the twin (scanned, or
    not_scanned for the long line) and give the same findings. [V] The manifest's own bucket
    (scanned or skipped) is not pinned; it is never listed in not_scanned."""
    twin = _check_report(_sodium(neutral_dir, material, manifest=None, name="twin"), capsys)
    vendored = _check_report(_sodium(neutral_dir, material, manifest=SODIUM_JSON), capsys)
    listed = {e["path"] for e in twin["not_scanned"]}
    long_file = f"{SODIUM_DIR}/src/Core/Table.php"
    assert long_file in listed, twin["not_scanned"]
    assert VENDORED_KINDS - {long_file} <= set(twin["scanned"]), twin["scanned"]

    manifest = f"{SODIUM_DIR}/composer.json"
    code = {p for p in vendored["scanned"] if _inside(p, SODIUM_DIR)} - {manifest}
    assert code == {p for p in twin["scanned"] if _inside(p, SODIUM_DIR)}, vendored["scanned"]
    assert [e for e in vendored["not_scanned"] if _inside(e["path"], SODIUM_DIR)] == [
        e for e in twin["not_scanned"] if _inside(e["path"], SODIUM_DIR)], vendored["not_scanned"]
    assert vendored["files_skipped"] - twin["files_skipped"] in (0, 1)  # the manifest at most
    assert "site/admin/verify.php" in vendored["scanned"]
    assert _check_findings(vendored) == _check_findings(twin) != set()


def _check_findings(report: dict) -> set[tuple[Any, Any, Any]]:
    return {(f["file_path"], f.get("line_start"), f["title"]) for f in report["findings"]
            if _inside(f["file_path"], SODIUM_DIR)}
