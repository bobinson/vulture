"""0110 round 3 coverage: the branches the round 3 RED files do not reach.

The definition and string spans of the line pass (D33 a, c), the vendored-copy finder (D33 b),
the key file references and the use inference (D34), and the places a use is recorded at.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core import detect, infer, keys, vendored
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble, assess_all
from cbom_agent.core.cyclonedx import FUNCTION_SOURCE, _Places, _source_properties
from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

KE, SIG = "key_establishment", "signature"

# --------------------------------------------------------------------------- helpers


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path, config: CbomConfig | None = None) -> tuple[Any, Any]:
    clear_caches()
    config = config or CbomConfig()
    inv = analyze(sorted(tree_files(str(root))), root, config)
    return inv, assemble(inv, load_policy(), scope="full", status="complete", config=config)


def _key(path: str = "k/a.go", line: int = 1, *, use_seen: bool = False,
         function: str = KE, primitive: str = "pke", kind: str = "code") -> CryptoItem:
    return CryptoItem("rsa", "2048", primitive, function, kind, path, line, use_seen=use_seen)


# --------------------------------------------------------------------------- D33 a / c spans


@pytest.mark.parametrize(("line", "spans"), [
    ("def sign(self, pad=padding.PSS(", [(0, 31)]),         # the list never closes here
    ("function f<T>", [(0, 10)]),                           # no `(` after the name
    ("fun sign(data: ByteArray) = s.sign()", [(0, 25)]),    # Kotlin
    ("go func() { MakeSig(m) }()", []),                     # anonymous: no name
    ("let s = MakeSig(m)", []),
])
def test_definition_spans(line: str, spans: list[tuple[int, int]]) -> None:
    assert list(detect.definition_spans(line)) == spans


@pytest.mark.parametrize(("line", "quotes", "spans"), [
    ("a('x') + b(\"y\")", "'\"", [(3, 4), (12, 13)]),
    ("a('it\\'s', x)", "'\"", [(3, 8)]),                    # an escaped quote is text
    ("a('it\\\\', x)", "'\"", [(3, 7)]),                    # an escaped backslash is not
    ("a(\"don't\") + 'b'", "'\"", [(3, 8), (14, 15)]),      # the other quote is text
    ("a('open", "'\"", [(3, 7)]),                           # runs to the line's end
    ("r := 'x'", "\"`", []),                                # Go: a rune is no string
])
def test_string_spans(line: str, quotes: str, spans: list[tuple[int, int]]) -> None:
    assert list(detect.string_spans(line, quotes)) == spans


def test_a_line_without_hits_computes_no_span() -> None:
    assert detect._uses([], "def f(", "'\"") == []


def test_unknown_language_has_no_string_rule() -> None:
    assert detect.QUOTES.get("config", "") == ""
    text = "ssl_protocols 'TLSv1';\n"
    assert detect.scan_text(text, "config").hits  # control: the setting is read


@pytest.mark.parametrize(("language", "line", "family"), [
    ("python", 'key = f"user:{hashlib.md5(email).hexdigest()}"', "md5"),
    ("ruby", 'key = "user:#{Digest::SHA1.hexdigest(email)}"', "sha1"),
])
def test_a_call_in_an_interpolation_is_a_use(language: str, line: str, family: str) -> None:
    (hit,) = detect.scan_text(line + "\n", language).hits
    assert hit.row.family_for(hit.match) in {family, family.replace("sha1", "sha-1")}


@pytest.mark.parametrize(("language", "line"), [
    ("python", 'doc = "{see} hashlib.md5(x) here"'),     # the `{` is closed: text again
    ("python", 'doc = "uses hashlib.md5(x)"'),
])
def test_a_call_in_the_text_of_a_string_is_no_use(language: str, line: str) -> None:
    assert detect.scan_text(line + "\n", language).hits == []


# --------------------------------------------------------------------------- D34 key paths


def test_a_text_that_names_no_key_file_collects_no_path() -> None:
    text = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nf = 'a.txt'\n"
    assert detect.scan_text(text, "python").paths == []
    named = text + "p = open('keys/a.PEM')\n"
    assert detect.scan_text(named, "python").paths == [("keys/a.PEM", 3)]


def test_named_keys_by_path_and_by_whole_segments() -> None:
    literals = [("./keys/a.pem", "x.py", 3), ("keys/a.pem", "y.go", 2), ("a.pem", "z.js", 1),
                ("eys/a.pem", "w.js", 1), ("b.pub", "v.js", 4)]
    found = keys.named_keys(literals, ["cfg/keys/a.pem", "b.pub"])
    assert found == {"cfg/keys/a.pem": (("x.py", 3), ("y.go", 2)), "b.pub": (("v.js", 4),)}
    assert keys.named_keys(literals, ["keys/a.pem"]) == {
        "keys/a.pem": (("x.py", 3), ("y.go", 2))}


# --------------------------------------------------------------------------- D34 inference


def test_infer_with_nothing_and_without_refs() -> None:
    assert list(infer.infer([])) == []
    (item, how), = infer.infer([_key()])
    assert item == _key() and how == infer.Inferred()


@pytest.mark.parametrize("primitive", ["pke", "kem"])
def test_evidence_that_gives_the_use_the_key_has_is_not_recorded(primitive: str) -> None:
    """Only a change of function is recorded, whatever primitive the evidence names."""
    use = _key(line=2, use_seen=True, primitive=primitive)
    out = dict(infer.infer([_key(), use]))
    assert out[_key()] == infer.Inferred()


def test_the_first_place_of_one_use_is_the_evidence_whatever_the_order() -> None:
    late = _key(line=9, use_seen=True, function=SIG, primitive="signature")
    early = _key(line=5, use_seen=True, function=SIG, primitive="signature")
    for items in ([_key(), late, early], [early, late, _key()]):
        found = {i.line: how for i, how in infer.infer(items)}
        assert found[1].use == infer.Inference(infer.FILE, ("k/a.go", 5))


def test_unknown_family_and_key_material_are_never_evidence() -> None:
    unknown = CryptoItem("unknown", None, "signature", SIG, "code", "k/a.go", 3)
    material = _key(line=4, kind="key", function=SIG, primitive="signature", use_seen=True)
    out = list(infer.infer([_key(), unknown, material]))
    assert [how for _, how in out] == [infer.Inferred()] * 3


def test_assess_all_records_the_use_and_its_place() -> None:
    sign = _key(line=3, use_seen=True, function=SIG, primitive="signature")
    entries = assess_all([_key(), sign], load_policy())
    assert entries[0].assessment.function == SIG
    assert entries[0].use == infer.Inference(infer.FILE, ("k/a.go", 3))
    assert entries[0].inferred is None and entries[1].use is None


def test_a_place_seen_on_its_line_is_never_marked_inferred_for_its_use() -> None:
    sign = _key(line=3, use_seen=True, function=SIG, primitive="signature")
    entries = assess_all([_key(), sign, _key(line=1, use_seen=True, function=SIG,
                                             primitive="signature")], load_policy())
    places = _Places()
    for entry in entries:
        places.add(entry)
    assert places.function == {("k/a.go", 1): None, ("k/a.go", 3): None}
    assert _source_properties(FUNCTION_SOURCE, places.function) == []


# --------------------------------------------------------------------------- D33 b vendored


@pytest.mark.parametrize(("name", "text", "identity"), [
    ("go.mod", "// no module line\ngo 1.22\n", (None, None)),
    ("go.mod", 'module "github.com/cloudflare/circl"\n', ("github.com/cloudflare/circl", None)),
    ("pyproject.toml", '[tool.poetry]\nname = "pynacl"\nversion = "1.5.0"\n', ("pynacl", "1.5.0")),
    ("pyproject.toml", '[project]\nversion = "1"\n', (None, None)),
    ("Cargo.toml", "[package\n", (None, None)),                 # not TOML
    ("package.json", "[1, 2]", (None, None)),                   # not an object
    ("package.json", '{"a":' * 100000 + "1" + "}" * 100000, (None, None)),  # too deep
])
def test_manifest_identity(neutral_dir: Path, name: str, text: str,
                           identity: tuple[Any, Any]) -> None:
    path = neutral_dir / name
    path.write_text(text, encoding="utf-8")
    assert vendored._identity(path, vendored.MANIFESTS[name][1]) == identity


def test_a_manifest_that_cannot_be_read_vendors_nothing(neutral_dir: Path) -> None:
    path = neutral_dir / "ext" / "composer.json"
    path.parent.mkdir()
    path.write_bytes(b"\xff\xfe{")
    assert vendored.find([(path, "ext/composer.json")]) == vendored.NONE


def test_a_version_that_is_no_text_gives_a_purl_without_one(neutral_dir: Path) -> None:
    path = neutral_dir / "ext" / "package.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"name": "node-forge", "version": [1]}), encoding="utf-8")
    (library,) = vendored.find([(path, "ext/package.json")]).libraries.values()
    assert (library.purl, library.version, library.vendored) == ("pkg:npm/node-forge", None, "ext")


@pytest.mark.parametrize("raw", [None, 7, "", "   "])
def test_a_name_that_is_no_text_names_nothing(raw: object) -> None:
    assert vendored._name("npm", raw) is None


def test_ancestors_and_covers() -> None:
    assert list(vendored.ancestors("a/b/c.php")) == ["a", "a/b"]
    assert list(vendored.ancestors("c.php")) == []
    assert not vendored.NONE.covers("a/b/c.php")


def test_two_manifests_in_one_directory_the_first_by_name_decides(neutral_dir: Path) -> None:
    root = _write(neutral_dir.resolve() / "repo", {
        "ext/composer.json": json.dumps({"name": "paragonie/sodium_compat", "version": "1.0.0"}),
        "ext/package.json": json.dumps({"name": "node-forge", "version": "1.3.1"}),
        "ext/a.php": "<?php\n$h = md5($x);\n",
        "app.php": "<?php\n$h = sha1($x);\n",
    })
    inv, _ = _scan(root)
    assert [lib.purl for lib in inv.libraries if lib.vendored] == [
        "pkg:composer/paragonie/sodium_compat@1.0.0"]
    assert {i.path for i in inv.items} == {"app.php"}


def test_without_the_libraries_detector_the_copy_is_skipped_but_not_listed(
    neutral_dir: Path,
) -> None:
    root = _write(neutral_dir.resolve() / "repo", {
        "ext/composer.json": json.dumps({"name": "paragonie/sodium_compat"}),
        "ext/a.php": "<?php\n$h = md5($x);\n",
        "app.php": "<?php\n$h = sha1($x);\n",
    })
    config = CbomConfig(detectors=frozenset({"algorithms", "keys", "tls", "owners"}))
    inv, _ = _scan(root, config)
    assert inv.libraries == [] and {i.path for i in inv.items} == {"app.php"}


def test_a_manifest_outside_the_root_is_ignored(neutral_dir: Path) -> None:
    outside = _write(neutral_dir.resolve() / "elsewhere", {
        "ext/composer.json": json.dumps({"name": "paragonie/sodium_compat"})})
    root = _write(neutral_dir.resolve() / "repo", {"ext/a.php": "<?php\n$h = md5($x);\n"})
    clear_caches()
    files = [outside / "ext" / "composer.json", *sorted(tree_files(str(root)))]
    inv = analyze(files, root, CbomConfig())
    assert {i.path for i in inv.items} == {"ext/a.php"} and inv.libraries == []
