"""0110 D-A / D-B edges: row validation of `provider` / `not_on_line`, catalog name lookup,
and the link rule for rows without a provider."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core import detect
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.catalog import entry_key, load_catalog
from shared.tools.file_scanner import clear_caches, tree_files

POETRY_CRYPTOGRAPHY = (
    '[[package]]\nname = "cryptography"\nversion = "42.0.5"\noptional = false\n'
    'python-versions = ">=3.7"\nfiles = []\n\n'
    '[metadata]\nlock-version = "2.0"\npython-versions = "^3.12"\ncontent-hash = "0"\n'
)


def _raw(**changes: Any) -> dict[str, Any]:
    raw = {"id": "t", "kind": "algorithm", "family": "rsa", "languages": ["python"],
           "anchors": ["x"], "regex": r"x", "ignore_case": False, "captures": {}}
    return {**raw, **changes}


@pytest.mark.parametrize("changes", [
    {"provider": ["cryptography"]},
    {"provider": "node-forge"},  # a catalog name of another ecosystem
    {"provider": "cryptography", "languages": ["python", "go"]},
    {"not_on_line": "ecdh."},
    {"not_on_line": [""]},
    {"not_on_line": [1]},
], ids=["list", "other-ecosystem", "one-of-two", "string", "empty-word", "not-a-string"])
def test_loader_refuses_a_malformed_optional_key(changes: dict[str, Any]) -> None:
    with pytest.raises(detect.PatternError):
        detect._row(_raw(**changes))


def test_row_without_optional_keys_has_no_provider_and_no_veto() -> None:
    row = detect._row(_raw())
    assert row.provider is None
    assert not row.vetoed("x ecdh.")


def test_not_on_line_word_stops_the_row() -> None:
    row = detect._row(_raw(not_on_line=["ecdh."]))
    assert row.vetoed("x ecdh.P256()")
    assert not row.vetoed("x elliptic.P256()")


@pytest.mark.parametrize(("ecosystem", "name", "key"), [
    ("pypi", "Cryptography", "cryptography"),
    ("npm", "@noble/*", "@noble/"),
    ("maven", "org.bouncycastle/*", "org.bouncycastle:"),
    ("nuget", "System.Security.Cryptography.*", "system.security.cryptography."),
])
def test_named_finds_exact_and_prefix_entries(ecosystem: str, name: str, key: str) -> None:
    assert entry_key(ecosystem, name) == key
    entry = load_catalog().named(ecosystem, name)
    assert entry is not None and entry.name == key


def test_named_does_not_take_a_library_inside_a_prefix() -> None:
    """`named` reads a catalog name, not a library name: `@noble/curves` names no entry."""
    assert load_catalog().named("npm", "@noble/curves") is None
    assert load_catalog().named("npm", "no-such-lib") is None


def _items(neutral_dir: Path, files: dict[str, str]) -> list[Any]:
    root = neutral_dir.resolve() / "repo"
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    clear_caches()
    return analyze(sorted(tree_files(str(root))), root, CbomConfig()).items


def test_jwt_name_is_never_linked(neutral_dir: Path) -> None:
    """A JWT algorithm name does not show which library consumes it: no provider, no link,
    even with a catalog library of the family in the inventory."""
    items = _items(neutral_dir, {
        "poetry.lock": POETRY_CRYPTOGRAPHY,
        "app/auth.py": "claims = jwt.decode(token, key, algorithms=['ES256'])\n",
    })
    (item,) = [i for i in items if i.path == "app/auth.py"]
    assert (item.family, item.parameter, item.library) == ("ecdsa", "P-256", None)


def test_python_tls_site_is_not_linked_to_cryptography(neutral_dir: Path) -> None:
    """`ssl` is the standard library: a TLS site is never linked."""
    items = _items(neutral_dir, {
        "poetry.lock": POETRY_CRYPTOGRAPHY,
        "app/tls.py": "ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n",
    })
    found = [i for i in items if i.path == "app/tls.py"]
    assert found and all(i.library is None for i in found)


def test_tls_rows_of_one_language_share_one_provider() -> None:
    """A site gathers several setting rows of one file: they must agree on the provider."""
    by_language = {language: {row.provider for row in rows if row.kind != "algorithm"}
                   for language, rows in detect.rows_by_language().items()}
    tls = {language: found for language, found in by_language.items() if found}
    assert tls and all(len(found) == 1 for found in tls.values()), tls
    assert tls["config"] == {None}
    assert tls["java"] == {"jca"} and tls["python"] == {"stdlib"}


def test_java_tls_site_is_linked_to_the_jca_provider(neutral_dir: Path) -> None:
    root = neutral_dir.resolve() / "repo"
    jar = root / "lib" / "bcprov.jar"
    jar.parent.mkdir(parents=True)
    with zipfile.ZipFile(jar, "w") as out:
        out.writestr("META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties",
                     "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78\n")
    items = _items(neutral_dir, {
        "src/Tls.java": 'SSLContext ctx = SSLContext.getInstance("TLSv1.2");\n',
    })
    (item,) = [i for i in items if i.path == "src/Tls.java"]
    assert item.library == "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"
