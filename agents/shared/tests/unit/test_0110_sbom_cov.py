"""0110 coverage: edge paths of `shared.sbom`, `shared.crypto.pem` (the frozen cbom tests
cover the main paths through `analyze`)."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from shared.crypto.pem import iter_pem_blocks
from shared.sbom import golang, jar, npm, others, pypi, yamlsafe
from shared.sbom.component import ManifestRefused


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _jar(tmp_path: Path, members: dict[str, str]) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, text in members.items():
            archive.writestr(name, text)
    path = tmp_path / "lib.jar"
    path.write_bytes(buf.getvalue())
    return path


# ---------------------------------------------------------------- pem


def test_pem_blocks_share_one_end_and_skip_mismatched_labels() -> None:
    text = ("-----BEGIN A-----\nx\n-----BEGIN B-----\ny\n-----END B-----\n"
            "-----BEGIN C-----\nz\n-----END D-----\n")
    assert [b.label for b in iter_pem_blocks(text)] == ["B"]


def test_pem_label_with_a_newline_is_not_a_block() -> None:
    assert list(iter_pem_blocks("-----BEGIN \nX-----\n-----END X-----\n")) == []


def test_pem_without_an_end_stops() -> None:
    assert list(iter_pem_blocks("-----BEGIN X-----\nabc\n")) == []


# ---------------------------------------------------------------- go


def test_go_sum_ignores_lines_of_another_shape(tmp_path: Path) -> None:
    path = _write(tmp_path, "go.sum", "bad line\nexample.com/m v1.0.0 h1:abc=\n")
    assert [c.name for c in golang.parse_go_sum(path)] == ["example.com/m"]


# ---------------------------------------------------------------- jar


def test_pom_without_group_gives_nothing(tmp_path: Path) -> None:
    path = _jar(tmp_path, {"META-INF/maven/g/a/pom.properties": "artifactId=a\nversion=1\n"})
    assert jar.parse_jar(path) == []


def test_manifest_without_title_gives_nothing(tmp_path: Path) -> None:
    path = _jar(tmp_path, {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
    assert jar.parse_jar(path) == []


def test_jar_without_manifest_gives_nothing(tmp_path: Path) -> None:
    assert jar.parse_jar(_jar(tmp_path, {"a.txt": "x"})) == []


def test_manifest_with_vendor_id_names_the_group(tmp_path: Path) -> None:
    path = _jar(tmp_path, {"META-INF/MANIFEST.MF":
                           "Implementation-Title: core\nImplementation-Vendor-Id: org.x\n"
                           "Implementation-Version: 2.0\n"})
    assert [c.purl for c in jar.parse_jar(path)] == ["pkg:maven/org.x/core@2.0"]


# ---------------------------------------------------------------- npm


@pytest.mark.parametrize(("key", "name", "version"), [
    ("/left-pad/1.3.0", "left-pad", "1.3.0"),
    ("/@scope/pkg/2.0.0", "@scope/pkg", "2.0.0"),
    ("/@scope/pkg@3.0.0(peer@1)", "@scope/pkg", "3.0.0"),
])
def test_pnpm_key_forms(key: str, name: str, version: str) -> None:
    assert npm._pnpm_key(key) == (name, version)


# ---------------------------------------------------------------- others / pypi


def test_gem_indented_lines_outside_specs_are_ignored(tmp_path: Path) -> None:
    path = _write(tmp_path, "Gemfile.lock",
                  "PLATFORMS\n    ruby\nGEM\n  remote: https://rubygems.org/\n  specs:\n"
                  "    rbnacl (7.1.1)\n")
    assert [c.name for c in others.parse_gemfile_lock(path)] == ["rbnacl"]


def test_poetry_entry_without_a_name_is_skipped(tmp_path: Path) -> None:
    path = _write(tmp_path, "poetry.lock",
                  '[[package]]\nversion = "1.0"\n\n[[package]]\nname = "Cryptography"\n'
                  'version = "42.0.0"\n')
    assert [c.name for c in pypi.parse_poetry_lock(path)] == ["cryptography"]


# ---------------------------------------------------------------- yaml


def test_ampersand_in_a_value_is_not_an_anchor() -> None:
    assert yamlsafe.load("a: 'x & y'\nb: '*'\n") == {"a": "x & y", "b": "*"}


def test_yaml_anchor_is_refused() -> None:
    with pytest.raises(ManifestRefused) as caught:
        yamlsafe.load("a: &x 1\nb: *x\n")
    assert caught.value.reason == "yaml_anchor"
