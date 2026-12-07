"""0110 coverage: edge paths of the inventory (`analyze`, `detect`, `keys`, `tls`) that the
frozen tests do not reach. Fixtures are written outside any `tests` directory (D4)."""

from __future__ import annotations

import json
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from cbom_agent.core import detect, keys, tls
from cbom_agent.core.analyze import CbomConfig, analyze
from shared.tools.file_scanner import MAX_FILE_SIZE

RSA = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
NGINX = "ssl_protocols TLSv1.2 TLSv1.3;\n"


@pytest.fixture
def root() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="cbomcov-") as base:
        path = Path(base).resolve() / "repo"
        path.mkdir()
        yield path


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _only(*detectors: str) -> CbomConfig:
    return CbomConfig(detectors=frozenset(detectors))


# ---------------------------------------------------------------- analyze


def test_files_outside_the_root_and_directories_are_skipped(root: Path) -> None:
    outside = _write(root.parent, "other.py", RSA)
    inv = analyze([outside, root], root, CbomConfig())
    assert inv.items == [] and inv.not_scanned == [] and inv.complete


def test_past_the_deadline_nothing_is_read(root: Path) -> None:
    path = _write(root, "app/k.py", RSA)
    inv = analyze([path], root, CbomConfig(), stop_at=time.monotonic() - 1)
    assert inv.items == [] and inv.complete is False
    assert [n.reason for n in inv.not_scanned] == ["deadline"]


def test_disabled_detectors_read_nothing(root: Path) -> None:
    files = [_write(root, "app/k.py", RSA), _write(root, "nginx.conf", NGINX),
             _write(root, "certs/a.pem", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
             _write(root, "CODEOWNERS", "* @team\n")]
    inv = analyze(files, root, _only())
    assert inv.items == [] and inv.owners == {} and inv.not_scanned == []


def test_oversized_source_is_listed_too_large(root: Path) -> None:
    path = _write(root, "app/big.py", RSA + "#" * (MAX_FILE_SIZE + 1))
    inv = analyze([path], root, CbomConfig())
    assert [(n.path, n.reason) for n in inv.not_scanned] == [("app/big.py", "too_large")]


def test_unreadable_source_is_listed_unreadable(root: Path, monkeypatch) -> None:
    path = _write(root, "app/k.py", RSA)
    monkeypatch.setattr("cbom_agent.core.analyze.read_file_safe", lambda _p: None)
    inv = analyze([path], root, CbomConfig())
    assert [n.reason for n in inv.not_scanned] == ["unreadable"]


def test_unread_reason_of_a_vanished_file(root: Path) -> None:
    from cbom_agent.core.analyze import _unread_reason

    assert _unread_reason(root / "gone.py") == "unreadable"


def test_a_crashing_reader_is_one_parse_error(root: Path, monkeypatch) -> None:
    path = _write(root, "app/k.py", RSA)

    def boom(*_args):
        raise RuntimeError("secret detail")

    monkeypatch.setattr("cbom_agent.core.analyze.detect.scan_text", boom)
    inv = analyze([path], root, CbomConfig())
    assert [(n.reason, n.detail) for n in inv.not_scanned] == [("parse_error", "RuntimeError")]


def test_bad_codeowners_lines_are_counted(root: Path) -> None:
    files = [_write(root, "CODEOWNERS", "[z-a] @bad\n* @team\n"), _write(root, "app/k.py", RSA)]
    inv = analyze(files, root, CbomConfig())
    assert inv.owners == {"app/k.py": ("@team",)}
    assert [(n.path, n.reason, n.detail) for n in inv.not_scanned] == [
        ("CODEOWNERS", "codeowners_bad_lines", "1")]


def test_ecosystem_filter_skips_other_manifests(root: Path) -> None:
    path = _write(root, "requirements.txt", "cryptography==42.0.0\n")
    inv = analyze([path], root, CbomConfig(ecosystems=frozenset({"npm"})))
    assert inv.libraries == []


def test_a_direct_mention_wins_over_another_scope(root: Path) -> None:
    lock = {"name": "x", "lockfileVersion": 3, "packages": {
        "": {"dependencies": {"jose": "5.0.0"}},
        "node_modules/jose": {"version": "5.0.0"}}}
    files = [_write(root, "a/package-lock.json", json.dumps(lock)),
             _write(root, "b/package-lock.json", json.dumps({**lock, "packages": {
                 "": {}, "node_modules/jose": {"version": "5.0.0"}}}))]
    inv = analyze(list(reversed(files)), root, CbomConfig())
    assert [(lib.name, lib.scope, lib.crypto) for lib in inv.libraries] == [("jose", "direct", True)]


# ---------------------------------------------------------------- detect


def _raw(**changes) -> dict:
    raw = {"id": "t", "kind": "algorithm", "family": "rsa", "languages": ["python"],
           "anchors": ["x"], "regex": r"x(?P<bits>\d{1,5})", "ignore_case": False,
           "captures": {"key_size": "bits"}}
    return {**raw, **changes}


@pytest.mark.parametrize("raw", [
    _raw(kind="nope"), {"id": "t"}, _raw(regex=r"x+"), _raw(regex=r"(?:x{1,2}){1,2}"),
    _raw(captures={"key_size": "missing"}),
], ids=["kind", "keys", "unbounded", "nested", "capture"])
def test_bad_rows_are_refused(raw: dict) -> None:
    with pytest.raises(detect.PatternError):
        detect._row(raw)


def test_an_ignore_case_row_lowers_its_anchors() -> None:
    assert detect._row(_raw(anchors=["X"], ignore_case=True)).anchors == ("x",)


def test_duplicate_row_ids_are_refused(tmp_path: Path, monkeypatch) -> None:
    table = tmp_path / "t.json"
    table.write_text(json.dumps({"rows": [_raw(), _raw()]}), encoding="utf-8")
    monkeypatch.setattr(detect, "TABLES", (table,))
    with pytest.raises(detect.PatternError):
        list(detect._unique_rows())


# ---------------------------------------------------------------- keys / tls


def test_a_key_type_outside_the_table_is_unknown() -> None:
    assert keys.key_type(object()) == ("unknown", None)


def test_version_list_signs_and_all() -> None:
    assert tls.listed_versions("all -TLSv1 -TLSv1.1 +SSLv3") == {"1.2", "1.3", "SSL3.0"}


def test_a_maximum_alone_is_the_only_version() -> None:
    site = tls._Site("a.go", "code", 1, "")
    site.maximum = "1.2"
    assert tls.enabled(site) == ["1.2"]
    site.maximum = None
    assert tls.enabled(site) == []


def test_an_rsa_key_transport_suite_has_a_key_exchange_part() -> None:
    name = next(n for n, spec in detect.suites().items() if spec.get("kex"))
    site = tls._Site("a.go", "code", 1, "")
    site.suites.append(name)
    parts = tls.site_item(site).parts
    assert any(p.family == "rsa" and p.function == "key_establishment" for p in parts)


def test_key_files_under_a_test_directory_are_not_inventoried(root: Path) -> None:
    pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
    inv = analyze([_write(root, "tests/certs/a.pem", pem)], root, CbomConfig())
    assert inv.items == [] and inv.not_scanned == []
