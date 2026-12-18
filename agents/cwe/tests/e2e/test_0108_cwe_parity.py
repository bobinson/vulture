"""0108 S3 E2E: ``vulture check --types cwe`` gives what the server gives (design §4.7, §4.2).

The reference is the server path, ``run_combined_audit`` with the LLM off, on
the same fixture, copied into a neutral temp dir (D4). Every set is built with
``shared.testing.parity.parity_keys``, the function the G4 gate uses: one
``(check_id, rel_path, line_start, severity, likely_fp)`` key per row.

- full mode: the check set == the server set;
- files mode on 3 files: the check set == the server set restricted to those
  files; the fixture holds none of the cross-file cases of §4.3 (asserted);
- every non-empty ``file_path`` is relative, an empty one stays empty;
- full mode ``scanned`` holds every file a CWE skill read, as relative paths;
- ``cwe,cbom`` with ``server.pem``, ``.env.prod`` and ``package-lock.json``:
  all three scanned, none listed, and cwe's ``outside_file_set`` counts
  neither ``.env.prod`` (the secret scan reads it) nor ``package-lock.json``
  (``dependency_check`` reads it);
- ``cwe,cbom`` == ``cbom,cwe`` per engine (findings, ``not_scanned``, the
  inventory without ``per_skill[*].seconds``).

Calls ``requires_engine("cwe")``: it skips only after a fast rollback.
"""

from __future__ import annotations

import datetime
import json
import os
import re
from pathlib import Path

import pytest

from shared.testing.offline_engines import requires_engine
from shared.testing.parity import parity_keys
from tests._neutral import neutral_dir

FILES = {
    "app/run.py": "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n",
    "app/waived.py": "import os\n\n\ndef run(cmd):\n    os.system(cmd)  # nosec B605\n",
    "app/digest.py": (
        "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n"
    ),
    "app/token.py": (
        "import random\n\n\ndef make_token():\n    token = random.random()\n    return token\n"
    ),
    "lib/swallow.py": "def f():\n    try:\n        g()\n    except Exception:\n        pass\n",
    "lib/tls.py": "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n",
}
THREE = ["app/run.py", "app/digest.py", "lib/tls.py"]
LOCK = (
    '{"name": "x", "lockfileVersion": 3, "packages": {"": {"name": "x"}, '
    '"node_modules/lodash": {"version": "4.17.20"}}}\n'
)
EXTRA = (".env.prod", "package-lock.json")
SERVED = {"cwe.info_exposure.served_sensitive_file", "cwe.info_exposure.artefact_under_served_root"}
DRIVE = re.compile(r"^[A-Za-z]:")


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def root(request: pytest.FixtureRequest) -> Path:
    tree = neutral_dir(request) / "repo"
    for rel, text in FILES.items():
        _write(tree, rel, text)
    return tree


def _certificate() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vulture.test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _check(capsys: pytest.CaptureFixture, root: Path, types: str, *files: str) -> dict:
    from shared.offline.check import main
    from shared.tools.file_scanner import clear_caches

    capsys.readouterr()
    try:
        code = main(["--types", types, "--root", str(root), *(str(root / f) for f in files)])
    finally:
        clear_caches()
    out, err = capsys.readouterr()
    text = f"exit {code}\nstderr:\n{err}"
    assert out.strip().startswith("{"), text
    report = json.loads(out)
    for engine in report["engines"]:
        assert engine["errors"] == [], text
    return report


def _server(root: Path) -> list[dict]:
    """The findings of an LLM-off cwe audit of ``root`` (the server path)."""
    from cwe_agent.config import ALL_CATEGORIES
    from cwe_agent.skills import SKILL_MAP
    from shared.audit_runner import run_combined_audit
    from shared.tools.file_scanner import clear_caches

    try:
        events = list(
            run_combined_audit(
                run_id="run-0108-s3-parity",
                source_path=str(root),
                categories=list(ALL_CATEGORIES),
                skill_map=SKILL_MAP,
                use_llm=False,
                validate_use_llm=False,
            )
        )
    finally:
        clear_caches()
    for event in events:
        lines = event.split("\n")
        if "event: result" in lines:
            data = json.loads(next(ln for ln in lines if ln.startswith("data:"))[5:])
            return [row for row in data["findings"] if not row.get("is_rollup")]
    pytest.fail("no result event")


def _engine(report: dict, kind: str) -> dict:
    found = [e for e in report["engines"] if e["type"] == kind]
    assert len(found) == 1, report["engines"]
    return found[0]


def _cwe_rows(report: dict) -> list[dict]:
    return [r for r in report["findings"] if not str(r.get("check_id", "")).startswith("cbom.")]


def test_full_mode_equals_the_server(capsys: pytest.CaptureFixture, root: Path) -> None:
    requires_engine("cwe")
    server = parity_keys(_server(root), root)
    assert server, "the fixture gives the server no finding"
    report = _check(capsys, root, "cwe")
    assert parity_keys(report["findings"], root) == server


def test_files_mode_equals_the_server_restricted(capsys: pytest.CaptureFixture, root: Path) -> None:
    requires_engine("cwe")
    rows = _server(root)
    assert len(FILES) < 8, "the catalog cap keeps 8 files per CWE: keep the fixture below it"
    cross_file = [
        r
        for r in rows
        if r.get("check_id") in SERVED
        or r.get("category") == "CWE-209"
        or not r.get("file_path")
        or str(r.get("check_id", "")).startswith("cwe.insufficient_logging.aggregate")
    ]
    assert cross_file == [], "the fixture holds a cross-file case of design §4.3"
    server = {key for key in parity_keys(rows, root) if key[1] in THREE}
    assert {key[1] for key in server} == set(THREE), server
    report = _check(capsys, root, "cwe", *THREE)
    assert report["selection"]["mode"] == "files"
    assert parity_keys(report["findings"], root) == server


def test_every_path_is_relative_and_an_empty_one_stays_empty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, root: Path
) -> None:
    requires_engine("cwe")
    monkeypatch.setenv("VULTURE_CWE778_AGGREGATE", "true")
    report = _check(capsys, root, "cwe")
    paths = [r.get("file_path") for r in report["findings"]]
    assert "" in paths, "no aggregate row: the empty-path case is not tested"
    for path in filter(None, paths):
        assert not path.startswith("/") and not DRIVE.match(path), path
        assert (root / path).is_file(), path
    assert {p for p in paths if p} >= {"app/run.py", "lib/tls.py"}


def test_full_mode_scanned_holds_every_file_a_skill_read(
    capsys: pytest.CaptureFixture, root: Path
) -> None:
    requires_engine("cwe")
    from cwe_agent.skills import SKILL_MAP
    from shared.tools.file_scanner import clear_caches, record_reads, tree_files

    selected = {p.relative_to(root).as_posix() for p in tree_files(root)}
    with record_reads() as reads:
        for skill in SKILL_MAP.values():
            skill(str(root))
    clear_caches()
    read = {Path(p).relative_to(root).as_posix() for p in reads} & selected
    assert read >= set(FILES), read
    report = _check(capsys, root, "cwe")
    scanned = set(report["scanned"])
    assert read <= scanned, read - scanned
    for path in scanned:
        assert not path.startswith("/") and not DRIVE.match(path), path


def _with_extras(root: Path, extras: tuple[str, ...]) -> None:
    (root / "server.pem").write_bytes(_certificate())
    contents = {".env.prod": "DEBUG=false\n", "package-lock.json": LOCK}
    for rel in extras:
        _write(root, rel, contents[rel])


def test_cwe_cbom_reads_keys_env_files_and_lock_files(
    request: pytest.FixtureRequest, capsys: pytest.CaptureFixture, root: Path
) -> None:
    requires_engine("cwe")
    _with_extras(root, EXTRA)
    report = _check(capsys, root, "cwe,cbom")
    listed = {e["path"] for e in report["not_scanned"]}
    for rel in ("server.pem", *EXTRA):
        assert rel in report["scanned"], rel
        assert rel not in listed, rel
    other = neutral_dir(request) / "repo"
    for rel, text in FILES.items():
        _write(other, rel, text)
    _with_extras(other, ())
    without = _check(capsys, other, "cwe,cbom")
    assert (
        _engine(report, "cwe")["inventory"]["outside_file_set"]
        == _engine(without, "cwe")["inventory"]["outside_file_set"]
    ), "cwe counts .env.prod or package-lock.json outside its file set"


def _signature(row: dict) -> tuple:
    return (
        row.get("id"),
        row.get("check_id"),
        row.get("file_path"),
        row.get("line_start"),
        row.get("line_end"),
        row.get("severity"),
        row.get("validation_status"),
        row.get("title"),
    )


def _without_seconds(inventory: dict) -> dict:
    copy = json.loads(json.dumps(inventory))
    for entry in copy.get("per_skill", {}).values():
        entry.pop("seconds", None)
    return copy


def test_engine_order_changes_no_engine(capsys: pytest.CaptureFixture, root: Path) -> None:
    requires_engine("cwe")
    _with_extras(root, EXTRA)
    one = _check(capsys, root, "cwe,cbom")
    two = _check(capsys, root, "cbom,cwe")
    for report in (one, two):
        assert _cwe_rows(report), "no cwe finding: the order case tests nothing"
    for kind in ("cwe", "cbom"):
        rows_one = [
            r for r in one["findings"] if (r["check_id"].startswith("cbom.")) == (kind == "cbom")
        ]
        rows_two = [
            r for r in two["findings"] if (r["check_id"].startswith("cbom.")) == (kind == "cbom")
        ]
        assert {_signature(r) for r in rows_one} == {_signature(r) for r in rows_two}, kind
        assert _without_seconds(_engine(one, kind)["inventory"]) == _without_seconds(
            _engine(two, kind)["inventory"]
        ), kind
    key = lambda e: (e["path"], e["reason"])  # noqa: E731
    assert sorted(one["not_scanned"], key=key) == sorted(two["not_scanned"], key=key)
