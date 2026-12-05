"""0110 E2E: `vulture check --types cbom` through the real CBOM engine.

Entry: `shared.offline.check.main(argv)` (design §5.14), with the real engine
registered as `cbom` (`cbom_agent.offline_engine:ENGINE`). Business rules:

- D29 [U]: no arguments = the whole repository the walker reaches, scope
  `full`, CycloneDX `vulture:scope=full` and `compositions` complete;
  `--changed` / `--base` / named files = a change set, scope `changed-files`,
  `compositions` incomplete. `.vultureignore` / `.gitignore` honoured.
- D9 [U]: alert-only. Findings are reported, exit 0, unless `--exit-on` is
  given explicitly (F26: then 1).
- D8 / F1 / F2: an inventory failure or an invalid policy is exit 2, status
  `failed`, score 0 -- never ready.
- F6-F11: a problem with one file is listed in `not_scanned` and makes the
  document incomplete; it never changes the exit code.
- F25: a repository checked out under a directory named `tests` is still
  inventoried (root-relative classification).
- D19: no network, and no file written under the scanned root.
- §10 / D4: before each scan the test checks that the walker reaches every
  file it expects scanned and that none is classed as a test or generated file
  (manifests aside); each ignore test checks the ignored file is hidden only by
  its rule.

Every fixture is written into the neutral temp dir (D4). Keys and certificates
are generated here; no secret is committed.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import socket
import subprocess
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

SCHEMA = "vulture-check/1"

ED25519 = (
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
    "\n"
    "\n"
    "def make_key():\n"
    "    return Ed25519PrivateKey.generate()\n"
)
RSA_1024 = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "\n"
    "\n"
    "def make_key():\n"
    "    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
)
RSA_2048 = RSA_1024.replace("key_size=1024", "key_size=2048")
PLAIN = "def add(a, b):\n    return a + b\n"
EDDSA, RSA_ID = "cbom.signature.eddsa", "cbom.key_establishment.rsa"


# --- environment ----------------------------------------------------------------


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[list]:
    """Documented defaults, no developer git config, no network (D19)."""
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)
    attempts: list = []
    real = socket.socket.connect

    def _connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            attempts.append(address)
            raise OSError("network disabled in the 0110 check tests")
        return real(self, address)

    def _no_lookup(*args, **_kwargs):
        attempts.append(("getaddrinfo", args[:1]))
        raise OSError("name lookup disabled in the 0110 check tests")

    monkeypatch.setattr(socket.socket, "connect", _connect)
    monkeypatch.setattr(socket, "getaddrinfo", _no_lookup)
    yield attempts
    assert attempts == [], f"check opened a network connection: {attempts}"


# --- helpers --------------------------------------------------------------------


def _run(argv: list[str], capsys) -> tuple[int, dict | None, str]:
    from shared.offline.check import main

    capsys.readouterr()
    try:
        code = main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
    out, err = capsys.readouterr()
    try:
        report = json.loads(out)
    except ValueError:
        report = None
    return code, report, out + "\n" + err


def _check(capsys, root: Path, *extra: str):
    code, report, text = _run(["--types", "cbom", "--root", str(root), *extra], capsys)
    assert report is not None, text
    assert report["schema"] == SCHEMA
    return code, report, text


def _rel(raw: str, root: Path) -> str:
    path = Path(raw)
    if path.is_absolute():
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def _scanned(report: dict, root: Path) -> set[str]:
    return {_rel(p, root) for p in report["scanned"]}


def _not_scanned(report: dict, root: Path) -> dict[str, str]:
    return {_rel(e["path"], root): e["reason"] for e in report["not_scanned"]}


def _by_file(report: dict, root: Path) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in report["findings"]:
        out.setdefault(_rel(f["file_path"], root), []).append(f)
    return out


def _one(report: dict, root: Path, rel: str, check_id: str, line: int | None = None) -> dict:
    """The finding for (file, check_id), at `line` when given. Findings are
    unique per (check_id, category, file, line), so a line picks one."""
    rows = [f for f in _by_file(report, root).get(rel, []) if f["check_id"] == check_id
            and (line is None or f["line_start"] == line)]
    assert len(rows) == 1, (rel, check_id, line, report["findings"])
    return rows[0]


MANIFESTS = frozenset({"package-lock.json", "pnpm-lock.yaml", "poetry.lock"})


def _assert_reached(root: Path, rels: set[str]) -> None:
    """§10 pre-scan check (D4): reached by the walker, not a test or generated
    file (lock files are classed generated and read as manifests anyway)."""
    from shared.tools.file_scanner import (
        clear_caches,
        is_generated_file,
        is_test_file,
        walk_reaches,
    )

    assert rels
    for rel in rels:
        assert walk_reaches(root, root / rel), f"the walker does not reach {rel}"
        if Path(rel).name not in MANIFESTS:
            assert not is_test_file(Path(rel)), rel
            assert not is_generated_file(Path(rel)), rel
    clear_caches()


def _assert_hidden_only_by_rules(root: Path, rels: set[str]) -> None:
    from shared.tools.file_scanner import (
        clear_caches,
        is_generated_file,
        is_test_file,
        walk_reaches,
    )

    for rel in rels:
        assert (root / rel).is_file(), rel
        assert not is_test_file(Path(rel)) and not is_generated_file(Path(rel)), rel
        assert not walk_reaches(root, root / rel), f"the walker reaches {rel}"
    clear_caches()


def _assert_outside_git(path: Path) -> None:
    proc = subprocess.run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
                          capture_output=True, text=True, timeout=60)
    assert proc.stdout.strip() != "true", f"{path} is inside a git work tree"


def _snapshot(root: Path) -> list[tuple[str, int, int]]:
    """Every file and directory under the root but `.git` (git may refresh
    its own index), with size and mtime."""
    return sorted(
        (p.relative_to(root).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
        for p in root.rglob("*") if ".git" not in p.relative_to(root).parts
    )


def _readiness(report: dict) -> dict:
    (engine,) = report["engines"]
    assert engine["type"] == "cbom"
    return engine["inventory"]["pqc_readiness"]


def _document(report: dict) -> dict:
    return report["documents"]["cbom"]["cyclonedx"]


def _prop(doc: dict, name: str) -> list[str]:
    return [p["value"] for p in doc["metadata"].get("properties", []) if p["name"] == name]


def _aggregates(doc: dict) -> set[str]:
    return {c["aggregate"] for c in doc.get("compositions", [])}


def _write(root: Path, rel: str, data: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   timeout=60)


def _init(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "Vulture Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    return repo


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def d29_repo(neutral_dir: Path) -> Path:
    """§10.4: a staged Ed25519 file (medium) and an unstaged, uncommitted
    RSA-1024 file (high), plus an ignored file of each kind."""
    root = _init(neutral_dir / "repo")
    _write(root, "README.md", "# demo\n")
    _write(root, ".vultureignore", "scratch/\n")
    _write(root, ".gitignore", "local_keys.py\n")
    _commit(root, "base")
    _write(root, "app/sign.py", ED25519)
    _git(root, "add", "app/sign.py")
    _write(root, "app/legacy.py", RSA_1024)
    _write(root, "scratch/old.py", RSA_1024)
    _write(root, "app/local_keys.py", RSA_1024)
    _assert_reached(root, {"README.md", "app/sign.py", "app/legacy.py"})
    _assert_hidden_only_by_rules(root, {"scratch/old.py", "app/local_keys.py"})
    return root


# --- D29: whole repository by default -------------------------------------------


def test_default_scans_the_whole_repository_and_alerts(capsys, d29_repo) -> None:
    code, report, _ = _check(capsys, d29_repo)
    assert code == 0  # D9: findings, no --exit-on, exit 0
    assert report["verdict"] == "pass"
    assert report["selection"]["mode"] == "full"
    assert {"app/sign.py", "app/legacy.py"} <= _scanned(report, d29_repo)
    eddsa = _one(report, d29_repo, "app/sign.py", EDDSA, line=5)
    assert eddsa["severity"] == "medium"
    rsa = _one(report, d29_repo, "app/legacy.py", RSA_ID, line=5)
    assert (rsa["severity"], rsa["category"]) == ("high", "CWE-326")
    assert _readiness(report)["scope"] == "full"


def test_default_honours_vultureignore_and_gitignore(capsys, d29_repo) -> None:
    _, report, _ = _check(capsys, d29_repo)
    scanned = _scanned(report, d29_repo)
    assert "app/legacy.py" in scanned
    assert not {"scratch/old.py", "app/local_keys.py"} & scanned
    assert not {"scratch/old.py", "app/local_keys.py"} & set(_by_file(report, d29_repo))


def test_default_exit_on_high_blocks(capsys, d29_repo) -> None:
    code, report, _ = _check(capsys, d29_repo, "--exit-on", "high")
    assert (code, report["verdict"]) == (1, "blocked")


def test_default_document_is_full_and_complete(capsys, d29_repo) -> None:
    code, report, _ = _check(capsys, d29_repo, "--document")
    assert code == 0
    doc = _document(report)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.6"
    assert _prop(doc, "vulture:scope") == ["full"]
    assert _aggregates(doc) == {"complete"}


def test_default_works_outside_a_git_work_tree(capsys, neutral_dir) -> None:
    root = neutral_dir / "plain"
    _write(root, "app/sign.py", ED25519)
    _write(root, "app/legacy.py", RSA_1024)
    _assert_outside_git(root)
    _assert_reached(root, {"app/sign.py", "app/legacy.py"})
    code, report, _ = _check(capsys, root)
    assert code == 0
    assert report["selection"]["mode"] == "full"
    assert {"app/sign.py", "app/legacy.py"} <= set(_by_file(report, root))
    code, _, _ = _check(capsys, root, "--exit-on", "high")
    assert code == 1


# --- D29: change-set modes ------------------------------------------------------


@pytest.mark.parametrize(("gate", "code"), [("high", 0), ("medium", 1)])
def test_changed_checks_only_the_staged_file(capsys, d29_repo, gate, code) -> None:
    """`--exit-on high` -> 0 proves the unstaged RSA-1024 file is not checked."""
    got, report, _ = _check(capsys, d29_repo, "--changed", "--exit-on", gate)
    assert got == code
    assert report["selection"]["mode"] == "changed"
    assert _scanned(report, d29_repo) == {"app/sign.py"}
    assert report["files_selected"] == 1
    assert _readiness(report)["scope"] == "changed-files"


def test_changed_document_is_incomplete(capsys, d29_repo) -> None:
    code, report, _ = _check(capsys, d29_repo, "--changed", "--document")
    assert code == 0
    doc = _document(report)
    assert _prop(doc, "vulture:scope") == ["changed-files"]
    assert _aggregates(doc) == {"incomplete"}


def test_base_checks_the_branch_change_set(capsys, neutral_dir) -> None:
    root = _init(neutral_dir / "repo")
    _write(root, "app/old.py", RSA_1024)
    _write(root, "app/gone.py", RSA_1024)
    _commit(root, "base")
    _git(root, "checkout", "-q", "-b", "feature")
    _write(root, "app/sign.py", ED25519)
    (root / "app/gone.py").unlink()
    _commit(root, "feature")
    _assert_reached(root, {"app/old.py", "app/sign.py"})
    code, report, _ = _check(capsys, root, "--base", "main", "--exit-on", "high")
    assert code == 0  # app/old.py (high) is unchanged, so outside the change set
    assert report["selection"]["mode"] == "base"
    assert report["selection"]["base_ref"] == "main"
    assert _scanned(report, root) == {"app/sign.py"}
    assert set(_by_file(report, root)) == {"app/sign.py"}
    assert _readiness(report)["scope"] == "changed-files"


def test_named_files_check_exactly_those(capsys, d29_repo) -> None:
    code, report, _ = _check(capsys, d29_repo, str(d29_repo / "app/legacy.py"))
    assert code == 0
    assert report["selection"]["mode"] == "files"
    assert _scanned(report, d29_repo) == {"app/legacy.py"}
    assert set(_by_file(report, d29_repo)) == {"app/legacy.py"}
    assert _readiness(report)["scope"] == "changed-files"


# --- the report -----------------------------------------------------------------


def test_report_policy_and_single_score_home(capsys, d29_repo) -> None:
    _, report, _ = _check(capsys, d29_repo)
    policy = report["policy"]
    assert policy["id"]
    assert re.fullmatch(r"[0-9a-f]{64}", policy["sha256"])
    readiness = _readiness(report)
    assert readiness["policy"] == policy
    assert "score" not in readiness  # §5.10: one home for the score
    (engine,) = report["engines"]
    assert isinstance(engine["inventory"]["score"], int)
    assert engine["errors"] == []


def test_no_document_unless_asked(capsys, d29_repo) -> None:
    _, report, _ = _check(capsys, d29_repo)
    assert "cyclonedx" not in ((report.get("documents") or {}).get("cbom") or {})


def test_findings_unique_per_identity(capsys, neutral_dir) -> None:
    root = neutral_dir / "plain"
    _write(root, "app/a.py", RSA_1024 + "\n\ndef again():\n"
           "    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
    _write(root, "app/b.py", RSA_1024)
    _assert_reached(root, {"app/a.py", "app/b.py"})
    _, report, _ = _check(capsys, root)
    keys = [(f["check_id"], f["category"], f["file_path"], f["line_start"])
            for f in report["findings"]]
    assert len(keys) == len(set(keys))
    rsa_sites = {(_rel(f["file_path"], root), f["line_start"])
                 for f in report["findings"] if f["check_id"] == RSA_ID}
    assert {("app/a.py", 5), ("app/a.py", 9), ("app/b.py", 5)} <= rsa_sites


def test_repo_under_a_tests_directory_is_inventoried(capsys, neutral_dir) -> None:
    """F25: classification is root-relative, so an absolute `tests` part in the
    root path does not hide the repository."""
    root = neutral_dir / "tests" / "repo"
    _write(root, "app/legacy.py", RSA_1024)
    _assert_reached(root, {"app/legacy.py"})
    code, report, _ = _check(capsys, root)
    assert code == 0
    assert _one(report, root, "app/legacy.py", RSA_ID, line=5)["severity"] == "high"


# --- F1 / F2: engine-fatal failures ---------------------------------------------


def _replace_everywhere(monkeypatch, original, replacement) -> None:
    """Swap a public core function in every loaded cbom / runner module that
    holds it, however the engine imported it."""
    importlib.import_module("cbom_agent.offline_engine")
    hits = 0
    for name, module in list(sys.modules.items()):
        if module is None or not name.startswith(("cbom_agent", "shared.offline")):
            continue
        for attr, value in list(vars(module).items()):
            if value is original:
                monkeypatch.setattr(module, attr, replacement)
                hits += 1
    assert hits, "the public function was not found in any loaded module"


def _assert_failed(code: int, report: dict | None, text: str, cls: str) -> None:
    assert code == 2
    assert report is not None, text
    assert report["verdict"] == "error"
    (engine,) = report["engines"]
    assert engine["errors"]
    assert "cbom inventory failed" in text and cls in text
    inventory = engine["inventory"]
    assert inventory["pqc_readiness"]["status"] == "failed"
    assert inventory["score"] == 0


def test_inventory_crash_is_exit_2_and_never_ready(capsys, monkeypatch, d29_repo) -> None:
    """F1."""
    analyze_mod = importlib.import_module("cbom_agent.core.analyze")

    def _boom(*_args, **_kwargs):
        raise RuntimeError("inventory exploded")

    _replace_everywhere(monkeypatch, analyze_mod.analyze, _boom)
    code, report, text = _run(["--types", "cbom", "--root", str(d29_repo)], capsys)
    _assert_failed(code, report, text, "RuntimeError")


def test_invalid_policy_is_exit_2_and_never_ready(capsys, monkeypatch, d29_repo) -> None:
    """F2: the loader raises PolicyError."""
    policy_mod = importlib.import_module("cbom_agent.core.policy")

    def _bad(*_args, **_kwargs):
        raise policy_mod.PolicyError("bad data table")

    _replace_everywhere(monkeypatch, policy_mod.load_policy, _bad)
    code, report, text = _run(["--types", "cbom", "--root", str(d29_repo)], capsys)
    _assert_failed(code, report, text, "PolicyError")


# --- F6-F11: one bad file never changes the exit code ----------------------------


def _jar_with(member: str, data: bytes) -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr(member, data)
    return buf.getvalue()


POM = "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties"
_RATIO_BOMB = (b"groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78\n#"
               + b"a" * 60_000 + b"\n")
_LONG_LINE = ("    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # "
              + "x" * 420 + "\n")
# 70 KB that does not compress 100x: a member over 64 KB, nothing else wrong.
_NOISE = "".join(
    hashlib.sha256(str(i).encode()).hexdigest() for i in range(1100)
).encode()
PNPM_ALIAS = (
    "lockfileVersion: '6.0'\n"
    "dependencies:\n"
    "  node-forge: &forge\n"
    "    specifier: ^1.3.1\n"
    "    version: 1.3.1\n"
    "  jose: *forge\n"
)


def _encrypted_key() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"not-a-real-secret"),
    )


# (failure row, relative path, content)
PER_FILE_CASES = [
    ("F6", "package-lock.json", "{ this is not json"),
    ("F7-corrupt", "lib/bcprov.jar", b"PK\x03\x04 not really a zip"),
    ("F7-ratio", "lib/bcprov.jar", _jar_with(POM, _RATIO_BOMB)),
    ("F7-member", "lib/bcprov.jar", _jar_with(POM, b"#" + _NOISE)),
    ("F8", "pnpm-lock.yaml", PNPM_ALIAS),
    ("F10", "app/wide.py", "def k():\n" + _LONG_LINE),
]


@pytest.mark.parametrize(("row", "rel", "data"), PER_FILE_CASES,
                         ids=[c[0] for c in PER_FILE_CASES])
def test_one_bad_file_is_listed_and_exit_unchanged(capsys, neutral_dir, row, rel, data) -> None:
    root = neutral_dir / "repo"
    _write(root, "app/legacy.py", RSA_2048)  # positive control
    _write(root, rel, data)
    _assert_reached(root, {"app/legacy.py", rel})
    code, report, _ = _check(capsys, root, "--document")
    assert code == 0, row
    assert report["verdict"] == "pass"
    assert rel in _not_scanned(report, root)
    assert "app/legacy.py" in _by_file(report, root)
    assert rel not in _by_file(report, root)
    assert _aggregates(_document(report)) == {"incomplete"}


def test_long_lines_are_not_matched(capsys, neutral_dir) -> None:
    """F10: the reason is `long_lines_skipped`."""
    root = neutral_dir / "repo"
    _write(root, "app/legacy.py", RSA_2048)
    _write(root, "app/wide.py", "def k():\n" + _LONG_LINE)
    _assert_reached(root, {"app/legacy.py", "app/wide.py"})
    code, report, _ = _check(capsys, root)
    assert code == 0
    assert _not_scanned(report, root)["app/wide.py"] == "long_lines_skipped"
    assert "app/wide.py" not in _by_file(report, root)


_BAD_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "bm90IGEgY2VydGlmaWNhdGUsIGp1c3QgdGV4dA==\n"
    "-----END CERTIFICATE-----\n"
)


@pytest.mark.parametrize(("rel", "make"), [
    ("keys/service.key", _encrypted_key),
    ("certs/broken.crt", lambda: _BAD_CERT),
], ids=["encrypted-key", "unparseable-certificate"])
def test_unreadable_key_material_is_listed_not_ready(capsys, neutral_dir, rel, make) -> None:
    """F9: encrypted or unparseable key/certificate -> algorithm unknown,
    listed (§5.14: in `not_scanned`), not ready; exit 0."""
    root = neutral_dir / "repo"
    _write(root, "app/legacy.py", RSA_2048)
    _write(root, rel, make())
    _assert_reached(root, {"app/legacy.py", rel})
    code, report, _ = _check(capsys, root, "--document")
    assert code == 0
    assert report["verdict"] == "pass"
    assert rel in _not_scanned(report, root)
    readiness = _readiness(report)
    assert readiness["ready"] == 0
    assert readiness["not_ready"] >= 2  # RSA-2048 and the unknown key
    assert _aggregates(_document(report)) == {"incomplete"}


def test_bad_codeowners_line_keeps_other_owners(capsys, neutral_dir) -> None:
    """F11: the bad line is skipped and counted; other owners kept; exit 0."""
    root = neutral_dir / "repo"
    _write(root, "CODEOWNERS", "/legacy/\\\n/payments/ @payments-team\n")
    _write(root, "payments/sign.py", RSA_2048)
    _assert_reached(root, {"payments/sign.py"})
    code, report, _ = _check(capsys, root)
    assert code == 0
    rsa = _one(report, root, "payments/sign.py", RSA_ID, line=5)
    assert "owner:@payments-team" in rsa.get("references", [])


def test_codeowners_read_from_the_root_in_change_set_mode(capsys, neutral_dir) -> None:
    """§5.14: `CODEOWNERS` is always read from the real root, so a named-file
    run (which does not name CODEOWNERS) still carries the owner."""
    root = neutral_dir / "repo"
    _write(root, "CODEOWNERS", "/payments/ @payments-team\n")
    _write(root, "payments/sign.py", RSA_2048)
    _assert_reached(root, {"payments/sign.py"})
    code, report, _ = _check(capsys, root, str(root / "payments/sign.py"))
    assert code == 0
    assert report["selection"]["mode"] == "files"
    rsa = _one(report, root, "payments/sign.py", RSA_ID, line=5)
    assert "owner:@payments-team" in rsa.get("references", [])


def test_no_key_bytes_in_the_report(capsys, neutral_dir) -> None:
    """D20: a committed private key gives type and size only."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    root = neutral_dir / "repo"
    _write(root, "keys/signing.pem", pem)
    _assert_reached(root, {"keys/signing.pem"})
    code, report, text = _check(capsys, root, "--document")
    assert code == 0
    locations = {
        _rel(o["location"], root)
        for c in _document(report).get("components", [])
        for o in (c.get("evidence") or {}).get("occurrences", [])
    }
    assert "keys/signing.pem" in locations  # positive control: the key was inventoried
    body = "".join(pem.strip().splitlines()[1:-1])
    for i in range(0, len(body) - 16, 8):
        assert body[i:i + 16] not in text


# --- change-set mode reads lock files only when selected (§5.14) -----------------

POETRY_LOCK = (
    "[[package]]\n"
    'name = "cryptography"\n'
    'version = "42.0.5"\n'
    'description = "x"\n'
    "optional = false\n"
    'python-versions = ">=3.7"\n'
    "files = []\n"
    "\n"
    "[metadata]\n"
    'lock-version = "2.0"\n'
    'python-versions = "^3.12"\n'
    'content-hash = "' + "0" * 64 + '"\n'
)
CRYPTO_PURL = "pkg:pypi/cryptography@42.0.5"  # a prefix: qualifiers may follow


def _has_crypto_library(report: dict) -> bool:
    return any(str(c.get("purl", "")).startswith(CRYPTO_PURL)
               for c in _document(report).get("components", [])
               if c.get("type") == "library")


def test_lock_file_read_only_when_in_the_change_set(capsys, d29_repo) -> None:
    """Default mode lists the committed lock file's library; `--changed` with
    only `app/sign.py` staged does not read the lock file."""
    _write(d29_repo, "poetry.lock", POETRY_LOCK)
    _git(d29_repo, "add", "poetry.lock")
    _git(d29_repo, "commit", "-q", "-m", "lock", "--", "poetry.lock")  # sign.py stays staged
    _assert_reached(d29_repo, {"poetry.lock"})
    _, full, _ = _check(capsys, d29_repo, "--document")
    assert _has_crypto_library(full)  # positive control
    _, changed, _ = _check(capsys, d29_repo, "--changed", "--document")
    assert _scanned(changed, d29_repo) == {"app/sign.py"}
    assert not _has_crypto_library(changed)


# --- files_selected / files_skipped (§5.14) --------------------------------------


def test_unhandled_files_are_counted_not_listed(capsys, neutral_dir) -> None:
    """A file no CBOM reader handles is counted in `files_skipped`, and is in
    neither `scanned` nor `not_scanned`."""
    root = neutral_dir / "repo"
    _write(root, "app/legacy.py", RSA_2048)
    _write(root, "assets/logo.png", b"\x89PNG\r\n\x1a\n" + bytes(64))
    _assert_reached(root, {"app/legacy.py", "assets/logo.png"})
    code, report, _ = _check(capsys, root, str(root / "app/legacy.py"),
                             str(root / "assets/logo.png"))
    assert code == 0
    assert report["files_selected"] == 2
    assert _scanned(report, root) == {"app/legacy.py"}
    assert "assets/logo.png" not in _not_scanned(report, root)
    assert report["files_skipped"] == 1


# --- D19: nothing written under the root ------------------------------------------


@pytest.mark.parametrize("mode", [[], ["--changed"]], ids=["full", "changed"])
def test_check_writes_nothing_under_the_root(capsys, d29_repo, mode) -> None:
    before = _snapshot(d29_repo)
    code, _, _ = _check(capsys, d29_repo, "--document", *mode)
    assert code == 0
    assert _snapshot(d29_repo) == before
