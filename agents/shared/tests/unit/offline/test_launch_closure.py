"""0110 §5.14 Launch (D1), §10.4 import closure and timing (D27, D29).

The Go client starts `<python> -I -c <BOOTSTRAP> <n> <dir_1> ... <dir_n> <args>`.
These tests run that exact launch in a child process with this interpreter:

- it works: exit 0 and a `vulture-check/1` JSON on stdout;
- the import closure stays light: none of fastapi, starlette, agents
  (openai-agents), openai, mcp, litellm is loaded by a real cbom run;
- a `shared/` package in the cwd is never imported (`-I`);
- timing relative to a baseline run of an empty selection in the same test:
  a 20-file change set (one lock file, one jar, one certificate) costs at most
  1 s more, a generated 2,000-file whole-repository run at most 10 s more [V];
- no AST worker process starts, and the child opens no network socket (D19);
  both are observed by an audit hook inside the child, with a control run
  proving the hook does record a subprocess.

The timing tests are explicitly timed tests (several child launches each).
"""

from __future__ import annotations

import datetime
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from tests.unit.offline._support import (
    BOOTSTRAP,
    CBOM_DIR,
    PLAIN,
    RSA_2048,
    SCHEMA,
    SHARED_DIR,
    assert_reached,
    child_env,
    git,
    init_repo,
    write,
)

FORBIDDEN = ("fastapi", "starlette", "agents", "openai", "mcp", "litellm")
AST_WORKER = "shared.ast._worker"
DIRS = [str(SHARED_DIR), str(CBOM_DIR)]


_PROBE = """\
import sys, json, atexit, socket
def _vulture_probe(ev, a):
    if ev == 'subprocess.Popen':
        open({popen!r}, 'a').write(repr(a[1]) + '\\n')
    elif ev == 'socket.getaddrinfo' or (
        ev == 'socket.connect' and a[0].family in (socket.AF_INET, socket.AF_INET6)
    ):
        open({net!r}, 'a').write(ev + ' ' + repr(a[1:]) + '\\n')
atexit.register(lambda: open({modules!r}, 'w').write(json.dumps(sorted(sys.modules))))
sys.addaudithook(_vulture_probe)
"""


def _launch(args: list[str], *, cwd: Path, probe_dir: Path | None = None,
            env: dict[str, str] | None = None):
    """The §5.14 launch. With `probe_dir`, observers are prepended to the
    bootstrap (the bootstrap itself is unchanged): an atexit hook that records
    `sys.modules`, and an audit hook that records every `subprocess.Popen` and
    every name lookup or IP connect (D19: the parent's socket guard does not
    reach the child)."""
    code = BOOTSTRAP
    if probe_dir is not None:
        code = _PROBE.format(
            popen=str(probe_dir / "popen.log"), net=str(probe_dir / "net.log"),
            modules=str(probe_dir / "modules.json"),
        ) + BOOTSTRAP
    argv = [sys.executable, "-I", "-c", code, str(len(DIRS)), *DIRS, *args]
    return subprocess.run(
        argv, cwd=str(cwd), env=env or child_env(), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=300,
    )


def _assert_no_network(probe: Path) -> None:
    log = probe / "net.log"
    assert not log.exists(), f"the check child used the network: {log.read_text()}"


def _loaded(probe: Path) -> list[str]:
    return json.loads((probe / "modules.json").read_text())


def _ok(proc) -> dict:
    assert proc.returncode == 0, proc.stderr[-4000:]
    report = json.loads(proc.stdout)
    assert report["schema"] == SCHEMA
    return report


def _crypto_repo(root: Path) -> Path:
    write(root, "app/sign.py", RSA_2048)
    write(root, "app/util.py", PLAIN)
    assert_reached(root, {"app/sign.py", "app/util.py"})
    return root


# --- the launch itself ----------------------------------------------------------


def test_bootstrap_launch_runs_check(neutral_dir) -> None:
    root = _crypto_repo(neutral_dir / "repo")
    report = _ok(_launch(["--types", "cbom", "--root", str(root)], cwd=neutral_dir))
    assert report["findings"], "a crypto repository must give findings"
    assert report["verdict"] == "pass"  # D9: alert-only by default


def test_launch_exit_code_passes_through(neutral_dir) -> None:
    root = _crypto_repo(neutral_dir / "repo")
    proc = _launch(["--types", "cbom", "--root", str(root), "--exit-on", "high"],
                   cwd=neutral_dir)
    assert proc.returncode == 1, proc.stderr[-4000:]
    assert json.loads(proc.stdout)["verdict"] == "blocked"


def test_launch_usage_error_exits_2(neutral_dir) -> None:
    proc = _launch(["--root", str(neutral_dir)], cwd=neutral_dir)
    assert proc.returncode == 2
    assert "pass --types (available: " in proc.stdout + proc.stderr


def test_cwd_and_pythonpath_decoys_are_not_imported(neutral_dir) -> None:
    """D1: neither the cwd nor `PYTHONPATH` reaches `sys.path`. The decoy
    `pathspec.py` stands for a dependency the run really imports (the walker
    reads the repo's `.gitignore` with it); without `-I` a `PYTHONPATH` or cwd
    copy would shadow the installed one. A `shared/` decoy rides along. This
    proves the launch form; the Go `pyruntime` tests prove Go uses it."""
    decoy = neutral_dir / "decoy"
    write(decoy, "pathspec.py", "raise SystemExit('DECOY pathspec imported')\n")
    write(decoy, "shared/__init__.py", "")
    write(decoy, "shared/offline/__init__.py", "")
    write(decoy, "shared/offline/check.py",
          "def main(argv):\n    print('DECOY')\n    return 0\n")
    root = _crypto_repo(neutral_dir / "repo")
    write(root, ".gitignore", "*.log\n")
    probe = neutral_dir / "probe"
    probe.mkdir()
    env = {**child_env(), "PYTHONPATH": str(decoy)}
    proc = _launch(["--types", "cbom", "--root", str(root)], cwd=decoy, probe_dir=probe,
                   env=env)
    assert "DECOY" not in proc.stdout + proc.stderr
    _ok(proc)
    assert "pathspec" in _loaded(probe)  # control: the shadowed module was imported


# --- import closure (D27) -------------------------------------------------------


def test_real_run_import_closure(neutral_dir) -> None:
    probe = neutral_dir / "probe"
    probe.mkdir()
    root = _crypto_repo(neutral_dir / "repo")
    report = _ok(_launch(["--types", "cbom", "--root", str(root), "--document"],
                         cwd=neutral_dir, probe_dir=probe))
    assert report["findings"]
    loaded = _loaded(probe)
    heavy = sorted(
        m for m in loaded if any(m == f or m.startswith(f + ".") for f in FORBIDDEN)
    )
    assert heavy == []
    assert "cbom_agent.offline_engine" in loaded
    _assert_no_network(probe)


def test_audit_hook_records_subprocesses(neutral_dir) -> None:
    """Control for the AST-worker and network assertions: `--changed` must run
    git, and the probe must see it, or "no worker started" would be vacuous."""
    probe = neutral_dir / "probe"
    probe.mkdir()
    root = init_repo(neutral_dir / "repo")
    write(root, "README.md", "# base\n")
    git(root, "add", "README.md")
    git(root, "commit", "-q", "-m", "base")
    write(root, "app/sign.py", RSA_2048)
    git(root, "add", "app/sign.py")
    proc = _launch(["--types", "cbom", "--root", str(root), "--changed"],
                   cwd=neutral_dir, probe_dir=probe)
    _ok(proc)
    assert "git" in (probe / "popen.log").read_text()
    _assert_no_ast_worker(probe)
    _assert_no_network(probe)


# --- timing (D29) ---------------------------------------------------------------


RUNS = 3  # best of N, for the baseline and the measured run alike


def _timed(args: list[str], cwd: Path, probe: Path) -> tuple[float, dict]:
    """Best of RUNS launches: one slow scheduler tick must not fail the test."""
    best, report = float("inf"), {}
    for _ in range(RUNS):
        start = time.perf_counter()
        proc = _launch(args, cwd=cwd, probe_dir=probe)
        elapsed = time.perf_counter() - start
        report = _ok(proc)
        best = min(best, elapsed)
    return best, report


def _baseline(neutral_dir: Path, probe: Path) -> float:
    empty = neutral_dir / "empty"
    empty.mkdir(exist_ok=True)
    return _timed(["--types", "cbom", "--root", str(empty)], neutral_dir, probe)[0]


def _jar(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr(
            "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties",
            "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78\n",
        )
        jar.writestr("org/bouncycastle/Dummy.class", b"\xca\xfe\xba\xbe")


def _certificate_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vulture-test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


PACKAGE_LOCK = json.dumps({
    "name": "app", "lockfileVersion": 3, "requires": True,
    "packages": {
        "": {"name": "app", "dependencies": {"node-forge": "^1.3.1"}},
        "node_modules/node-forge": {"version": "1.3.1"},
    },
})
GO_ECDSA = (
    "package keys\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n"
    "\t\"crypto/rand\"\n)\n\nfunc New() {\n"
    "\tecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n}\n"
)


def _change_set(root: Path) -> list[str]:
    files = [
        write(root, "package-lock.json", PACKAGE_LOCK),
        write(root, "certs/server.pem", _certificate_pem()),
    ]
    _jar(root / "lib/bcprov.jar")
    files.append(root / "lib/bcprov.jar")
    for i in range(17):
        body = (RSA_2048, GO_ECDSA, PLAIN)[i % 3]
        ext = ".go" if body is GO_ECDSA else ".py"
        files.append(write(root, f"src/m{i}{ext}", body))
    assert len(files) == 20
    assert_reached(root, {p.relative_to(root).as_posix() for p in files})
    return [str(p) for p in files]


def test_change_set_costs_at_most_one_second_over_baseline(neutral_dir) -> None:
    probe = neutral_dir / "probe"
    probe.mkdir()
    root = neutral_dir / "repo"
    named = _change_set(root)
    base = _baseline(neutral_dir, probe)
    elapsed, report = _timed(["--types", "cbom", "--root", str(root), *named],
                             neutral_dir, probe)
    assert report["selection"]["mode"] == "files"
    assert report["findings"]
    assert elapsed - base <= 1.0, f"change set {elapsed:.2f}s vs baseline {base:.2f}s"
    _assert_no_ast_worker(probe)
    _assert_no_network(probe)


def _whole_tree(root: Path, count: int = 2000) -> None:
    bodies = (PLAIN, PLAIN, PLAIN, RSA_2048, GO_ECDSA)
    for i in range(count):
        body = bodies[i % len(bodies)]
        ext = ".go" if body is GO_ECDSA else ".py"
        write(root, f"pkg{i % 40}/mod{i}{ext}", body)


def test_whole_repository_costs_at_most_ten_seconds_over_baseline(neutral_dir) -> None:
    probe = neutral_dir / "probe"
    probe.mkdir()
    root = neutral_dir / "repo"
    _whole_tree(root)
    base = _baseline(neutral_dir, probe)
    elapsed, report = _timed(["--types", "cbom", "--root", str(root)], neutral_dir, probe)
    assert report["selection"]["mode"] == "full"
    assert len(report["scanned"]) == 2000
    assert elapsed - base <= 10.0, f"whole tree {elapsed:.2f}s vs baseline {base:.2f}s"
    _assert_no_ast_worker(probe)
    _assert_no_network(probe)


def _assert_no_ast_worker(probe: Path) -> None:
    log = probe / "popen.log"
    spawned = log.read_text() if log.exists() else ""
    assert AST_WORKER not in spawned
