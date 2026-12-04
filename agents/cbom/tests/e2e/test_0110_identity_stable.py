"""0110 round 3c, D36 (RED): an inferred fact never moves a finding's identity.

Lineage finds a stored row by fingerprint: v2 = `check_id|path|category|agent`, v1 =
`title|path|category|agent` (the line is not hashed). Round 3 let `check_id`, `category` and
`title` follow an inferred use, so a change in ANOTHER file (a signing call added or removed,
a key file named, mixed evidence) gave the key a new identity: the old row closed as fixed,
or kept its triage orphaned, and a new open row was minted. Pinned here, on the assembled
output of real scans:

- Main invariant: on every fixture, the multiset of `(check_id, category, title, file_path,
  line_start)` with inference ON equals the one with inference OFF (`assemble`'s `infer`
  replaced by one that yields each item unchanged with an empty `Inferred`). No finding
  appears, vanishes or changes identity because of another line. Run with the default
  config and with `finding_functions=("key_establishment",)`, where an inferred signature
  would otherwise drop the finding of a key-only line. Fixtures cover every inference kind in
  the code: use from the same file, the same directory, a file naming a key file
  (`inferred_ref`), call over label, `x509.CreateCertificate` and Python
  `CertificateBuilder.sign`, mixed evidence (default kept), the curve of ECDSA and EdDSA, and
  a repository with no inference at all. Live controls: inference ON records an inference on
  every fixture expected to infer and none on the others, and on every fixture expected to
  infer it changes the severity or description of at least one finding (or drops one), so
  the comparison is never vacuous; OFF records none; the OFF run raises at least one finding.
  The ECDSA / EdDSA fixtures (signatures only, nothing key-establishment) run with the
  default config only: under `finding_functions=("key_establishment",)` both runs raise
  nothing and the comparison would be empty.
- Transitions (state A: the key alone; B: plus evidence in another file or below the key;
  C: plus a second, disagreeing use): the key finding exists in every state; its
  `(check_id, category, title, file_path)` is identical across A/B/C; its title is
  `<label> key` ("RSA-2048 key"); its severity follows the use (looked up in the policy:
  key establishment in A and C, signature in B); its description states the use: inferred,
  citing the evidence (B), or "not shown in the code" with the safe default (A, C). Every
  finding of a file that is unchanged between two states keeps its identity, line included.
- SARIF: `vulture-ci check --types cbom --output sarif` on one root in state A, then B:
  the key's `ruleId` and `partialFingerprints["vultureFingerprint/v2"]` are equal.

[V] The OFF run patches `cbom_agent.core.assemble.infer` and so pins its contract: an
iterable of `(item, Inferred)`, `Inferred()` meaning nothing inferred. The SARIF test builds
the Go CLI (`cli/`) into a temp checkout whose `backend` / `agents` are symlinks to this one,
so the runtime resolves to this checkout's agents; it is skipped when no `go` is on PATH.

Fixtures reuse the constants of the frozen round 2/3/3b tests (imported, not copied). Every
tree is written into the neutral temp dir (D4).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from _round3b import KE, SIG, go, write
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from unit.test_0110_round2_curve import SIGN, VERIFY
from unit.test_0110_round3_eddsa_curve import EDDSA_GO, GEN_GO, KEYS_GO, VC_GO
from unit.test_0110_round3_use_inference import MIXED
from unit.test_0110_round3b_call_evidence import (
    AUTH_TS,
    AUTH_TS_TEXT,
    JWT_PUB,
    KEYSTORE,
    KEYSTORE_GO,
    KEYSTORE_PG,
    KEYSTORE_PG_GO,
    OAUTH_JWT,
    OAUTH_JWT_GO,
    SAME_FILE,
    STORE,
    STORE_GO,
    _file,
)
from unit.test_0110_round3b_create_certificate import (
    ACME,
    ACME_GO,
    GO_SIGNERS,
    PY_CHAINED,
    PY_ONE_LINE,
)

import cbom_agent.core.assemble as assemble_module
from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.infer import Inferred
from cbom_agent.core.policy import load_policy
from e2e.test_check_engine import ED25519, RSA_2048
from shared.tools.file_scanner import clear_caches, tree_files

INFERENCE_PROPS = frozenset({"vulture:function_source", "vulture:parameter_source"})
REPO = Path(__file__).resolve().parents[4]
Files = Mapping[str, str | bytes]

# --------------------------------------------------------------------------- helpers


@cache
def _public_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def _no_inference(items: Iterable[Any], refs: Any = None) -> Iterator[tuple[Any, Inferred]]:
    """`infer` with nothing inferred: every item as read on its line."""
    for item in items:
        yield item, Inferred()


def _scan(root: Path, config: CbomConfig | None = None) -> tuple[Any, Any]:
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete", config=config)


def _scan_off(root: Path, monkeypatch: pytest.MonkeyPatch,
              config: CbomConfig | None = None) -> tuple[Any, Any]:
    with monkeypatch.context() as patch:
        patch.setattr(assemble_module, "infer", _no_inference)
        return _scan(root, config)


def _identity(finding: dict) -> tuple[str, str, str, str]:
    return finding["check_id"], finding["category"], finding["title"], finding["file_path"]


def _identities(out: Any, paths: frozenset[str] | None = None) -> Counter:
    return Counter((*_identity(f), f["line_start"]) for f in out.findings
                   if paths is None or f["file_path"] in paths)


def _inference_props(doc: dict) -> list[str]:
    return [str(p.get("value")) for c in doc.get("components", [])
            for p in c.get("properties", []) or [] if p.get("name") in INFERENCE_PROPS]


# --------------------------------------------------------------------------- fixtures


def _reader(key: str, *body: str) -> str:
    return go(f'pem, _ := os.ReadFile("{key}")', *body, package="main")


SIGN_GO = "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])"
ENCRYPT_GO = "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)"
JWT_CALL_GO = "tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)"
RSA_KEY_GO = "priv, _ := rsa.GenerateKey(rand.Reader, 2048)"
ECDSA_KEY_GO = "key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"

# name -> (files, whether inference ON records an inference)
FIXTURES: dict[str, tuple[Callable[[], Files], bool]] = {
    **{f"call-over-label-{cid}": ((lambda r=rel, a=(lab, key, call): {r: _file(r, *a)}), True)
       for cid, rel, lab, key, call in SAME_FILE},
    "same-directory-catalyst": (lambda: {KEYSTORE: KEYSTORE_GO, KEYSTORE_PG: KEYSTORE_PG_GO,
                                         OAUTH_JWT: OAUTH_JWT_GO}, True),
    "label-only": (lambda: {STORE: STORE_GO}, True),
    "ref-key-file-jwt-pub": (lambda: {AUTH_TS: AUTH_TS_TEXT, JWT_PUB: _public_pem()}, True),
    "ref-key-file-go": (lambda: {JWT_PUB: _public_pem(),
                                 "cmd/sign/main.go": _reader(JWT_PUB, SIGN_GO)}, True),
    "ref-disagree": (lambda: {JWT_PUB: _public_pem(),
                              "cmd/sign/main.go": _reader(JWT_PUB, SIGN_GO),
                              "cmd/wrap/main.go": _reader(JWT_PUB, ENCRYPT_GO)}, False),
    "create-certificate-acme": (lambda: {ACME: ACME_GO}, True),
    **{f"create-certificate-{cid}": ((lambda a=(key, call): {
        "internal/pki/issue.go": go(*a, package="pki")}), True)
       for cid, key, call in GO_SIGNERS},
    "python-builder-chained": (lambda: {"app/ca.py": PY_CHAINED}, True),
    "python-builder-one-line": (lambda: {"app/ca.py": PY_ONE_LINE}, True),
    **{f"mixed-{where}": ((lambda f=files: dict(f)), False) for where, files, _ in MIXED},
    "ecdsa-curve-from-label": (lambda: {"broker/token/es256.go": go(
        'alg := "ES256"', SIGN, VERIFY, package="token")}, True),
    "ecdsa-curve-from-key": (lambda: {"broker/token/es256.go": go(
        ECDSA_KEY_GO, SIGN, package="token")}, True),
    "eddsa-curve-file": (lambda: {"internal/identity/vc/vc.go": go(GEN_GO, EDDSA_GO,
                                                                   package="vc")}, True),
    "eddsa-curve-directory": (lambda: {"internal/identity/vc/vc.go": VC_GO,
                                       "internal/identity/vc/keys.go": KEYS_GO}, True),
    "no-inference": (lambda: {"app/keys.py": RSA_2048, "app/sign.py": ED25519}, False),
}
CONFIGS = {"default": None, "key-establishment-only": CbomConfig(
    finding_functions=("key_establishment",))}
SIGNATURE_ONLY = frozenset(name for name in FIXTURES if "-curve-" in name)
CASES = [(name, config) for name in FIXTURES for config in CONFIGS
         if config == "default" or name not in SIGNATURE_ONLY]


def _shown(out: Any) -> dict[tuple[str, int], set[tuple[str, str]]]:
    """What each finding line shows besides its identity: severity and description."""
    shown: dict[tuple[str, int], set[tuple[str, str]]] = {}
    for f in out.findings:
        shown.setdefault((f["file_path"], f["line_start"]), set()).add(
            (f["severity"], f["description"]))
    return shown


def _reached(on: Any, off: Any) -> bool:
    """Inference reached a finding: some line's severity or description differs, or a
    line has a finding in one run only."""
    a, b = _shown(on), _shown(off)
    return any(a.get(place) != b.get(place) for place in a.keys() | b.keys())


@pytest.mark.parametrize(("name", "config"), CASES, ids=[f"{n}-{c}" for n, c in CASES])
def test_inference_never_changes_the_identity_set(
    neutral_dir: Path, monkeypatch: pytest.MonkeyPatch, name: str, config: str,
) -> None:
    files, infers = FIXTURES[name]
    root = write(neutral_dir, files())
    _, on = _scan(root, CONFIGS[config])
    _, off = _scan_off(root, monkeypatch, CONFIGS[config])
    # live controls: the patch removes every inference; ON infers exactly where expected,
    # and where it infers, the inference reaches a finding (the comparison is not vacuous)
    assert _inference_props(off.document) == [], _inference_props(off.document)
    assert bool(_inference_props(on.document)) is infers, _inference_props(on.document)
    assert off.findings, name  # the fixture raises something to compare
    if infers:
        assert _reached(on, off), (name, on.findings)
    assert _identities(on) == _identities(off), (
        sorted(_identities(on).elements()), sorted(_identities(off).elements()))


# --------------------------------------------------------------------------- transitions

# (id, key file, its line, state A files, B adds, C adds, evidence (path, line) in B)
KEY_GO = "internal/auth/keys.go"
TRANSITIONS: dict[str, tuple[str, int, Callable[[], Files], Files, Files, tuple[str, int]]] = {
    "same-directory": (KEY_GO, 4, lambda: {KEY_GO: go(RSA_KEY_GO)},
                       {"internal/auth/token.go": go(JWT_CALL_GO)},
                       {"internal/auth/wrap.go": go(ENCRYPT_GO)},
                       ("internal/auth/token.go", 4)),
    "key-file-named": (JWT_PUB, 1, lambda: {JWT_PUB: _public_pem()},
                       {"cmd/sign/main.go": _reader(JWT_PUB, SIGN_GO)},
                       {"cmd/wrap/main.go": _reader(JWT_PUB, ENCRYPT_GO)},
                       ("cmd/sign/main.go", 5)),
    "directory-label-then-call": (KEY_GO, 4, lambda: {KEY_GO: go(RSA_KEY_GO)},
                                  {"internal/auth/token.go": go('alg := "RS256"')},
                                  {"internal/auth/wrap.go": go(ENCRYPT_GO)},
                                  ("internal/auth/token.go", 4)),
}
STATES = ("A", "B", "C")


def _states(spec: tuple) -> dict[str, dict[str, str | bytes]]:
    _, _, base, more_b, more_c, _ = spec
    a = dict(base())
    b = {**a, **more_b}
    return {"A": a, "B": b, "C": {**b, **more_c}}


def _key_finding(out: Any, rel: str, line: int) -> dict:
    found = [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line
             and f["check_id"].endswith(".rsa")]
    assert len(found) == 1, [(f["file_path"], f["line_start"], f["check_id"])
                             for f in out.findings]
    return found[0]


def _severity(inv: Any, rel: str, line: int, function: str) -> str:
    item = next(i for i in inv.items if (i.path, i.line, i.family) == (rel, line, "rsa"))
    return load_policy().assess(replace(item, function=function)).verdict.severity


@pytest.mark.parametrize("name", list(TRANSITIONS), ids=list(TRANSITIONS))
def test_the_key_keeps_its_identity_across_states(neutral_dir: Path, name: str) -> None:
    spec = TRANSITIONS[name]
    rel, line, evidence = spec[0], spec[1], spec[5]
    scans = {s: _scan(write(neutral_dir, files, f"repo-{s}"))
             for s, files in _states(spec).items()}
    keys = {s: _key_finding(out, rel, line) for s, (_, out) in scans.items()}
    # severity follows the use (policy lookup; the two must differ for the test to mean it)
    wanted = {s: _severity(scans[s][0], rel, line, SIG if s == "B" else KE) for s in STATES}
    assert wanted["A"] != wanted["B"], wanted
    assert {s: keys[s]["severity"] for s in STATES} == wanted, keys
    # (b) the title of a key whose use is not on its line
    assert {s: keys[s]["title"] for s in STATES} == dict.fromkeys(STATES, "RSA-2048 key"), keys
    # identity
    assert {_identity(k) for k in keys.values()} == {_identity(keys["A"])}, keys
    # (c) the description states the use in every state
    cited = f"use inferred from {evidence[0]}:{evidence[1]}"
    assert cited in keys["B"]["description"].lower(), keys["B"]["description"]
    for s in ("A", "C"):
        assert "not shown in the code" in keys[s]["description"].lower(), keys[s]["description"]


@pytest.mark.parametrize("name", list(TRANSITIONS), ids=list(TRANSITIONS))
def test_findings_of_unchanged_files_keep_their_identity(neutral_dir: Path, name: str) -> None:
    states = _states(TRANSITIONS[name])
    outs = {s: _scan(write(neutral_dir, files, f"repo-{s}"))[1] for s, files in states.items()}
    for before, after in (("A", "B"), ("B", "C"), ("A", "C")):
        paths = frozenset(states[before])
        assert _identities(outs[after], paths) == _identities(outs[before], paths), (before, after)


def test_same_file_evidence_below_the_key_keeps_its_identity(neutral_dir: Path) -> None:
    """The evidence lands below the key, in its own file: the key's line does not move."""
    scans = {s: _scan(write(neutral_dir, {KEY_GO: go(*body)}, f"repo-{s}"))
             for s, body in (("A", (RSA_KEY_GO,)), ("B", (RSA_KEY_GO, SIGN_GO)),
                             ("C", (RSA_KEY_GO, SIGN_GO, ENCRYPT_GO)))}
    keys = {s: _key_finding(out, KEY_GO, 4) for s, (_, out) in scans.items()}
    assert {_identity(k) for k in keys.values()} == {_identity(keys["A"])}, keys
    assert keys["A"]["title"] == "RSA-2048 key", keys["A"]
    # control: the use was inferred in B (the severity moved, the call is cited)
    assert keys["B"]["severity"] != keys["A"]["severity"], keys
    assert f"use inferred from {KEY_GO}:5" in keys["B"]["description"].lower(), keys["B"]
    assert keys["A"]["severity"] == _severity(scans["A"][0], KEY_GO, 4, KE), keys["A"]
    assert keys["B"]["severity"] == _severity(scans["B"][0], KEY_GO, 4, SIG), keys["B"]
    assert keys["C"]["severity"] == _severity(scans["C"][0], KEY_GO, 4, KE), keys["C"]


# --------------------------------------------------------------------------- SARIF


@pytest.fixture(scope="module")
def cli() -> Iterator[Path]:
    """The Go CLI built from this checkout into a temp checkout of symlinks, so the runtime
    it resolves is this checkout's `agents` (never a native install)."""
    go_bin = shutil.which("go")
    if go_bin is None:
        pytest.skip("no Go toolchain on PATH: the SARIF renderer is Go")
    base = Path(tempfile.mkdtemp(prefix="cbomcli-"))
    try:
        for part in ("backend", "agents"):
            (base / part).symlink_to(REPO / part)
        exe = base / "bin" / "vulture-ci"
        proc = subprocess.run([go_bin, "build", "-o", str(exe), "."], cwd=REPO / "cli",
                              capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, proc.stderr[-2000:]
        yield exe
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("VULTURE_")}
    return {**env, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def _sarif_key(exe: Path, root: Path, rel: str, line: int) -> dict:
    proc = subprocess.run([str(exe), "check", "--types", "cbom", "--root", str(root),
                           "--output", "sarif"], capture_output=True, text=True, timeout=600,
                          env=_child_env(), cwd=root)
    assert proc.returncode == 0, proc.stderr[-2000:]
    results = json.loads(proc.stdout)["runs"][0]["results"]
    found = [r for r in results if r["ruleId"].endswith(".rsa") and any(
        loc["physicalLocation"]["artifactLocation"]["uri"] == rel
        and loc["physicalLocation"]["region"]["startLine"] == line for loc in r["locations"])]
    assert len(found) == 1, results
    return found[0]


def test_sarif_rule_and_fingerprint_survive_evidence_in_another_file(
    neutral_dir: Path, cli: Path,
) -> None:
    spec = TRANSITIONS["same-directory"]
    states = _states(spec)
    root = write(neutral_dir, states["A"])
    a = _sarif_key(cli, root, KEY_GO, 4)
    write(neutral_dir, states["B"])  # the same root: the token file is added
    b = _sarif_key(cli, root, KEY_GO, 4)
    assert b["level"] != a["level"], (a, b)  # control: the use was inferred in B
    assert b["ruleId"] == a["ruleId"], (a["ruleId"], b["ruleId"])
    fp = "vultureFingerprint/v2"
    assert b["partialFingerprints"][fp] == a["partialFingerprints"][fp], (a, b)
