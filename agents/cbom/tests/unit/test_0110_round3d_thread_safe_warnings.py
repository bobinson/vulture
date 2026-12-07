"""0110 round 3d, item 3 (RED): silencing a certificate's deprecation warning is thread safe.

Round 3b silenced `CryptographyDeprecationWarning` with `warnings.catch_warnings()` around
each certificate load (`keys.quiet_deprecation`). `catch_warnings` swaps the PROCESS-wide
filter list for the time of the block, so while one thread loads a certificate:
- a `CryptographyDeprecationWarning` that ANOTHER thread raises from its own code is ignored
  too (lost), because the swapped list ignores the category for every module;
- two loads in parallel restore each other's saved lists in the wrong order, so a load's own
  warning can leak to the caller, or the "ignore" can outlive the block.
Two scans in parallel happen in production: the skill thread pool and concurrent audits.

Pinned, in a FRESH interpreter (a subprocess: `cbom_agent.core.keys` is imported at the top,
outside any `catch_warnings`, as the agent and `vulture check` import it; under pytest the
module is imported during collection, whose own `catch_warnings` would hide what is pinned):
- parked: a thread is held INSIDE a certificate load while the main thread raises a
  `CryptographyDeprecationWarning` from another module (`probe_other`), one from a module
  whose name only starts like the agent's (`cbom_agent.core.keys_x`, so the silencing is
  narrowed to the one module, not a prefix) and a `UserWarning`: all three reach the caller;
- stress: several threads load the bad-serial certificate (PEM and DER) while other threads
  raise their own `CryptographyDeprecationWarning`s (from another module) and `UserWarning`s,
  each with its own text: none of theirs is lost, none raised by the agent's loading reaches
  the caller, every certificate is still listed, and the filter list holds the same entries
  before, during and after (nothing is toggled at runtime); the parked case pins the same
  without a race: the list seen while a load is held is the caller's.

Guard (passes today, must keep passing): a fresh process that loads the bad-serial
certificate (PEM and DER) and a public key (which types FFDH keys, another deprecation)
writes nothing to stderr.

[V] The caller records with one `catch_warnings(record=True)` entered before the threads
start and left after they join, and `simplefilter("always", append=True)` (appended, so a
filter the agent installs at import stays ahead of it; "always" so no message is dropped as
a repeat). The certificate is the one of test_0110_round3b_quiet_warnings.py: built at test
time, its serial patched negative in the DER bytes. In the parked case the certificate is a
valid one (the test's own wrapper around the loader would be the frame a warning is
attributed to). Not pinned: how the silencing is installed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = r'''
import base64, datetime, json, sys, threading, warnings
from pathlib import Path

from cbom_agent.core import keys  # imported first, outside any catch_warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID

POSITIVE = bytes([0x02, 0x03, 0x5A, 0x3C, 0x7E])
NEGATIVE = bytes([0x02, 0x03, 0xDA, 0x3C, 0x7E])


def _der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "round3d")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(0x5A3C7E)
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert.public_bytes(serialization.Encoding.DER), public.decode()


def _pem(der):
    body = base64.b64encode(der).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return "-----BEGIN CERTIFICATE-----\n" + lines + "\n-----END CERTIFICATE-----\n"


GOOD_DER, PUBLIC_PEM = _der()
assert GOOD_DER.count(POSITIVE) == 1
BAD_DER = GOOD_DER.replace(POSITIVE, NEGATIVE)
GOOD_PEM, BAD_PEM = _pem(GOOD_DER), _pem(BAD_DER)
WORK = Path(sys.argv[2])
DER_PATH = WORK / "negative.der"
DER_PATH.write_bytes(BAD_DER)


def _emitter(module):
    space = {"__name__": module, "warnings": warnings, "C": CryptographyDeprecationWarning}
    exec("def emit(text):\n    warnings.warn(text, C, stacklevel=1)\n", space)
    return space["emit"]


OTHER = _emitter("probe_other")
KEYS_X = _emitter("cbom_agent.core.keys_x")


def _certs(found):
    return sum(1 for item in found.items if item.source_kind == "certificate")


def quiet():
    listed = _certs(keys.scan_pem_text(BAD_PEM, "certs/negative.pem"))
    listed += _certs(keys.scan_key_file(DER_PATH, "certs/negative.der"))
    publics = len(keys.scan_pem_text(PUBLIC_PEM, "keys/ec.pub").items)
    return {"listed": listed, "publics": publics}


def parked():
    real = x509.load_pem_x509_certificate
    entered, release = threading.Event(), threading.Event()

    def held(data, *args):
        entered.set()
        release.wait(20)
        return real(data, *args)

    x509.load_pem_x509_certificate = held
    found = []
    before = list(warnings.filters)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", append=True)
        ready = list(warnings.filters)
        loader = threading.Thread(target=lambda: found.append(
            keys.scan_pem_text(GOOD_PEM, "certs/good.pem")))
        loader.start()
        held_inside = entered.wait(20)
        while_held = list(warnings.filters)
        OTHER("probe-other-parked")
        KEYS_X("probe-keys-x-parked")
        warnings.warn("probe-user-parked", UserWarning, stacklevel=1)
        release.set()
        loader.join(30)
    return {"held_inside": held_inside, "listed": sum(map(_certs, found)),
            "recorded": sorted(str(w.message) for w in caught),
            "filters_untouched_while_held": while_held == ready,
            "filters_restored": warnings.filters == before}


LOADERS, ROUNDS, EMITTERS, EACH = 6, 25, 3, 150


def _load(counts):
    for _ in range(ROUNDS):
        counts.append(_certs(keys.scan_pem_text(BAD_PEM, "certs/negative.pem")))
        counts.append(_certs(keys.scan_key_file(DER_PATH, "certs/negative.der")))


def _emit(index):
    for n in range(EACH):
        OTHER(f"probe-other-{index}-{n}")
        warnings.warn(f"probe-user-{index}-{n}", UserWarning, stacklevel=1)


def stress():
    sys.setswitchinterval(1e-6)
    counts = []
    threads = [threading.Thread(target=_load, args=(counts,)) for _ in range(LOADERS)]
    threads += [threading.Thread(target=_emit, args=(i,)) for i in range(EMITTERS)]
    before = list(warnings.filters)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", append=True)
        during = list(warnings.filters)
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        after = list(warnings.filters)
    expected = {f"probe-{kind}-{i}-{n}" for kind in ("other", "user")
                for i in range(EMITTERS) for n in range(EACH)}
    recorded = {str(w.message) for w in caught}
    leaked = sorted({f"{w.category.__name__} {Path(w.filename).name}: {w.message}"
                     for w in caught if str(w.message) not in expected})
    return {"lost": len(expected - recorded), "expected": len(expected), "leaked": leaked,
            "filters_stable": during == after, "filters_restored": warnings.filters == before,
            "listed": sum(counts), "loads": LOADERS * ROUNDS * 2}


print(json.dumps({"quiet": quiet, "parked": parked, "stress": stress}[sys.argv[1]]()))
'''


def _run(mode: str, work: Path) -> tuple[dict[str, Any], str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONWARNINGS"}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    done = subprocess.run([sys.executable, "-c", SCRIPT, mode, str(work)], cwd=work, env=env,
                          capture_output=True, text=True, timeout=240, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1]), done.stderr


def test_parked_load_other_threads_warnings_are_not_lost(neutral_dir: Path) -> None:
    out, _ = _run("parked", neutral_dir)
    assert (out["held_inside"], out["listed"]) == (True, 1), out  # control
    assert out["recorded"] == ["probe-keys-x-parked", "probe-other-parked",
                               "probe-user-parked"], out
    assert out["filters_restored"], out


def test_parked_load_the_filters_are_not_toggled(neutral_dir: Path) -> None:
    """The filter list seen while a load is in progress is the caller's own: nothing is
    installed or removed around a load."""
    out, _ = _run("parked", neutral_dir)
    assert out["held_inside"], out  # control
    assert out["filters_untouched_while_held"], out


@pytest.fixture(scope="module")
def stressed(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    out, _ = _run("stress", tmp_path_factory.mktemp("cbom-round3d"))
    return out


def test_stress_every_certificate_is_listed(stressed: dict[str, Any]) -> None:
    assert stressed["listed"] == stressed["loads"], stressed  # control


def test_stress_no_other_threads_warning_is_lost(stressed: dict[str, Any]) -> None:
    assert stressed["lost"] == 0, stressed


def test_stress_no_warning_of_the_agents_loading_reaches_the_caller(
    stressed: dict[str, Any],
) -> None:
    assert stressed["leaked"] == [], stressed["leaked"][:5]


def test_stress_the_filters_are_never_toggled(stressed: dict[str, Any]) -> None:
    assert (stressed["filters_stable"], stressed["filters_restored"]) == (True, True), stressed


# --------------------------------------------------------------------------- guard


def test_guard_a_fresh_process_writes_no_warning(neutral_dir: Path) -> None:
    out, stderr = _run("quiet", neutral_dir)
    assert (out["listed"], out["publics"]) == (2, 1), out  # control
    assert "Warning" not in stderr, stderr
