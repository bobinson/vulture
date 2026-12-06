"""Feature 0110 business test: the PEM shapes of a live OpenStack 2025.1 scan, end to end.

A run over a tree holding them reports no finding and no `incomplete_sources` entry for a
PEM marker that has no encoded body (string constants, a regex, placeholder text); it types
a legacy encrypted RSA key as RSA (its size unread, so its `encrypted` entry stays); and it
still lists truncated material as `unknown`. A run with no source path is refused.
"""

from __future__ import annotations

import contextvars
import importlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from _agent_events import (
    error_lines,
    leaves,
    of,
    parse_chunks,
    rel_path,
    result_of,
    run_agent,
    source_for,
)

MARKERS = {
    "barbican/dogtag.py": ('CERT_HEADER = "-----BEGIN CERTIFICATE-----"\n'
                           'CERT_FOOTER = "-----END CERTIFICATE-----"\n'),
    "octavia/cert_parser.py": ("X509_BEG = b'-----BEGIN CERTIFICATE-----'\n"
                               "X509_END = b'-----END CERTIFICATE-----'\n"),
    "cinder/ds8k.py": ('_PEM_RE = re.compile(u"""-----BEGIN CERTIFICATE-----\\r?\n'
                       '.+?\\r?-----END CERTIFICATE-----\\r?\\n?""", re.DOTALL)\n'),
    "manila/driver.rst": ("      -----BEGIN CERTIFICATE-----\n"
                          "      the cert contents are here\n"
                          "      -----END CERTIFICATE-----\n"),
}
TRUNCATED = ('{"pem":"-----BEGIN CERTIFICATE-----\\nMIICzDCCAbSgAwIBAgIQOOkVcEN7TNa9E80GoUs4xDAN'
             'BgkqhkiG9w0BAQsFADAO\\n-----END CERTIFICATE-----\\n"}\n')
LEGACY = "octavia/certs/private/server_ca.key.pem"


def _tree(root: Path) -> None:
    for rel, text in MARKERS.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    (root / "magnum/ca-show-resp.json").parent.mkdir(parents=True)
    (root / "magnum/ca-show-resp.json").write_text(TRUNCATED)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (root / LEGACY).parent.mkdir(parents=True)
    (root / LEGACY).write_bytes(key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.BestAvailableEncryption(b"pw")))


def test_openstack_pem_shapes(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    root.mkdir()
    _tree(root)
    result = result_of(run_agent(root))
    by_file: dict[str, list[dict]] = {}
    for f in leaves(result["findings"]):
        by_file.setdefault(rel_path(root, f["file_path"]), []).append(f)
    for rel in MARKERS:
        assert rel not in by_file, (rel, [f["title"] for f in by_file[rel]])
        assert source_for(result, rel) == []
    (legacy,) = by_file[LEGACY]
    assert legacy["title"].startswith("RSA"), legacy["title"]
    assert [s["reason"] for s in source_for(result, LEGACY)] == ["encrypted"]
    assert [s["reason"] for s in source_for(result, "magnum/ca-show-resp.json")] == ["parse_error"]


def test_a_run_without_a_source_is_refused() -> None:
    agent = importlib.import_module("cbom_agent.agent")
    chunks = contextvars.Context().run(lambda: list(agent.run_audit("r-empty", "", {}, None)))
    events = parse_chunks(chunks)
    assert of(events, "result") == []
    assert len(error_lines(events)) == 1
    assert of(events, "agent_end") == [{"run_id": "r-empty", "status": "failed"}]
