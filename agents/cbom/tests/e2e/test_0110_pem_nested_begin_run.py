"""Feature 0110 business test: PEM marker constants are not a certificate, end to end.

Shape of a live scan of a Rust PEM parser (pqhunter `crates/pqchunter-certs/src/lib.rs`): a
list of BEGIN marker constants, code, then tests holding a truncated block and a whole
certificate. The run reports one certificate, the whole one, at its own line and typed from
its key; the marker list and the truncated block give no finding and no `incomplete_sources`
entry, because a PEM block never holds another BEGIN marker.
"""

from __future__ import annotations

import datetime
from pathlib import Path

from _agent_events import leaves, rel_path, result_of, run_agent, source_for
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REL = "crates/certs/src/lib.rs"


def _cert_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(ser.Encoding.PEM).decode()


def _source() -> tuple[str, int]:
    head = ('const PEM_LABELS: [&[u8]; 3] = [\n'
            '    b"-----BEGIN CERTIFICATE-----",\n'
            '    b"-----BEGIN TRUSTED CERTIFICATE-----",\n'
            '    b"-----BEGIN PKCS7-----",\n'
            '];\n'
            '\n'
            'fn authority_key_identifier(der: &[u8]) -> Vec<u8> {\n'
            '    let mut out = Vec::new();\n'
            '    out\n'
            '}\n'
            '\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    const TRUNCATED: &str = "-----BEGIN CERTIFICATE-----\\nAAAA\\n";\n'
            '    const WHOLE: &str = "\n')
    return head + _cert_pem() + '";\n}\n', head.count("\n") + 1


def test_marker_constants_and_a_truncated_block_give_no_certificate(neutral_dir: Path) -> None:
    root = neutral_dir / "repo"
    (root / REL).parent.mkdir(parents=True)
    text, whole_line = _source()
    (root / REL).write_text(text)
    result = result_of(run_agent(root))
    certs = [f for f in leaves(result["findings"])
             if rel_path(root, f["file_path"]) == REL and f["title"].startswith("Certificate")]
    assert [(f["line_start"], f["title"].split(",")[0]) for f in certs] == [
        (whole_line, "Certificate: RSA-2048 key")]
    assert source_for(result, REL) == []
