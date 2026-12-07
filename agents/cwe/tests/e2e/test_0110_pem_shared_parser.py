"""Feature 0110 business test: the CWE secret scan reads PEM blocks with the shared parser.

The CWE agent had its own PEM regex; the CBOM agent's live scans found three flaws that the
shared parser (`shared.crypto.pem`) has fixed, so the CWE scan now uses it too:

* a private key after a list of BEGIN marker constants is reported at its own BEGIN line,
  not at the first constant (a block never holds another BEGIN marker, RFC 7468);
* a pair of marker constants with code between them (`BEGIN = "-----BEGIN PRIVATE KEY-----"`
  ... `END = "-----END PRIVATE KEY-----"`) is not a hardcoded key: its body holds no encoded
  material;
* a key written on one line with escaped `\\n` (JSON, a string literal) is reported with its
  material redacted from the snippet, as a multi-line key always was.
"""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from cwe_agent.skills.secret_scan import check_secrets
from shared.tools.file_scanner import clear_caches

PEM_CHECK = "cwe.secret_scan.pem."


def _key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                             ser.NoEncryption()).decode()


def _pem_rows(root: Path, name: str) -> list[dict]:
    clear_caches()
    try:
        rows = check_secrets(str(root))["findings"]
    finally:
        clear_caches()
    return [r for r in rows
            if r["check_id"].startswith(PEM_CHECK) and Path(r["file_path"]).name == name]


def test_a_key_after_marker_constants_is_reported_at_its_own_line(tmp_path: Path) -> None:
    head = ('LABELS = [\n'
            '    "-----BEGIN PRIVATE KEY-----",\n'
            '    "-----BEGIN RSA PRIVATE KEY-----",\n'
            ']\n'
            'KEY = """\n')
    key = _key_pem()
    (tmp_path / "keys.py").write_text(head + key + '"""\n')
    rows = _pem_rows(tmp_path, "keys.py")
    first = head.count("\n") + 1
    assert [(r["line_start"], r["line_end"]) for r in rows] == [
        (first, first + key.count("\n") - 1)]


def test_marker_constants_with_code_between_are_not_a_key(tmp_path: Path) -> None:
    (tmp_path / "pem.py").write_text(
        'BEGIN = "-----BEGIN PRIVATE KEY-----"\n'
        + "def load_private_key_from_environment_variable(name):\n"
          "    return os.environ[name]\n" * 2
        + 'END = "-----END PRIVATE KEY-----"\n')
    assert _pem_rows(tmp_path, "pem.py") == []


def test_an_escaped_one_line_key_is_redacted(tmp_path: Path) -> None:
    key = _key_pem()
    escaped = key.replace("\n", "\\n")
    (tmp_path / "settings.py").write_text(f'SIGNING_KEY = "{escaped}"\n')
    (row,) = _pem_rows(tmp_path, "settings.py")
    assert (row["line_start"], row["line_end"]) == (1, 1)
    material = key.splitlines()[1:-1]
    assert not any(line in row["code_snippet"] for line in material)
    assert "REDACTED" in row["code_snippet"]
