"""PEM-encoded private-key block detector.

Detects ``-----BEGIN ... PRIVATE KEY-----`` blocks for RSA, EC, DSA,
OpenSSH, generic PKCS#8, and encrypted variants.

Single highest-impact secret class — a leaked private key compromises
TLS / SSH / signing infrastructure entirely. Detection is whole-file
multi-line scan; the BEGIN/END markers are unambiguous so the detector
has near-zero false-positive rate.

Public certificates (``BEGIN CERTIFICATE``) and public keys
(``BEGIN PUBLIC KEY``) are explicitly NOT flagged — they are designed
to be public.

CWE-798: Use of Hard-coded Credentials.
CWE-321: Use of Hard-coded Cryptographic Key.
"""

from __future__ import annotations

import re
from pathlib import Path

from shared.crypto.pem import PemBlock, body_span, has_body, iter_pem_blocks

# Private-key labels: `PRIVATE KEY` (PKCS #8) or a family before it (`RSA`, `OPENSSH`,
# `ENCRYPTED`). Blocks themselves come from the shared parser (`shared.crypto.pem`), as in the
# CBOM agent: one reading of PEM for every agent (0110).
_PRIVATE_KEY_LABEL = re.compile(r"(?:[A-Z][A-Z0-9 ]*\s)?PRIVATE KEY")

# Severity per kind. Encrypted PKCS#8 + Proc-Type encrypted bodies drop
# to "high" because the key is not directly usable without a password —
# but a weak password leaves it one cracking attempt away.
_KIND_SEVERITY: dict[str, str] = {
    "RSA PRIVATE KEY": "critical",
    "EC PRIVATE KEY": "critical",
    "DSA PRIVATE KEY": "critical",
    "OPENSSH PRIVATE KEY": "critical",
    "PRIVATE KEY": "critical",  # PKCS#8 generic
    "ENCRYPTED PRIVATE KEY": "high",  # PKCS#8 encrypted
}

# In-body marker for legacy OpenSSL encrypted keys (Proc-Type: 4,ENCRYPTED).
_ENCRYPTED_MARKER = re.compile(r"Proc-Type:\s*4,ENCRYPTED", re.MULTILINE)


def _is_encrypted_block(body: str) -> bool:
    """True for legacy-OpenSSL encrypted PEM blocks (Proc-Type marker)."""
    return bool(_ENCRYPTED_MARKER.search(body))


def severity_for(kind: str, body: str) -> str:
    """Return finding severity for a PEM block kind + body."""
    base = _KIND_SEVERITY.get(kind.strip().upper(), "high")
    if base == "critical" and _is_encrypted_block(body):
        return "high"
    return base


def _is_doc_or_example(file_path: Path) -> bool:
    """True for documentation / example files where embedded PEM
    blocks are typically illustrative, not real secrets."""
    name_lower = file_path.name.lower()
    parts_lower = {p.lower() for p in file_path.parts}
    if name_lower.endswith((".md", ".rst", ".adoc", ".txt")):
        return True
    return bool(any(p in {"docs", "doc", "documentation", "examples", "example", "samples"} for p in parts_lower))


def _looks_like_dummy(body: str) -> bool:
    """True when the PEM body looks like an obvious documentation
    placeholder rather than a real private key.

    Heuristics — must be applied OUTSIDE a real key context. Real
    private keys are dense base64 of cryptographic randomness, so
    distinct characters >= ~30 in any 64-char chunk. Placeholders are
    typically short OR contain explicit "EXAMPLE"/"REDACTED"/<key>
    markers.
    """
    stripped = "".join(body.split())
    if len(stripped) < 64:
        return True
    # Explicit placeholder strings — matches `<key>`, `<your_key_here>`,
    # `INSERT_KEY_HERE`, `REDACTED`. Don't include AAAAAAAA / XXXXXXXX
    # bare strings — real base64 happens to contain them; rely on the
    # placeholder-with-marker shapes instead.
    upper = body.upper()
    placeholder_markers = (
        "EXAMPLE_", "_EXAMPLE", "REDACTED", "YOUR_KEY", "YOURKEY",
        "PLACEHOLDER", "<KEY", "INSERT_KEY", "...PRIVATE_KEY_HERE",
        "REPLACE-WITH",
    )
    return any(m in upper for m in placeholder_markers)


def find_pem_blocks(file_path: Path, content: str) -> list[dict]:
    """Scan ``content`` (full file text) and return findings for every
    private-key PEM block.

    Blocks come from the shared parser, so a block holds no other BEGIN
    marker, a marker with no encoded body is no block, and an escaped
    one-line block is decoded before its snippet is redacted. Public
    blocks (certificates, public keys) and placeholder bodies are skipped.

    Args:
        file_path: Path used to populate ``file_path`` in the finding.
        content: Full file content as a string.

    Returns:
        List of findings (one per BEGIN/END block found).
    """
    blocks = iter_pem_blocks(content, max_block=len(content))
    return [_finding(file_path, block) for block in blocks if _is_reportable(block)]


def _is_private_key(block: PemBlock) -> bool:
    """A private-key label (never one naming PUBLIC) with its bytes read."""
    label_ok = _PRIVATE_KEY_LABEL.fullmatch(block.label) is not None
    return label_ok and "PUBLIC" not in block.label and block.pem is not None


def _body(block: PemBlock) -> str:
    pem = block.pem or b""
    start, end = body_span(pem)
    return pem[start:end].decode("ascii", errors="replace")


def _is_reportable(block: PemBlock) -> bool:
    """A private key with encoded material that is not an obvious placeholder."""
    return _is_private_key(block) and has_body(block.pem or b"") and not _looks_like_dummy(_body(block))


def _finding(file_path: Path, block: PemBlock) -> dict:
    kind = block.label.strip()
    return {
        "severity": severity_for(kind, _body(block)),
        "check_id": f"cwe.secret_scan.pem.{kind.lower().replace(' ', '_')}",
        "category": "CWE-798",
        "title": f"Hardcoded private key ({kind})",
        "description": (
            f"PEM-encoded {kind} block found in source. "
            "Private keys must never be committed to source control."
        ),
        "file_path": str(file_path),
        "line_start": block.line,
        "line_end": block.last_line,
        "recommendation": (
            "Remove the key from source. Store private keys in a secrets manager "
            "(e.g. AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager) "
            "and load at runtime. If this key has already been committed to a "
            "remote repository, treat it as compromised and rotate immediately."
        ),
        "code_snippet": _redacted_snippet((block.pem or b"").decode("ascii", errors="replace")),
    }


def _redacted_snippet(block: str) -> str:
    """Return a representative snippet that includes the BEGIN/END
    markers but redacts the key body. The body is replaced with a
    fixed marker so finding metadata never echoes the raw key bytes
    back through logs / API responses / DB persistence.
    """
    lines = block.splitlines()
    if len(lines) <= 2:
        return block
    return "\n".join([
        lines[0],
        f"[REDACTED — {len(lines) - 2} lines of key material]",
        lines[-1],
    ])
