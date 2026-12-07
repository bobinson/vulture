"""0110 round 3d, item 4 (RED): one label for an item across its description's lines.

Found in the round 3c verify (vulture `backend/internal/broker/token/constructors.go:113`,
catalyst `internal/platform/push/apns.go:130`): a Go `x509.ParsePKCS8PrivateKey` confirmed as
an ECDSA key takes its curve from the file (P-256), and the description read

    ECDSA P-256: not approved in CNSA 2.0 or CNSA 1.0.
    ECDSA P-256: curve inferred from the same file (...), not read on this line.
    ECDSA: use not shown in the code, treated as signature.

Pinned: every line of the description that names the item (the class line, the curve line,
the use line) names it with the same label. With an inferred curve that label is the one the
class and curve lines already use (`ECDSA P-256`).

Guards (pass today, must keep passing): D36, the title and check_id come from the line's own
item ("ECDSA key", no inferred curve); a key with no curve anywhere keeps "ECDSA: ..." on
every line; an RSA key whose use is inferred already names "RSA-2048" on both lines.

[V] Not pinned: the wording after the label.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _round3b import go, scan

REL = "internal/token/keys.go"
PARSE = ("parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)",
         "key, ok := parsed.(*ecdsa.PrivateKey)")

# (id, the Go body lines, the parse line)
INFERRED = [
    ("curve-compared", (*PARSE, "if key.Curve != elliptic.P256() {", "}"), 4),
    ("curve-generated", ("k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", *PARSE), 5),
]
NAMING = ("not approved", "unknown", "curve inferred", "use not shown", "use inferred")


def _finding(out: object, line: int) -> dict:
    found = [f for f in out.findings if f["file_path"] == REL and f["line_start"] == line]
    assert len(found) == 1, out.findings
    return found[0]


def _labels(description: str) -> dict[str, str]:
    """The label before `: ` of every line that names the item, by what the line says."""
    out = {}
    for text in description.split("\n"):
        label, _, rest = text.partition(": ")
        kind = next((k for k in NAMING if rest.startswith(k)), None)
        if kind:
            out[kind] = label
    return out


@pytest.mark.parametrize(("body", "line"), [c[1:] for c in INFERRED], ids=[c[0] for c in INFERRED])
def test_an_inferred_curve_one_label_on_every_line(
    neutral_dir: Path, body: tuple[str, ...], line: int,
) -> None:
    _, out = scan(neutral_dir, {REL: go(*body, package="token")})
    labels = _labels(_finding(out, line)["description"])
    assert {"curve inferred", "use not shown"} <= labels.keys(), labels  # control
    assert set(labels.values()) == {"ECDSA P-256"}, labels


# --------------------------------------------------------------------------- guards


@pytest.mark.parametrize(("body", "line"), [c[1:] for c in INFERRED], ids=[c[0] for c in INFERRED])
def test_guard_d36_title_and_check_id_stay_the_lines_own(
    neutral_dir: Path, body: tuple[str, ...], line: int,
) -> None:
    _, out = scan(neutral_dir, {REL: go(*body, package="token")})
    finding = _finding(out, line)
    assert (finding["check_id"], finding["title"]) == ("cbom.signature.ecdsa", "ECDSA key")


def test_guard_no_curve_anywhere_one_label(neutral_dir: Path) -> None:
    _, out = scan(neutral_dir, {REL: go(*PARSE, package="token")})
    labels = _labels(_finding(out, 4)["description"])
    assert "use not shown" in labels, labels
    assert set(labels.values()) == {"ECDSA"}, labels


def test_guard_rsa_inferred_use_one_label(neutral_dir: Path) -> None:
    rel = "internal/pki/issue.go"
    _, out = scan(neutral_dir, {rel: go(
        "key, err := rsa.GenerateKey(rand.Reader, 2048)",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        package="pki")})
    finding = next(f for f in out.findings if f["file_path"] == rel and f["line_start"] == 4)
    labels = _labels(finding["description"])
    assert "use inferred" in labels, labels
    assert set(labels.values()) == {"RSA-2048"}, labels
