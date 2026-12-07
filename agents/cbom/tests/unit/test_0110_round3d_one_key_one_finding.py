"""0110 round 3d, item 1 (RED): one key, one finding (D34, D36).

Found by scanning catalyst: `internal/web/customdomain/acme.go:76` makes an RSA-2048 key and
`acme.go:88` signs a self-signed certificate with it (`x509.CreateCertificate(..., key)`).
Round 3b made the signing line signature evidence for the key, but the signing line also
stayed an item of its own: a second asset `crypto/rsa/none/signature` and a second finding
"RSA signature" ("RSA: unknown: algorithm or parameter not visible"), for the same key.

Pinned on the ASSEMBLED output, when a certificate-signing line's signer resolves to a key
(Go `x509.CreateCertificate`, Python `CertificateBuilder.sign(<key>, hashes.<H>())`):
- the signing line is an occurrence of the key's OWN asset (the asset that has the key's
  line), and no other asset has an occurrence there;
- the file has one finding: the key's, at the key's line; none at the signing line;
- readiness counts one unit for the key in that file (units are `(asset, file)`);
- when two keys of one family are in the file, the occurrence joins the signer's asset;
- [V] when the key also encrypts (mixed evidence, so it stays key establishment), the signing
  line still joins the key's own asset, whatever function that asset has.

Guards (pass today, must keep passing):
- D36: the key's finding keeps its identity (`check_id`, `title`, `category`, line), its
  inferred signature use and the description citing the signing line;
- an unresolved signer gives nothing at the signing line (today's behaviour; the detect.py
  docstring: "An unresolved signer gives nothing");
- a signature call that is not certificate signing (`rsa.SignPKCS1v15(rand.Reader, priv, ...)`)
  keeps its own item, asset and finding.

[V] Not pinned: how the merge is made (inventory item, assessment or assembly); the order of
the occurrences in the asset; the PKCS#1 key's description wording.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from _round3b import (
    KE,
    SIG,
    asset_at,
    assets,
    cited_from,
    go,
    line_of,
    scan,
)

FILE = "inferred_file"
ACME = "internal/web/customdomain/acme.go"

# Synthetic, the shape of catalyst internal/web/customdomain/acme.go: the MockProvisioner's
# RSA key at line 76, the self-signed certificate signed with it at line 88.
_ACME_HEAD = """\
// acme.go: the certificate provisioning port and a no-op default.
//
// The real issuer is a follow-up; the mock below returns a self-signed
// certificate so the rest of the flow can be exercised end to end.
package customdomain

import (
\t"context"
\t"crypto/rand"
\t"crypto/rsa"
\t"crypto/x509"
\t"crypto/x509/pkix"
\t"encoding/pem"
\t"errors"
\t"math/big"
\t"time"
)

// Provisioner issues a certificate for a domain.
type Provisioner interface {
\tProvision(ctx context.Context, domain string) ([]byte, time.Time, error)
}

// ErrNotConfigured is returned by the no-op default.
var ErrNotConfigured = errors.New("provisioner_not_configured")

type noopProvisioner struct{}

// NewNoopProvisioner returns the default.
func NewNoopProvisioner() Provisioner { return noopProvisioner{} }

// Provision returns ErrNotConfigured.
func (noopProvisioner) Provision(_ context.Context, _ string) ([]byte, time.Time, error) {
\treturn nil, time.Time{}, ErrNotConfigured
}

// MockProvisioner is a test seam; never wired in production.
type MockProvisioner struct {
\tValidFor time.Duration
}

// NewMockProvisioner makes a mock.
func NewMockProvisioner(validFor time.Duration) *MockProvisioner {
\treturn &MockProvisioner{ValidFor: validFor}
}
"""
_ACME_BODY = """\
// Provision returns a freshly generated self-signed certificate for domain.
func (m *MockProvisioner) Provision(_ context.Context, domain string) ([]byte, time.Time, error) {
\tkey, err := rsa.GenerateKey(rand.Reader, 2048)
\tif err != nil {
\t\treturn nil, time.Time{}, err
\t}
\tnotAfter := time.Now().Add(m.ValidFor)
\ttmpl := &x509.Certificate{
\t\tSerialNumber: big.NewInt(time.Now().UnixNano()),
\t\tSubject:      pkix.Name{CommonName: domain},
\t\tNotBefore:    time.Now().Add(-time.Hour),
\t\tNotAfter:     notAfter,
\t\tDNSNames:     []string{domain},
\t}
\tder, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
\tif err != nil {
\t\treturn nil, time.Time{}, err
\t}
\tpemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
\treturn pemBytes, notAfter, nil
}
"""
_PAD = 76 - 3 - _ACME_HEAD.count("\n")  # the key is the body's third line
ACME_GO = _ACME_HEAD + "//\n" * _PAD + _ACME_BODY
KEY = line_of(ACME_GO, "rsa.GenerateKey(")
SIGNS = line_of(ACME_GO, "x509.CreateCertificate(")

PY_ONE_LINE = """\
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
cert = builder.sign(private_key, hashes.SHA256())
"""
PY_CHAINED = """\
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .sign(key, hashes.SHA256())
)
"""

# (id, path, text, the key's line, the signing line)
SIGNED = [
    ("catalyst-acme", ACME, ACME_GO, KEY, SIGNS),
    ("go-returned", "internal/pki/issue.go", go(
        "priv, err := rsa.GenerateKey(rand.Reader, 3072)",
        "return x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)",
        package="pki"), 4, 5),
    ("go-pkcs1", "internal/pki/issue.go", go(
        "key, err := x509.ParsePKCS1PrivateKey(block.Bytes)",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        package="pki"), 4, 5),
    ("py-one-line", "app/ca.py", PY_ONE_LINE, 1, 2),
    ("py-chained", "app/ca.py", PY_CHAINED, 1, line_of(PY_CHAINED, ".sign(")),
]
IDS = [c[0] for c in SIGNED]
CASES = [c[1:] for c in SIGNED]


def _in_file(out: Any, rel: str) -> list[dict]:
    return [f for f in out.findings if f["file_path"] == rel]


def _places(asset: dict) -> set[tuple[str, int]]:
    return {(o["location"], o.get("line", 0))
            for o in (asset.get("evidence") or {}).get("occurrences", [])}


def _refs_at(doc: dict, rel: str, line: int) -> list[str]:
    return sorted(a["bom-ref"] for a in assets(doc) if (rel, line) in _places(a))


def test_precondition_acme_lines() -> None:
    assert (KEY, SIGNS) == (76, 88)


# --------------------------------------------------------------------------- RED


@pytest.mark.parametrize(("rel", "text", "key", "signs"), CASES, ids=IDS)
def test_the_signing_line_is_an_occurrence_of_the_keys_asset(
    neutral_dir: Path, rel: str, text: str, key: int, signs: int,
) -> None:
    _, out = scan(neutral_dir, {rel: text})
    own = asset_at(out.document, rel, key)["bom-ref"]
    assert _refs_at(out.document, rel, signs) == [own], (own, _refs_at(out.document, rel, signs))


@pytest.mark.parametrize(("rel", "text", "key", "signs"), CASES, ids=IDS)
def test_the_key_has_the_files_only_finding(
    neutral_dir: Path, rel: str, text: str, key: int, signs: int,
) -> None:
    _, out = scan(neutral_dir, {rel: text})
    found = [(f["line_start"], f["check_id"], f["title"]) for f in _in_file(out, rel)]
    assert [line for line, _, _ in found] == [key], found


@pytest.mark.parametrize(("rel", "text", "key", "signs"), CASES, ids=IDS)
def test_readiness_counts_the_key_once(
    neutral_dir: Path, rel: str, text: str, key: int, signs: int,
) -> None:
    _, out = scan(neutral_dir, {rel: text})
    assert out.pqc_readiness["in_scope_total"] == 1, out.pqc_readiness


def test_two_keys_the_occurrence_joins_the_signers_asset(neutral_dir: Path) -> None:
    """Two RSA keys of different sizes; the certificate is signed by the second argument's
    key (the 4096-bit CA key), so the signing line joins that key's asset."""
    rel = "internal/pki/issue.go"
    _, out = scan(neutral_dir, {rel: go(
        "caKey, err := rsa.GenerateKey(rand.Reader, 4096)",
        "leafKey, err := rsa.GenerateKey(rand.Reader, 2048)",
        "der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)",
        package="pki")})
    ca = asset_at(out.document, rel, 4)["bom-ref"]
    assert ca.startswith("crypto/rsa/4096/"), ca  # control
    assert _refs_at(out.document, rel, 6) == [ca], _refs_at(out.document, rel, 6)
    assert 6 not in [f["line_start"] for f in _in_file(out, rel)], out.findings


def test_mixed_key_the_signing_line_joins_its_own_asset(neutral_dir: Path) -> None:
    """[V] A key that also encrypts stays key establishment (mixed evidence); the signing
    line still joins the key's own asset and gives no finding. The encryption line keeps
    its own item (an `rsa.EncryptOAEP` call is not a signer)."""
    rel = "internal/pki/issue.go"
    _, out = scan(neutral_dir, {rel: go(
        "key, err := rsa.GenerateKey(rand.Reader, 2048)",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        "ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, m, nil)",
        package="pki")})
    own = asset_at(out.document, rel, 4)["bom-ref"]
    assert own.endswith("/" + KE), own  # control: mixed keeps the default
    assert _refs_at(out.document, rel, 5) == [own], _refs_at(out.document, rel, 5)
    assert 5 not in [f["line_start"] for f in _in_file(out, rel)], out.findings


# --------------------------------------------------------------------------- guards


def test_guard_d36_the_acme_key_keeps_its_identity(neutral_dir: Path) -> None:
    """The key's finding as before round 3d: its own line's identity, its inferred
    signature use, the signing line cited."""
    _, out = scan(neutral_dir, {ACME: ACME_GO})
    finding = next(f for f in _in_file(out, ACME) if f["line_start"] == KEY)
    assert (finding["check_id"], finding["title"], finding["category"]) == (
        "cbom.key_establishment.rsa", "RSA-2048 key", "CWE-326"), finding
    assert cited_from(finding) == {(ACME, SIGNS)}, finding["description"]
    asset = asset_at(out.document, ACME, KEY)
    assert asset["bom-ref"] == "crypto/rsa/2048/" + SIG, asset["bom-ref"]


def test_guard_d36_the_pkcs1_key_keeps_its_identity(neutral_dir: Path) -> None:
    rel, text, key, _ = CASES[IDS.index("go-pkcs1")]
    _, out = scan(neutral_dir, {rel: text})
    finding = next(f for f in _in_file(out, rel) if f["line_start"] == key)
    assert (finding["check_id"], finding["title"]) == ("cbom.key_establishment.rsa", "RSA key")


UNRESOLVED = [
    ("go-parameter", "internal/pki/issue.go",
     go("der, err := x509.CreateCertificate(rand.Reader, t, t, pub, signer)", package="pki"), 4),
    ("go-name-not-a-key", "internal/pki/issue.go", go(
        "key := loadKey()",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        package="pki"), 5),
    ("py-parameter", "app/ca.py", "cert = builder.sign(ca_key, hashes.SHA256())\n", 1),
]


@pytest.mark.parametrize(("rel", "text", "signs"), [c[1:] for c in UNRESOLVED],
                         ids=[c[0] for c in UNRESOLVED])
def test_guard_an_unresolved_signer_gives_nothing(
    neutral_dir: Path, rel: str, text: str, signs: int,
) -> None:
    inv, out = scan(neutral_dir, {rel: text})
    assert [i for i in inv.items if (i.path, i.line) == (rel, signs)] == [], inv.items
    assert _refs_at(out.document, rel, signs) == []
    assert _in_file(out, rel) == [], out.findings


def test_guard_a_signature_call_that_is_not_certificate_signing_keeps_its_item(
    neutral_dir: Path,
) -> None:
    """`rsa.SignPKCS1v15` with the key is a signature of its own (no signer row): its line
    keeps its own asset and finding."""
    rel = "cmd/sign.go"
    _, out = scan(neutral_dir, {rel: go(
        "priv, _ := rsa.GenerateKey(rand.Reader, 3072)",
        "sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])", package="main")})
    assert _refs_at(out.document, rel, 5) == ["crypto/rsa/none/" + SIG], assets(out.document)
    assert [(f["line_start"], f["check_id"]) for f in _in_file(out, rel)] == [
        (4, "cbom.key_establishment.rsa"), (5, "cbom.signature.rsa")], out.findings
