"""0110 round 3b, D (RED): signing a certificate is a signature use of the signer key (D34).

Found by scanning catalyst: `internal/web/customdomain/acme.go:76` generates an RSA key and
`acme.go:88` signs a self-signed certificate with it,
`x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)`. No row read line 88,
so the key stayed key establishment (the §5.5 default).

Pinned on the ASSEMBLED output:
- Go `x509.CreateCertificate(` and Python `cryptography` `CertificateBuilder` `.sign(<key>,
  hashes.<H>())` (the form chained over several lines, and one line) are signature evidence:
  an RSA key made in the same file becomes a signature, its use inferred from the signing
  line, which the finding cites.
- No false positives: a commented-out or quoted call gives nothing; a key that also encrypts
  stays mixed (key establishment); an ECDSA key gets no inferred use; Python's other
  `.sign(` forms (`key.sign(data, padding...)`, `key.sign(data, ec.ECDSA(...))`,
  Ed25519 `key.sign(data)`) are not certificate signing; a key that is only the certified
  public key (an RSA leaf signed by an ECDSA CA key) keeps the default; a signing line in
  another directory is out of reach.
- [V] pinned: the signing line adds no algorithm-unknown asset or finding.

[V] Not pinned: the row ids and how the family reaches the evidence (the signer argument's
key in the same file, or another way that passes the guards); whether a signing line reaches
a key made in another file of the directory (the signer is then a name defined elsewhere);
whether `CreateCertificateRequest` (a CSR is signed by its key too) counts; Java and Node
equivalents (not trivially safe: no Java/Node shape is pinned); whether the signing line gets
a finding of its own as an RSA signature; catalyst `internal/testpg/poolerstack/badcerts.go:131`
(`x509.ParsePKCS1PrivateKey` in a file whose certificates are signed by ECDSA keys).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _round3b import (
    KE,
    SIG,
    assert_default,
    assert_signature_from,
    asset_at,
    assets,
    go,
    line_of,
    scan,
    seen,
    show,
    sources,
)

FILE = "inferred_file"
ACME = "internal/web/customdomain/acme.go"

# Synthetic, the shape of catalyst internal/web/customdomain/acme.go (MockProvisioner).
ACME_GO = """\
package customdomain

// Provision returns a freshly-generated self-signed cert for domain.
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
KEY = line_of(ACME_GO, "rsa.GenerateKey(")
SIGNS = line_of(ACME_GO, "x509.CreateCertificate(")


def test_catalyst_acme_key_is_a_signature(neutral_dir: Path) -> None:
    inv, out = scan(neutral_dir, {ACME: ACME_GO})
    assert_signature_from(inv, out, ACME, KEY, (ACME, SIGNS), {FILE})


# (id, the key line, the signing line: the key is the signer)
GO_SIGNERS = [
    ("public-key-field", "key, err := rsa.GenerateKey(rand.Reader, 3072)",
     "der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)"),
    ("public-method", "key, err := rsa.GenerateKey(rand.Reader, 3072)",
     "der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)"),
    ("returned", "priv, err := rsa.GenerateKey(rand.Reader, 3072)",
     "return x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)"),
]


@pytest.mark.parametrize(("key", "call"), [c[1:] for c in GO_SIGNERS],
                         ids=[c[0] for c in GO_SIGNERS])
def test_go_create_certificate_forms(neutral_dir: Path, key: str, call: str) -> None:
    rel = "internal/pki/issue.go"
    inv, out = scan(neutral_dir, {rel: go(key, call, package="pki")})
    assert_signature_from(inv, out, rel, 4, (rel, 5), {FILE})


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
PY_ONE_LINE = """\
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
cert = builder.sign(private_key, hashes.SHA256())
"""


@pytest.mark.parametrize("text", [PY_CHAINED, PY_ONE_LINE], ids=["chained", "one-line"])
def test_python_certificate_builder_sign(neutral_dir: Path, text: str) -> None:
    rel = "app/ca.py"
    inv, out = scan(neutral_dir, {rel: text})
    assert_signature_from(inv, out, rel, 1, (rel, line_of(text, ".sign(")), {FILE})


# --------------------------------------------------------------------------- guards


NOT_A_CALL = [
    ("go-comment", "internal/pki/issue.go", go(
        "key, err := rsa.GenerateKey(rand.Reader, 2048)",
        "// der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        package="pki")),
    ("go-string", "internal/pki/issue.go", go(
        "key, err := rsa.GenerateKey(rand.Reader, 2048)",
        'log.Printf("x509.CreateCertificate(rand.Reader, t, t, pub, key) failed: %v", err)',
        package="pki")),
    ("py-comment", "app/ca.py",
     "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
     "# cert = builder.sign(key, hashes.SHA256())\n"),
]


@pytest.mark.parametrize(("rel", "text"), [c[1:] for c in NOT_A_CALL], ids=[c[0] for c in NOT_A_CALL])
def test_guard_a_call_that_is_not_code_gives_nothing(neutral_dir: Path, rel: str, text: str) -> None:
    _, out = scan(neutral_dir, {rel: text})
    assert_default(out, rel, 4 if rel.endswith(".go") else 1)


def test_guard_a_key_that_also_encrypts_stays_mixed(neutral_dir: Path) -> None:
    rel = "internal/pki/issue.go"
    inv, out = scan(neutral_dir, {rel: go(
        "key, err := rsa.GenerateKey(rand.Reader, 2048)",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        "ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, m, nil)",
        package="pki")})
    seen(inv, rel, 6, KE)  # control: the encryption is detected
    assert_default(out, rel, 4)


def test_guard_an_ecdsa_key_gets_no_inferred_use(neutral_dir: Path) -> None:
    rel = "internal/pki/issue.go"
    _, out = scan(neutral_dir, {rel: go(
        "key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
        "der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
        package="pki")})
    asset = asset_at(out.document, rel, 4, "ecdsa")
    assert asset["bom-ref"].endswith("/" + SIG), asset["bom-ref"]
    assert sources(asset) == [], asset


def test_guard_the_signing_line_adds_no_unknown_algorithm(neutral_dir: Path) -> None:
    _, out = scan(neutral_dir, {ACME: ACME_GO})
    assert not [a["bom-ref"] for a in assets(out.document)
                if a["bom-ref"].startswith("crypto/unknown/")], assets(out.document)
    assert not [f for f in out.findings if f["check_id"].endswith(".unknown")], out.findings


def test_guard_a_key_that_is_not_the_signer_keeps_the_default(neutral_dir: Path) -> None:
    """An ECDSA CA key signs a certificate for an RSA leaf key: the leaf key is only the
    certified public key, not the signer, so its use is still not seen."""
    rel = "internal/pki/issue.go"
    inv, out = scan(neutral_dir, {rel: go(
        "caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)",
        "leafKey, err := rsa.GenerateKey(rand.Reader, 2048)",
        "der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)",
        package="pki")})
    seen(inv, rel, 4, SIG, "ecdsa")  # control: the CA key is detected
    assert_default(out, rel, 5)


def test_guard_a_create_certificate_in_another_directory_is_out_of_reach(neutral_dir: Path) -> None:
    keys = go("key, err := rsa.GenerateKey(rand.Reader, 2048)", package="pki")
    issue = go("der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)",
               package="ca")
    _, out = scan(neutral_dir, {"internal/pki/keys.go": keys, "internal/ca/issue.go": issue})
    assert_default(out, "internal/pki/keys.go", 4)


PY_OTHER_SIGNS = [
    ("rsa-padding", "sig = other.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), "
     "salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())", "rsa", 2),
    ("ecdsa", "sig = ec_key.sign(data, ec.ECDSA(hashes.SHA256()))", "ecdsa", 2),
    ("ed25519", "sig = ed_key.sign(message)", None, None),
    ("hmac-like", "tag = signer.sign(payload)", None, None),
]


@pytest.mark.parametrize(("code", "family", "line"), [c[1:] for c in PY_OTHER_SIGNS],
                         ids=[c[0] for c in PY_OTHER_SIGNS])
def test_guard_other_python_sign_calls_are_not_certificate_signing(
    neutral_dir: Path, code: str, family: str | None, line: int | None,
) -> None:
    """The key on line 1 is in a file whose `.sign(` is not a certificate builder's. Line 2
    holds only what the existing rows read there (no certificate-signing item is added).
    For `rsa-padding` the padding row's own RSA signature is a seen use in the file, so the
    first key's function is not pinned there."""
    rel = "app/sign.py"
    text = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n" + code + "\n"
    inv, out = scan(neutral_dir, {rel: text})
    if family:
        seen(inv, rel, line, SIG, family)  # control: the existing row reads the line
    if family != "rsa":
        assert_default(out, rel, 1)
    assert [i.family for i in inv.items if i.path == rel and i.line == 2] == (
        [family] if family else []), show(inv)


def test_guard_python_a_key_that_is_not_the_signer_keeps_the_default(neutral_dir: Path) -> None:
    """Python mirror of the Go guard: an EC CA key signs the certificate of an RSA leaf key,
    which is only the certified public key."""
    rel = "app/ca.py"
    text = ("ca_key = ec.generate_private_key(ec.SECP384R1())\n"
            "leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "cert = builder.public_key(leaf_key.public_key()).sign(ca_key, hashes.SHA256())\n")
    _, out = scan(neutral_dir, {rel: text})
    assert_default(out, rel, 2)
