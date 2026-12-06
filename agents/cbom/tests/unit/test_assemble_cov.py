"""0110 S3 coverage: `assemble`, `findings`, `assets` and `cyclonedx` on hand-built inventories.

The frozen CycloneDX and finding-shape tests reach `assemble` through `analyze()`; these tests
build `Inventory` objects directly, so the document is schema-checked (vendored CycloneDX 1.6,
no retrieval) and every branch is covered whatever the inventory team's detectors do.
`DetailedItem` / `ScopedLibrary` stand in for the proposed additive model fields
(`CryptoItem.details`, `Library.scope`, `Library.crypto`).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from cbom_agent.core import cyclonedx
from cbom_agent.core.analyze import CbomConfig
from cbom_agent.core.assemble import assemble, assess_all, effective_status, score_of
from cbom_agent.core.assets import (
    FIRST_PARTY_ONLY,
    asset_ref,
    label,
    mode_of,
    snippet_of,
    suite_names,
    tls_versions,
)
from cbom_agent.core.model import CryptoItem, Inventory, Library, NotScanned
from cbom_agent.core.policy import load_policy

SCHEMAS = Path(__file__).resolve().parents[2] / "cbom_agent" / "data" / "schemas"
BOM_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"
NOT_APPROVED_UNSCOPED = re.compile(r"not approved(?!\s+in\s+CNSA\s+2\.0\s+or\s+CNSA\s+1\.0)",
                                   re.IGNORECASE)


def _registry() -> Registry:
    pairs = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        pairs.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)))
    return Registry().with_resources(pairs)


REGISTRY = _registry()


def validate(doc: dict) -> None:
    errors = sorted(Draft7Validator(REGISTRY.contents(BOM_ID), registry=REGISTRY).iter_errors(doc),
                    key=str)
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]


@dataclass(frozen=True, slots=True)
class DetailedItem(CryptoItem):
    details: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class ScopedLibrary(Library):
    scope: str = "unknown"
    crypto: bool = False


def item(family, parameter=None, *, function=None, primitive=None, parts=(), source_kind="code",
         path="src/app.py", line=10, evidence="", library=None, details=None) -> CryptoItem:
    kwargs = dict(family=family, parameter=parameter, primitive=primitive, function=function,
                  source_kind=source_kind, path=path, line=line, evidence=evidence,
                  library=library, parts=tuple(parts))
    return DetailedItem(**kwargs, details=details) if details is not None else CryptoItem(**kwargs)


def kex(family, parameter=None, **kw):
    return item(family, parameter, function="key_establishment", primitive="key-agree", **kw)


def sig(family, parameter=None, **kw):
    return item(family, parameter, function="signature", primitive="signature", **kw)


def hsh(family, **kw):
    return item(family, None, function="hash", primitive="hash", **kw)


def sym(family, parameter=None, **kw):
    return item(family, parameter, function="symmetric", primitive="ae", **kw)


def lib(name, *, scope=None, crypto=False, path="package-lock.json", version="1.0.0"):
    purl = f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}"
    if scope is None:
        return Library("npm", name, version, purl, path)
    return ScopedLibrary("npm", name, version, purl, path, scope=scope, crypto=crypto)


@pytest.fixture(scope="module")
def policy():
    return load_policy()


def run(policy, items, *, libraries=(), owners=None, not_scanned=(), complete=True,
        scope="full", status="complete", config=None):
    inv = Inventory(items=list(items), libraries=list(libraries), owners=owners or {},
                    not_scanned=list(not_scanned), complete=complete)
    out = assemble(inv, policy, scope=scope, status=status, config=config)
    if out.document is not None:
        validate(out.document)
    return out


def assets(doc):
    return [c for c in doc["components"] if c["type"] == "cryptographic-asset"]


def props(comp):
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def meta(doc, name):
    return [p["value"] for p in doc["metadata"]["properties"] if p["name"] == name]


S256_384 = (sym("aes", "256", evidence="TLS_AES_256_GCM_SHA384"), hsh("sha-384"))
HYBRID = item("hybrid", "SecP384r1MLKEM1024", function="key_establishment", primitive="kem",
              parts=(kex("ml-kem", "1024"), kex("ecdh", "P-384")))


def tls(version, *parts, path="conf/nginx.conf", **kw):
    return item("tls", version, function="protocol", source_kind="config", path=path,
                parts=parts, **kw)


def cert(key, *rest, root=False, details=None, line=1, path="pki/c.pem", evidence=""):
    return item(key.family, key.parameter, function="certificate", details=details,
                source_kind="ca_root" if root else "certificate", path=path, line=line,
                parts=(key, *rest), evidence=evidence)


# --------------------------------------------------------------------------- the rich document


def test_rich_document_validates_with_every_asset_type(policy):
    dates = (("not_valid_before", "2026-01-01T00:00:00Z"),
             ("not_valid_after", "2026-01-31T00:00:00Z"), ("oid", "1.2.840.113549.1.1.11"))
    items = [
        kex("rsa", "2048", library="pkg:npm/node-forge@1.3.1", evidence="rsa.generate(2048)"),
        kex("ml-kem", "1024", path="kem.go"),
        sig("ecdsa", "P-256", path="s.go"),
        cert(sig("rsa", "2048"), sig("rsa", "2048"), hsh("sha-256"), root=True, details=dates,
             evidence="# a cert\n-----BEGIN CERTIFICATE-----\nMIIBbody\n"),
        tls("1.3", HYBRID, *S256_384),
        kex("rsa", "2048", source_kind="key", path="certs/api.key", line=0),
        sym("aes", None, evidence='Cipher.getInstance("AES/ECB/PKCS5Padding")', path="C.java"),
        hsh("md5", path="h.py"),
        sig("ecdsa", "P-256", source_kind="key", path="certs/ec.key", line=0),
    ]
    out = run(policy, items, libraries=[lib("node-forge", version="1.3.1"), lib("left-pad"),
                                          lib("unpinned", version=None)],
              owners={"src/app.py": ("@crypto", "@platform")})
    doc = out.document
    kinds = {a["cryptoProperties"]["assetType"] for a in assets(doc)}
    assert kinds == {"algorithm", "certificate", "protocol", "related-crypto-material"}
    by_kind = {a["cryptoProperties"]["assetType"]: a for a in assets(doc)
               if a["cryptoProperties"]["assetType"] != "algorithm"}
    cp = by_kind["certificate"]["cryptoProperties"]
    assert cp["certificateProperties"]["notValidBefore"].startswith("2026-01-01")
    assert cp["oid"] == "1.2.840.113549.1.1.11"
    pp = by_kind["protocol"]["cryptoProperties"]["protocolProperties"]
    assert pp == {"type": "tls", "version": "1.3",
                  "cipherSuites": [{"name": "TLS_AES_256_GCM_SHA384"}]}
    materials = sorted((a["cryptoProperties"]["relatedCryptoMaterialProperties"] for a in assets(doc)
                        if a["cryptoProperties"]["assetType"] == "related-crypto-material"),
                       key=len)
    assert materials == [{"type": "key"}, {"type": "key", "size": 2048}]
    unpinned = next(c for c in doc["components"] if c.get("name") == "unpinned")
    assert unpinned["purl"] == "pkg:npm/unpinned" and "version" not in unpinned
    rsa = next(a for a in assets(doc) if a["bom-ref"] == "crypto/rsa/2048/key_establishment")
    assert rsa["evidence"]["occurrences"] == [
        {"location": "src/app.py", "line": 10, "additionalContext": "owners=@crypto @platform"}]
    assert props(rsa)["vulture:provided_by"] == "heuristic"
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    ecdsa = next(a for a in assets(doc) if a["bom-ref"].startswith("crypto/ecdsa/"))
    assert ecdsa["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"
    aes = next(a for a in assets(doc) if a["bom-ref"].startswith("crypto/aes/none~"))
    assert aes["cryptoProperties"]["algorithmProperties"]["mode"] == "ecb"
    deps = {d["ref"]: d for d in doc["dependencies"]}
    assert deps["pkg:npm/node-forge@1.3.1"]["provides"] == ["crypto/rsa/2048/key_establishment"]
    assert "provides" not in deps["pkg:npm/left-pad@1.0.0"]
    keys = [(c["type"], c["bom-ref"]) for c in doc["components"]]
    assert keys == sorted(keys)
    assert {c["aggregate"] for c in doc["compositions"]} == {"complete"}
    assert meta(doc, "vulture:policy")[0].startswith("nsa-pp-26-4956-v1 sha256:")
    assert json.dumps(doc["metadata"]["tools"]).count("vulture-cbom-agent") == 1
    root_finding = next(f for f in out.findings if f["check_id"] == "cbom.certificate.rsa")
    assert root_finding["code_snippet"] == "-----BEGIN CERTIFICATE-----"
    assert "nsa:pp-26-4956:action-3" in root_finding["references"]
    key_finding = next(f for f in out.findings if f["file_path"] == "certs/api.key")
    assert key_finding["code_snippet"] == ""
    owned = next(f for f in out.findings if f["file_path"] == "src/app.py")
    assert owned["references"][-2:] == ["owner:@crypto", "owner:@platform"]
    assert "Owner: @crypto @platform" in owned["description"]
    for finding in out.findings:
        for key in ("description", "recommendation"):
            assert not NOT_APPROVED_UNSCOPED.search(finding[key])


def test_document_is_deterministic_but_serial(policy):
    items = [kex("rsa", "2048"), tls("1.2", kex("ecdh", "P-384"), *S256_384)]
    one, two = run(policy, items).document, run(policy, items).document
    assert one["serialNumber"] != two["serialNumber"]
    for doc in (one, two):
        doc.pop("serialNumber")
        doc["metadata"].pop("timestamp")
    assert one == two


def test_two_tls_settings_that_differ_in_a_part_are_two_assets(policy):
    items = [tls("1.3", kex("ml-kem", "1024"), *S256_384),
             tls("1.3", HYBRID, *S256_384, path="conf/b.conf")]
    out = run(policy, items)
    classes = sorted(props(a)["vulture:pqc_class"] for a in assets(out.document))
    assert classes == ["cnsa2", "hybrid_approved"]
    assert out.pqc_readiness["ready"] == 2


# --------------------------------------------------------------------------- compositions


@pytest.mark.parametrize(("scope", "status", "complete", "aggregate", "shown"), [
    ("full", "complete", True, "complete", "complete"),
    ("changed-files", "complete", True, "incomplete", "complete"),
    ("full", "failed", True, "incomplete", "failed"),
    ("full", "complete", False, "incomplete", "partial"),
])
def test_status_scope_and_compositions(policy, scope, status, complete, aggregate, shown):
    out = run(policy, [kex("ml-kem", "1024")], scope=scope, status=status, complete=complete)
    assert out.pqc_readiness["status"] == shown
    assert meta(out.document, "vulture:status") == [shown]
    assert out.document["compositions"][0]["aggregate"] == aggregate
    assert out.score == (100 if shown == "complete" else 0)


def test_incomplete_sources_and_first_party_manifest(policy):
    not_scanned = [
        NotScanned("svc/package-lock.json", "parse_error", "JSONDecodeError"),
        NotScanned("app/big.js", "long_lines_skipped", "3"),
        NotScanned("web/package.json", FIRST_PARTY_ONLY),
        NotScanned("a/x.py", "deadline"),
    ]
    libraries = [lib("node-forge", path="web/package.json"), lib("other", path="x.lock")]
    out = run(policy, [], libraries=libraries, not_scanned=not_scanned)
    ready = out.pqc_readiness
    assert ready["incomplete_sources_total"] == 3
    assert ready["incomplete_sources"][0] == {"path": "a/x.py", "reason": "deadline"}
    assert {"path": "app/big.js", "reason": "long_lines_skipped", "detail": "3"} in \
        ready["incomplete_sources"]
    assert meta(out.document, "vulture:incomplete_source") == [
        "a/x.py: deadline", "app/big.js: long_lines_skipped (3)",
        "svc/package-lock.json: parse_error (JSONDecodeError)"]
    first_party = [c for c in out.document["compositions"]
                   if c["aggregate"] == "incomplete_first_party_only"]
    assert first_party[0]["assemblies"] == ["pkg:npm/node-forge@1.0.0"]
    assert out.pqc_readiness["status"] == "complete"


# --------------------------------------------------------------------------- size budget


def _big_inventory(policy, occurrences=60):
    items = [hsh("sha-256", path=f"d/f{n:03d}.py", line=1) for n in range(occurrences)]
    items.append(kex("rsa", "2048", path="keys.py", line=3))
    libraries = [lib(f"pkg{n:03d}", scope="transitive") for n in range(40)]
    libraries += [lib("jsonwebtoken", scope="transitive", crypto=True),
                  lib("node-forge", scope="direct", path="package.json"),
                  lib("unk")]
    inv = Inventory(items=items, libraries=libraries,
                    not_scanned=[NotScanned("package.json", FIRST_PARTY_ONLY)])
    return assess_all(inv.items, policy), inv


def _doc_bytes(doc) -> int:
    return len(json.dumps(doc))


def test_budget_steps_in_order(policy):
    entries, inv = _big_inventory(policy)
    full, state = cyclonedx.build_document(entries, inv, policy, scope="full", status="complete",
                                           sources=[], fixed_bytes=0)
    assert state == "included"
    size = _doc_bytes(full)

    # Exact sizing: a budget of the document's own size fits; one byte less does not.
    exact, _ = cyclonedx.build_document(entries, inv, policy, scope="full", status="complete",
                                        sources=[], fixed_bytes=0, limit=size)
    assert len(exact["components"]) == len(full["components"])
    trimmed, state = cyclonedx.build_document(entries, inv, policy, scope="full",
                                              status="complete", sources=[], fixed_bytes=0, limit=size - 1)
    validate(trimmed)
    assert state == "included"
    sha = next(a for a in assets(trimmed) if a["bom-ref"].startswith("crypto/sha-256"))
    assert len(sha["evidence"]["occurrences"]) == 20
    assert len([c for c in trimmed["components"] if c["type"] == "library"]) == 43
    assert _doc_bytes(trimmed) <= size - 1
    refs = {c["bom-ref"] for c in trimmed["compositions"]}
    assert "composition:occurrences_trimmed" in refs
    assert trimmed["compositions"][0]["aggregate"] == "incomplete"

    step2, state = cyclonedx.build_document(entries, inv, policy, scope="full",
                                            status="complete", sources=[], fixed_bytes=0,
                                            limit=_doc_bytes(trimmed) - 1)
    validate(step2)
    names = {c["name"] for c in step2["components"] if c["type"] == "library"}
    assert names == {"jsonwebtoken", "node-forge", "unk"}
    assert {d["ref"] for d in step2["dependencies"]} == {
        c["bom-ref"] for c in step2["components"] if c["type"] == "library"}
    assert _doc_bytes(step2) <= _doc_bytes(trimmed) - 1

    dropped, state = cyclonedx.build_document(entries, inv, policy, scope="full",
                                              status="complete", sources=[], fixed_bytes=0, limit=100)
    assert (dropped, state) == (None, "dropped_for_size")


def test_first_party_assemblies_dropped_with_their_library(policy):
    entries = assess_all([], policy)
    inv = Inventory(items=[], libraries=[lib("tiny", scope="transitive", path="package.json")],
                    not_scanned=[NotScanned("package.json", FIRST_PARTY_ONLY)])
    full, _ = cyclonedx.build_document(entries, inv, policy, scope="full", status="complete",
                                       sources=[], fixed_bytes=0)
    doc, state = cyclonedx.build_document(entries, inv, policy, scope="full", status="complete",
                                          sources=[], fixed_bytes=0, limit=_doc_bytes(full) - 1)
    validate(doc)
    first_party = [c for c in doc["compositions"] if c["aggregate"].endswith("first_party_only")]
    assert first_party and "assemblies" not in first_party[0]
    assert doc["components"] == []


def test_assemble_reports_dropped_document(policy, monkeypatch):
    monkeypatch.setattr(cyclonedx.build_document, "__kwdefaults__", {"limit": 10})
    out = run(policy, [kex("rsa", "2048")])
    assert out.document is None
    assert out.pqc_readiness["document"] == "dropped_for_size"
    assert len(out.findings) == 1


# --------------------------------------------------------------------------- config


def test_config_adds_functions_and_overrides_severity(policy):
    config = CbomConfig(finding_functions=("hash", "key_establishment"),
                        severity_overrides={"not_approved.key_establishment": "none",
                                            "broken.hash": "low"})
    out = run(policy, [hsh("md5"), kex("rsa", "2048", line=11), sig("rsa", "2048", line=12)],
              config=config)
    assert [(f["check_id"], f["severity"]) for f in out.findings] == [("cbom.hash.md5", "low")]


def test_merged_line_takes_worst_severity(policy):
    out = run(policy, [kex("rsa", "2048"), kex("rsa", "1024"), kex("rsa", None),
                       kex("rsa", "2048")])
    by_category = {f["category"]: f for f in out.findings}
    assert by_category["CWE-326"]["severity"] == "high"
    assert by_category["CWE-326"]["title"] == "RSA-1024/2048 key establishment"
    assert by_category["pqc.key_establishment"]["title"] == "RSA key establishment"


# --------------------------------------------------------------------------- small helpers


def test_titles_for_certificates_and_protocols(policy):
    findings = run(policy, [
        cert(sig("rsa", "2048")),
        tls("SSL3.0", tls("1.2"), path="a.conf"),
        tls(None, path="b.conf"),
    ]).findings
    titles = sorted(f["title"] for f in findings)
    assert titles == ["Certificate: RSA-2048 key", "TLS 1.2, SSL3.0 enabled",
                      "TLS setting, version not visible"]


def test_item_fact_adapters():
    plain = item("aes", "256", function="symmetric", evidence="AES/GCM/NoPadding")
    assert mode_of(plain) == "gcm"
    assert mode_of(item("aes", "256", details=(("mode", "CBC"),))) == "cbc"
    assert mode_of(item("rsa", "2048", evidence="rsa.generate(2048)")) is None
    given = item("tls", "1.2", details=(("versions", "1.0 1.2"), ("suites", "A, B,")))
    assert tls_versions(given) == ["1.0", "1.2"]
    assert suite_names(given) == ["A", "B"]
    assert snippet_of(item("rsa", line=3, evidence="k = rsa(2048)\nmore")) == "k = rsa(2048)"
    assert snippet_of(item("rsa", line=3)) == ""
    assert snippet_of(item("rsa", "2048", source_kind="key", line=1, evidence="key file")) == ""
    assert mode_of(item("sha-256", function="hash", evidence="hashlib.sha256(ctr)")) is None
    assert mode_of(item("aes", primitive="block-cipher", evidence="AES.new(k, AES.MODE_CBC)")) \
        == "cbc"
    assert label("ml-kem", "768") == "ML-KEM-768"
    assert label("tls", "1.3") == "TLS 1.3"
    assert label("ecdh", "P-256") == "ECDH P-256"
    assert asset_ref(item("lms", "SHA-256/192"), "signature") == \
        "crypto/lms/SHA-256%2F192/signature"


def test_status_and_score_helpers():
    inv = Inventory(items=[], libraries=[], complete=False)
    assert effective_status(inv, "complete") == "partial"
    assert effective_status(inv, "failed") == "failed"
    assert score_of(1, 2, "complete") == 50
    assert score_of(0, 0, "complete") == 100
    assert score_of(2, 2, "partial") == 0


def test_tool_version_falls_back_when_not_installed(monkeypatch):
    def missing(name):
        raise cyclonedx.importlib_metadata.PackageNotFoundError(name)

    monkeypatch.setattr(cyclonedx.importlib_metadata, "version", missing)
    assert cyclonedx.tool_version() == "unknown"
    monkeypatch.setattr(cyclonedx.importlib_metadata, "version", lambda name: "9.9")
    assert cyclonedx.tool_version() == "9.9"


def test_unknown_primitive_falls_back_to_function(policy):
    doc = run(policy, [item("rsa", "2048", function="key_establishment", primitive="weird"),
                       item("hkdf", function="kdf", path="k.py")]).document
    prims = {a["bom-ref"].split("/")[1]: a["cryptoProperties"]["algorithmProperties"]["primitive"]
             for a in assets(doc)}
    assert prims == {"rsa": "unknown", "hkdf": "kdf"}
