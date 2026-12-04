"""0110 §5.7 — TLS settings, through ``analyze()`` (D13).

Covers: one ``protocol`` item (family ``tls``, D16 ``cbom.protocol.tls``) per
configuration site, for every shape §5.7 lists (nginx, Apache, Go, Node, Java,
Python, .NET, Ruby, PHP); "a minimum without a maximum enables every later
version"; SSL versions; key-exchange groups through the alias table (§5.5),
including the longest-name rule for hybrids and pre-standard names never read as
ML-KEM (D14); named cipher suites split into parts; OpenSSL keywords not
expanded; comment lines skipped.

Detection only: the class a setting gets (rules T1-T3) is the policy tests'
business. How versions, groups and suites sit in ``parts`` is left to the
builder, so they are read through the tolerant helpers below.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from cbom_agent.core.analyze import analyze
from shared.tools.file_scanner import tree_files

TLS10, TLS11, TLS12, TLS13 = "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"
SSL3 = "SSL3.0"


# --------------------------------------------------------------------------
# helpers (public interfaces only)
# --------------------------------------------------------------------------


def _config() -> Any:
    """Default ``CbomConfig`` (the plan names the type, not its module)."""
    from cbom_agent.core import model

    cls = getattr(model, "CbomConfig", None) or getattr(sys.modules[analyze.__module__], "CbomConfig")
    return cls()


def _scan(root: Path) -> Any:
    return analyze(sorted(tree_files(root)), root, _config())


def _root(neutral_dir: Path) -> Path:
    root = neutral_dir.resolve() / "repo"
    root.mkdir()
    return root


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _rel(item: Any, root: Path) -> str:
    path = Path(str(item.path))
    if path.is_absolute():
        path = path.relative_to(root)
    return path.as_posix()


def _protocols(inv: Any, root: Path, rel: str) -> list[Any]:
    return [i for i in inv.items if _rel(i, root) == rel and i.function == "protocol"]


def _one_site(root: Path, rel: str, text: str) -> Any:
    _write(root, rel, text)
    items = _protocols(_scan(root), root, rel)
    assert len(items) == 1, [(i.family, i.parameter, i.line) for i in items]
    assert items[0].family == "tls"
    return items[0]


def _nodes(item: Any) -> Iterator[Any]:
    yield item
    for part in item.parts or ():
        yield from _nodes(part)


def _norm(value: Any) -> str:
    return "" if value is None else re.sub(r"[^a-z0-9]", "", str(value).lower())


def _label(node: Any) -> str:
    return _norm(node.family) + _norm(node.parameter)


_NAMED = re.compile(r"(tls|ssl)\s{0,2}v?\s{0,2}(\d)(?:[._]?(\d))?", re.IGNORECASE)
# A bare version stands alone: no letter, digit or dot glued to it (so "P-384",
# "AES-256" or "secp384r1" never read as a version).
_BARE = re.compile(r"(?<![\w.])(\d)\.(\d)(?![\w.])")


def _versions(item: Any) -> set[str]:
    """Enabled versions, read from the family and parameter of the item and its
    parts: ``TLSv1.2``, ``tls 1.3``, ``TLS1_1``, ``Tls11``, ``SSLv3``, a bare
    ``1.2`` (the sibling vocabulary, ``test_matrix_rows.py``), or a mix of them
    in one string (``"SSL3.0 1.2"``)."""
    found: set[str] = set()
    for node in _nodes(item):
        for value in (node.family, node.parameter):
            text = "" if value is None else str(value)
            for proto, major, minor in _NAMED.findall(text):
                found.add(f"{proto.upper()}{major}.{minor or 0}")
            for major, minor in _BARE.findall(_NAMED.sub(" ", text)):
                found.add(("SSL" if major in "23" else "TLS") + f"{major}.{minor}")
    return found


def _labels(item: Any) -> list[str]:
    return [_label(n) for n in _nodes(item)]


# --------------------------------------------------------------------------
# versions, per shape in §5.7 (exact sets where the design fixes them)
# --------------------------------------------------------------------------

EXACT = [
    ("nginx-list", "nginx/site.conf",
     "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.2;\n}\n", {TLS10, TLS12}),
    ("nginx-ssl3", "nginx/old.conf", "ssl_protocols SSLv3 TLSv1.2;\n", {SSL3, TLS12}),
    ("apache", "apache/httpd.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3\n", {TLS12, TLS13}),
    ("go-min12", "srv/main.go",
     "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n}\n", {TLS12, TLS13}),
    ("go-min13", "srv/main.go",
     "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS13,\n}\n", {TLS13}),
    ("go-min-max", "srv/main.go",
     "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tMaxVersion: tls.VersionTLS11,\n}\n",
     {TLS10, TLS11}),
    ("node-min", "web/server.js",
     "const opts = {\n  minVersion: 'TLSv1.2',\n};\n", {TLS12, TLS13}),
    ("node-min-max", "web/server.js",
     "const opts = {\n  minVersion: 'TLSv1.2',\n  maxVersion: 'TLSv1.2',\n};\n", {TLS12}),
    ("python-min", "app/server.py",
     "ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n", {TLS12, TLS13}),
    ("python-v1", "app/client.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", {TLS10}),
    ("java-enabled", "src/Server.java",
     'socket.setEnabledProtocols(new String[] {"TLSv1.3"});\n', {TLS13}),
    ("dotnet-or", "src/Client.cs",
     "handler.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;\n", {TLS12, TLS13}),
    ("ruby-min", "lib/client.rb",
     "ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION\n", {TLS12, TLS13}),
]


@pytest.mark.parametrize(("case", "rel", "text", "want"), EXACT, ids=[c[0] for c in EXACT])
def test_enabled_versions_exact(
    neutral_dir: Path, case: str, rel: str, text: str, want: set[str],
) -> None:
    item = _one_site(_root(neutral_dir), rel, text)
    assert _versions(item) == want, case


CONTAINS = [
    ("node-secure-protocol", "web/legacy.js",
     "const opts = { secureProtocol: 'TLSv1_method' };\n", TLS10),
    ("java-context", "src/Legacy.java",
     'SSLContext ctx = SSLContext.getInstance("TLSv1.1");\n', TLS11),
    ("dotnet-tls", "src/Legacy.cs", "handler.SslProtocols = SslProtocols.Tls;\n", TLS10),
    ("dotnet-tls11", "src/Legacy11.cs", "handler.SslProtocols = SslProtocols.Tls11;\n", TLS11),
    ("ruby-ssl-version", "lib/legacy.rb", "ctx.ssl_version = :TLSv1\n", TLS10),
    ("php-stream", "web/legacy.php",
     "<?php\nstream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT);\n",
     TLS10),
]


@pytest.mark.parametrize(("case", "rel", "text", "want"), CONTAINS, ids=[c[0] for c in CONTAINS])
def test_enabled_version_is_seen(
    neutral_dir: Path, case: str, rel: str, text: str, want: str,
) -> None:
    item = _one_site(_root(neutral_dir), rel, text)
    assert want in _versions(item), case


def test_protocol_item_cites_the_directive_line(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    item = _one_site(root, "nginx/site.conf",
                     "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n}\n")
    assert item.line == 3


def test_comment_line_is_not_a_setting(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    item = _one_site(root, "nginx/site.conf",
                     "# ssl_protocols TLSv1 TLSv1.1;\nssl_protocols TLSv1.2;\n")
    assert _versions(item) == {TLS12}
    assert item.line == 2


# --------------------------------------------------------------------------
# groups: alias table (§5.5) and hybrids (rows 40-41, D14)
# --------------------------------------------------------------------------

GROUPS = [
    ("secp384r1", "p384"),
    ("prime256v1", "p256"),
    ("secp256r1", "p256"),
    ("secp521r1", "p521"),
    ("X25519", "x25519"),
    ("ffdhe2048", "2048"),
    ("ffdhe3072", "3072"),
]


@pytest.mark.parametrize(("name", "token"), GROUPS, ids=[g[0] for g in GROUPS])
def test_nginx_group_alias(neutral_dir: Path, name: str, token: str) -> None:
    item = _one_site(
        _root(neutral_dir), "nginx/site.conf",
        f"ssl_protocols TLSv1.2;\nssl_ecdh_curve {name};\n",
    )
    groups = [n for n in _nodes(item) if n is not item and n.function == "key_establishment"]
    assert groups, "the configured group must be a key-establishment part"
    assert any(token in _label(n) for n in groups), [_label(n) for n in groups]


def test_group_list_keeps_every_group(neutral_dir: Path) -> None:
    item = _one_site(
        _root(neutral_dir), "nginx/site.conf",
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n",
    )
    labels = _labels(item)
    assert any("mlkem768" in label for label in labels)
    assert any("p384" in label for label in labels)


def test_hybrid_group_is_read_by_its_longest_name(neutral_dir: Path) -> None:
    item = _one_site(
        _root(neutral_dir), "nginx/site.conf",
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve SecP384r1MLKEM1024;\n"
        "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n",
    )
    labels = _labels(item)
    assert any("mlkem1024" in label for label in labels), labels
    assert _versions(item) == {TLS13}


def test_apache_curves_and_hybrid(neutral_dir: Path) -> None:
    item = _one_site(
        _root(neutral_dir), "apache/ssl.conf",
        "SSLProtocol TLSv1.3\nSSLOpenSSLConfCmd Curves X25519MLKEM768\n",
    )
    assert any("mlkem768" in label for label in _labels(item))


def test_prestandard_kyber_is_never_ml_kem(neutral_dir: Path) -> None:
    item = _one_site(
        _root(neutral_dir), "nginx/site.conf",
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519Kyber768Draft00;\n",
    )
    labels = _labels(item)
    assert any("kyber" in label for label in labels), labels
    assert not any("mlkem" in label for label in labels), labels


def test_go_curve_preferences(neutral_dir: Path) -> None:
    item = _one_site(
        _root(neutral_dir), "srv/main.go",
        "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS13,\n"
        "\tCurvePreferences: []tls.CurveID{tls.CurveP384},\n}\n",
    )
    assert any("p384" in label for label in _labels(item))


GROUP_DIRECTIVES = [
    ("node-ecdh-curve", "web/server.js",
     "const opts = {\n  minVersion: 'TLSv1.3',\n  ecdhCurve: 'secp384r1',\n};\n"),
    ("java-named-groups", "src/Boot.java",
     'System.setProperty("jdk.tls.namedGroups", "secp384r1");\n'),
    ("python-set-ecdh-curve", "app/server.py",
     'ctx.minimum_version = ssl.TLSVersion.TLSv1_3\nctx.set_ecdh_curve("secp384r1")\n'),
]


@pytest.mark.parametrize(("case", "rel", "text"), GROUP_DIRECTIVES,
                         ids=[g[0] for g in GROUP_DIRECTIVES])
def test_group_directive_per_shape(neutral_dir: Path, case: str, rel: str, text: str) -> None:
    # §5.7 names these group settings. How adjacent statements group into
    # sites is the builder's, so every protocol item of the file is read.
    root = _root(neutral_dir)
    _write(root, rel, text)
    items = _protocols(_scan(root), root, rel)
    assert items and all(i.family == "tls" for i in items), case
    groups = [_label(n) for i in items for n in _nodes(i)
              if n is not i and n.function == "key_establishment"]
    assert any("p384" in label for label in groups), (case, groups)


SUITE_DIRECTIVES = [
    ("nginx-ssl-ciphers", "nginx/site.conf",
     "server {\n    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n}\n", 2),
    ("apache-cipher-suite", "apache/ssl.conf",
     "<VirtualHost *:443>\n  SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384\n</VirtualHost>\n", 2),
    ("node-ciphers", "web/server.js",
     "const opts = {\n  ciphers: 'ECDHE-ECDSA-AES256-GCM-SHA384',\n};\n", 2),
    ("python-set-ciphers", "app/client.py",
     'import ssl\nctx.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")\n', 2),
]


@pytest.mark.parametrize(("case", "rel", "text", "line"), SUITE_DIRECTIVES,
                         ids=[s[0] for s in SUITE_DIRECTIVES])
def test_cipher_directive_alone_is_a_tls_site(
    neutral_dir: Path, case: str, rel: str, text: str, line: int,
) -> None:
    # §5.7 names these suite settings, so each one alone is a TLS configuration
    # site (versions not visible). Whether an OpenSSL-style name is in the fixed
    # suite table is the builder's (§12), so the parts are not asserted here.
    item = _one_site(_root(neutral_dir), rel, text)
    assert item.line == line, case


# --------------------------------------------------------------------------
# suites: named suites split into parts, keywords not expanded (§5.7)
# --------------------------------------------------------------------------


def _part_labels(item: Any, function: str) -> list[str]:
    return [_label(n) for n in _nodes(item) if n is not item and n.function == function]


@pytest.mark.parametrize(
    ("rel", "text", "cipher", "digest"),
    [
        ("nginx/site.conf",
         "ssl_protocols TLSv1.3;\nssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n",
         "aes256", "384"),
        ("srv/main.go",
         "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n"
         "\tCipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},\n}\n",
         "aes256", "384"),
        ("src/Server.java",
         'engine.setEnabledProtocols(new String[] {"TLSv1.3"});\n'
         'engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});\n',
         "aes128", "256"),
    ],
    ids=["nginx-ciphersuites", "go-ciphersuites", "java-ciphersuites"],
)
def test_named_suite_is_split_into_parts(
    neutral_dir: Path, rel: str, text: str, cipher: str, digest: str,
) -> None:
    # How adjacent statements group into sites is the builder's; read them all.
    root = _root(neutral_dir)
    _write(root, rel, text)
    items = _protocols(_scan(root), root, rel)
    assert items and all(i.family == "tls" for i in items)
    ciphers = [label for i in items for label in _part_labels(i, "symmetric")]
    digests = [label for i in items for label in _part_labels(i, "hash")]
    assert any(cipher in label for label in ciphers), ciphers
    assert any(digest in label for label in digests), digests


def test_openssl_keyword_is_not_expanded(neutral_dir: Path) -> None:
    root = _root(neutral_dir)
    _write(root, "nginx/named.conf",
           "ssl_protocols TLSv1.3;\nssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n")
    _write(root, "nginx/keyword.conf", "ssl_protocols TLSv1.2;\nssl_ciphers HIGH;\n")
    inv = _scan(root)
    (named,) = _protocols(inv, root, "nginx/named.conf")
    assert _part_labels(named, "symmetric")  # positive control
    (keyword,) = _protocols(inv, root, "nginx/keyword.conf")
    # An invisible suite part may be listed as `unknown`; it must name nothing.
    concrete = [
        _label(n) for n in _nodes(keyword)
        if n is not keyword and n.function in ("symmetric", "hash")
        and _norm(n.family) not in ("", "unknown")
    ]
    assert not concrete, concrete
