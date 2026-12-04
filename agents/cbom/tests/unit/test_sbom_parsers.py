"""0110 S2 (RED): library inventory from lock files, manifests and jars.

Design §5.3 (library inventory), §8 F6/F7/F8, §10.1a "Parsers", D25 (secrets in lock
files), D4 (scan a neutral copy). Everything goes through the plan's public interface:
`analyze(files, root, config)` -> `Inventory.libraries` / `Inventory.not_scanned`,
with `files` the walker's own listing (`tree_files`), as the engine's default mode.

Shapes the plan leaves open are read through one helper each, so a builder choice does
not decide a test:
- a library is identified by its purl (type, namespace/name, version), never by the
  `ecosystem` string, whose spelling the design does not fix;
- a `not_scanned` entry only has to name the file (§5.14 `{path, reason}`); its reason
  text is not pinned;
- `CbomConfig` comes from `cbom_agent.core.analyze`, as in the E2E suite (the plan names
  no module for it).
"""

import gc
import importlib
import io
import json
import struct
import time
import zipfile
from collections.abc import Callable
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import unquote

import pytest
import yaml

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.model import Inventory
from shared.tools import file_scanner
from shared.tools.file_scanner import tree_files

ANY = object()  # a version the design leaves to the builder
CAP = file_scanner.MAX_MANIFEST_SIZE  # §5.3: manifest_read_cap == MAX_MANIFEST_SIZE (16 MB)
CANARIES = ("s3cr3tUser", "s3cr3tPass", "s3cr3tQuery", "s3cr3tFrag")


# ---------------------------------------------------------------- helpers


def _write(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, body in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            dest.write_bytes(body)
        else:
            dest.write_text(body, encoding="utf-8")


def _scan(root: Path) -> Inventory:
    files = list(tree_files(root))
    assert files, "empty scan"  # §10: an empty scan cannot pass
    return analyze(files, root, CbomConfig())


def _repo(neutral_dir: Path, files: dict[str, str | bytes]) -> Inventory:
    root = neutral_dir / "repo"
    root.mkdir()
    _write(root, files)
    return _scan(root)


def _purl(purl: str) -> tuple[str, str, str | None]:
    """(type, namespace/name, version) of a purl; qualifiers and subpath dropped."""
    body = purl.split("#", 1)[0].split("?", 1)[0]
    assert body.startswith("pkg:"), purl
    kind, _, rest = body[4:].partition("/")
    path, at, version = rest.rpartition("@")
    if not at:
        path, version = rest, None
    return kind.lower(), unquote(path).lower(), (unquote(version) if version else None)


def _version_eq(kind: str, got: str | None, want: object) -> bool:
    if want is ANY:
        return True
    if kind == "golang" and got is not None and isinstance(want, str):
        return got.lstrip("v") == want.lstrip("v")
    return got == want


def _matches(lib: object, kind: str, name: str, version: object) -> bool:
    got_kind, got_name, purl_version = _purl(lib.purl)
    if (got_kind, got_name) != (kind, name.lower()):
        return False
    return _version_eq(kind, lib.version, version) and (
        version is ANY or version is None or _version_eq(kind, purl_version, version)
    )


def _find(inv: Inventory, kind: str, name: str, version: object = ANY) -> list:
    return [lib for lib in inv.libraries if _matches(lib, kind, name, version)]


def _named(inv: Inventory, kind: str, name: str) -> list:
    return _find(inv, kind, name, ANY)


def _not_scanned_names(inv: Inventory, rel: str) -> bool:
    return any(rel in str(entry) for entry in inv.not_scanned)


def _library_text(inv: Inventory) -> str:
    fields = ("ecosystem", "name", "version", "purl", "path")
    return "\n".join(
        " ".join(str(getattr(lib, f, "")) for f in fields) for lib in inv.libraries
    )


# ---------------------------------------------------------------- jar builders


def _pom(group: str, artifact: str, version: str) -> bytes:
    return f"groupId={group}\nartifactId={artifact}\nversion={version}\n".encode()


def _pom_name(group: str, artifact: str) -> str:
    return f"META-INF/maven/{group}/{artifact}/pom.properties"


def _jar(members: list[tuple[str, bytes]], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=method) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def _pom_jar(group: str, artifact: str, version: str) -> bytes:
    return _jar([(_pom_name(group, artifact), _pom(group, artifact, version))])


def _eocd(data: bytes) -> tuple[int, int, int, int]:
    """(position, entries, cd size, cd offset) of the end-of-central-directory record."""
    pos = data.rfind(b"PK\x05\x06")
    _sig, _d, _cd, _n_disk, entries, size, offset, _clen = struct.unpack(
        "<4s4H2LH", data[pos:pos + 22],
    )
    return pos, entries, size, offset


def _with_zip64_locator(data: bytes) -> bytes:
    """A valid small zip with a ZIP64 end record and locator spliced in before the EOCD."""
    pos, entries, size, offset = _eocd(data)
    record = struct.pack(
        "<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, entries, entries, size, offset,
    )
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, pos, 1)
    return data[:pos] + record + locator + data[pos:]


def _without_eocd(data: bytes) -> bytes:
    pos, *_ = _eocd(data)
    return data[:pos]


def _corrupt_central_directory(data: bytes) -> bytes:
    _pos, _n, _size, offset = _eocd(data)
    return data[:offset] + b"\0\0\0\0" + data[offset + 4:]


def _many_entries(count: int) -> bytes:
    pom = (_pom_name("org.bouncycastle", "bcpkix-jdk18on"), _pom(
        "org.bouncycastle", "bcpkix-jdk18on", "1.77"))
    fill = [(f"x/{i}.class", b"") for i in range(count - 1)]
    return _jar([pom, *fill], method=zipfile.ZIP_STORED)


def _big_central_directory() -> bytes:
    pom = (_pom_name("org.bouncycastle", "bcpkix-jdk18on"), _pom(
        "org.bouncycastle", "bcpkix-jdk18on", "1.77"))
    fill = [(f"{i:04d}" + "n" * 60_000, b"") for i in range(72)]
    return _jar([pom, *fill], method=zipfile.ZIP_STORED)


def _padded_pom(total: int) -> bytes:
    head = _pom("org.bouncycastle", "bcpkix-jdk18on", "1.77")
    pad = total - len(head)
    lines, rest = divmod(pad, 64)
    body = b"".join(b"#" + bytes(f"{i:062d}", "ascii") + b"\n" for i in range(lines))
    return head + body + (b"#" * rest)


def _big_member_jar(total: int) -> bytes:
    name = _pom_name("org.bouncycastle", "bcpkix-jdk18on")
    return _jar([(name, _padded_pom(total))], method=zipfile.ZIP_STORED)


def _high_ratio_jar() -> bytes:
    head = _pom("org.bouncycastle", "bcpkix-jdk18on", "1.77")
    data = head + b"#" + b"a" * 60_000 + b"\n"
    return _jar([(_pom_name("org.bouncycastle", "bcpkix-jdk18on"), data)])


def _jar_of_size(size: int) -> bytes:
    """An ordinary jar of exactly `size` bytes: the pom, then one stored filler member."""
    pom = (_pom_name("org.bouncycastle", "bcpkix-jdk18on"),
           _pom("org.bouncycastle", "bcpkix-jdk18on", "1.77"))
    base = len(_jar([pom, ("filler.bin", b"")], method=zipfile.ZIP_STORED))
    data = _jar([pom, ("filler.bin", b"\0" * (size - base))], method=zipfile.ZIP_STORED)
    assert len(data) == size
    return data


CONTROL_JAR = {"lib/good.jar": _pom_jar("com.nimbusds", "nimbus-jose-jwt", "9.37.3")}


# ---------------------------------------------------------------- ecosystem fixtures

NPM_V1 = json.dumps({
    "name": "app", "version": "1.0.0", "lockfileVersion": 1,
    "dependencies": {
        "node-forge": {"version": "1.3.1", "resolved": "https://registry.npmjs.org/node-forge/-/node-forge-1.3.1.tgz"},
        "jose": {"version": "4.15.4", "dependencies": {"crypto-js": {"version": "4.2.0"}}},
    },
})

NPM_V2 = json.dumps({
    "name": "app", "version": "1.0.0", "lockfileVersion": 2,
    "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"node-forge": "^1.3.1"}},
        "node_modules/node-forge": {"version": "1.3.1"},
        "node_modules/@noble/hashes": {"version": "1.3.2"},
    },
    "dependencies": {"node-forge": {"version": "1.3.1"}, "@noble/hashes": {"version": "1.3.2"}},
})

NPM_V3 = json.dumps({
    "name": "app", "version": "1.0.0", "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/jsonwebtoken": {"version": "9.0.2"},
        "node_modules/jsonwebtoken/node_modules/jws": {"version": "3.2.2"},
        "node_modules/@noble/curves": {"version": "1.4.0"},
        "node_modules/tweetnacl": {"version": "1.0.3"},
    },
})

PNPM_V6 = """lockfileVersion: '6.0'

dependencies:
  node-forge:
    specifier: ^1.3.1
    version: 1.3.1

packages:

  /node-forge@1.3.1:
    resolution: {integrity: sha512-abc}
    dev: false

  /@noble/hashes@1.3.2:
    resolution: {integrity: sha512-def}
    dev: false
"""

PNPM_V9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      jose:
        specifier: ^5.2.0
        version: 5.2.0

packages:

  jose@5.2.0:
    resolution: {integrity: sha512-abc}

  '@noble/curves@1.4.0':
    resolution: {integrity: sha512-def}

snapshots:

  jose@5.2.0: {}

  '@noble/curves@1.4.0': {}
"""

YARN_V1 = """# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@noble/hashes@^1.3.2", "@noble/hashes@~1.3.0":
  version "1.3.2"
  resolved "https://registry.yarnpkg.com/@noble/hashes/-/hashes-1.3.2.tgz#abc"
  integrity sha512-abc

node-forge@^1.3.1:
  version "1.3.1"
  resolved "https://registry.yarnpkg.com/node-forge/-/node-forge-1.3.1.tgz#def"
  integrity sha512-def
"""

YARN_BERRY = """# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"crypto-js@npm:^4.2.0":
  version: 4.2.0
  resolution: "crypto-js@npm:4.2.0"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"tweetnacl@npm:^1.0.3, tweetnacl@npm:~1.0.0":
  version: 1.0.3
  resolution: "tweetnacl@npm:1.0.3"
  checksum: 10c0/def
  languageName: node
  linkType: hard
"""

PACKAGE_JSON = json.dumps({
    "name": "app", "version": "1.0.0",
    "dependencies": {"jose": "^5.2.0", "node-forge": "1.3.1"},
    "devDependencies": {"crypto-js": "~4.2.0"},
})

POETRY_LOCK = """# This file is automatically @generated by Poetry 1.8.2 and should not be changed by hand.

[[package]]
name = "cryptography"
version = "42.0.5"
description = "cryptography is a package which provides cryptographic recipes and primitives."
optional = false
python-versions = ">=3.7"
files = []

[[package]]
name = "pynacl"
version = "1.5.0"
description = "Python binding to the Networking and Cryptography (NaCl) library"
optional = false
python-versions = ">=3.6"
files = []

[metadata]
lock-version = "2.0"
python-versions = "^3.12"
content-hash = "abc"
"""

UV_LOCK = """version = 1
requires-python = ">=3.12"

[[package]]
name = "pycryptodome"
version = "3.20.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "liboqs-python"
version = "0.10.0"
source = { registry = "https://pypi.org/simple" }
"""

PIPFILE_LOCK = json.dumps({
    "_meta": {"hash": {"sha256": "abc"}, "pipfile-spec": 6,
              "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}]},
    "default": {"pyopenssl": {"hashes": ["sha256:abc"], "version": "==24.1.0"}},
    "develop": {"pycryptodomex": {"hashes": ["sha256:def"], "version": "==3.20.0"}},
})

REQUIREMENTS = """# crypto deps
cryptography==42.0.5
pycryptodome>=3.20
pynacl
pyopenssl~=24.0
liboqs-python==0.10.0 ; python_version >= "3.8"
"""

CARGO_LOCK = """# This file is automatically @generated by Cargo.
version = 3

[[package]]
name = "ring"
version = "0.17.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "rustls"
version = "0.23.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "def"
dependencies = [
 "ring",
]
"""

COMPOSER_LOCK = json.dumps({
    "content-hash": "abc",
    "packages": [{"name": "phpseclib/phpseclib", "version": "3.0.37", "type": "library"}],
    "packages-dev": [{"name": "paragonie/halite", "version": "5.1.0", "type": "library"}],
})

NUGET_LOCK = json.dumps({
    "version": 1,
    "dependencies": {
        "net8.0": {
            "BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.3.0, )",
                                          "resolved": "2.3.0", "contentHash": "abc"},
            "System.Security.Cryptography.Pkcs": {"type": "Transitive", "resolved": "8.0.0",
                                                  "contentHash": "def"},
        },
    },
})

GO_SUM = """golang.org/x/crypto v0.21.0 h1:abc=
golang.org/x/crypto v0.21.0/go.mod h1:def=
github.com/cloudflare/circl v1.3.7 h1:ghi=
github.com/cloudflare/circl v1.3.7/go.mod h1:jkl=
"""

GO_MOD = """module example.com/app

go 1.22

require golang.org/x/crypto v0.21.0

require (
\tgithub.com/cloudflare/circl v1.3.7 // indirect
)
"""

GEMFILE_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    ffi (1.16.3)
    openssl (3.2.0)
    rbnacl (7.1.1)
      ffi (~> 1)

PLATFORMS
  ruby

DEPENDENCIES
  openssl
  rbnacl

BUNDLED WITH
   2.5.6
"""

GRADLE_LOCK = """# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
com.nimbusds:nimbus-jose-jwt:9.37.3=compileClasspath,runtimeClasspath
io.jsonwebtoken:jjwt-api:0.12.5=runtimeClasspath
org.bouncycastle:bcprov-jdk18on:1.77=compileClasspath,runtimeClasspath
empty=annotationProcessor
"""

ECOSYSTEM_CASES = [
    ("npm-lock-v1", {"package-lock.json": NPM_V1},
     [("npm", "node-forge", "1.3.1"), ("npm", "jose", "4.15.4"), ("npm", "crypto-js", "4.2.0")]),
    ("npm-lock-v2", {"package-lock.json": NPM_V2},
     [("npm", "node-forge", "1.3.1"), ("npm", "@noble/hashes", "1.3.2")]),
    ("npm-lock-v3", {"package-lock.json": NPM_V3},
     [("npm", "jsonwebtoken", "9.0.2"), ("npm", "jws", "3.2.2"),
      ("npm", "@noble/curves", "1.4.0"), ("npm", "tweetnacl", "1.0.3")]),
    ("pnpm-v6", {"pnpm-lock.yaml": PNPM_V6},
     [("npm", "node-forge", "1.3.1"), ("npm", "@noble/hashes", "1.3.2")]),
    ("pnpm-v9", {"pnpm-lock.yaml": PNPM_V9},
     [("npm", "jose", "5.2.0"), ("npm", "@noble/curves", "1.4.0")]),
    ("yarn-v1", {"yarn.lock": YARN_V1},
     [("npm", "@noble/hashes", "1.3.2"), ("npm", "node-forge", "1.3.1")]),
    ("yarn-berry", {"yarn.lock": YARN_BERRY},
     [("npm", "crypto-js", "4.2.0"), ("npm", "tweetnacl", "1.0.3")]),
    ("package-json-no-lock", {"package.json": PACKAGE_JSON},
     [("npm", "jose", None), ("npm", "node-forge", ANY), ("npm", "crypto-js", None)]),
    ("poetry", {"poetry.lock": POETRY_LOCK},
     [("pypi", "cryptography", "42.0.5"), ("pypi", "pynacl", "1.5.0")]),
    ("uv", {"uv.lock": UV_LOCK},
     [("pypi", "pycryptodome", "3.20.0"), ("pypi", "liboqs-python", "0.10.0")]),
    ("pipfile-lock", {"Pipfile.lock": PIPFILE_LOCK},
     [("pypi", "pyopenssl", "24.1.0"), ("pypi", "pycryptodomex", "3.20.0")]),
    ("requirements", {"requirements.txt": REQUIREMENTS},
     [("pypi", "cryptography", "42.0.5"), ("pypi", "pycryptodome", None),
      ("pypi", "pynacl", None), ("pypi", "pyopenssl", None),
      ("pypi", "liboqs-python", "0.10.0")]),
    ("requirements-glob", {"requirements-prod.txt": "cryptography==42.0.5\n"},
     [("pypi", "cryptography", "42.0.5")]),
    ("cargo", {"Cargo.lock": CARGO_LOCK},
     [("cargo", "ring", "0.17.8"), ("cargo", "rustls", "0.23.5")]),
    ("composer", {"composer.lock": COMPOSER_LOCK},
     [("composer", "phpseclib/phpseclib", "3.0.37"), ("composer", "paragonie/halite", "5.1.0")]),
    ("nuget", {"packages.lock.json": NUGET_LOCK},
     [("nuget", "bouncycastle.cryptography", "2.3.0"),
      ("nuget", "system.security.cryptography.pkcs", "8.0.0")]),
    ("go-sum", {"go.sum": GO_SUM, "go.mod": GO_MOD},
     [("golang", "golang.org/x/crypto", "v0.21.0"), ("golang", "github.com/cloudflare/circl", "v1.3.7")]),
    ("go-mod-no-sum", {"go.mod": GO_MOD},
     [("golang", "golang.org/x/crypto", ANY), ("golang", "github.com/cloudflare/circl", ANY)]),
    ("gemfile-lock", {"Gemfile.lock": GEMFILE_LOCK},
     [("gem", "openssl", "3.2.0"), ("gem", "rbnacl", "7.1.1"), ("gem", "ffi", "1.16.3")]),
    ("gradle-lockfile", {"gradle.lockfile": GRADLE_LOCK},
     [("maven", "com.nimbusds/nimbus-jose-jwt", "9.37.3"),
      ("maven", "io.jsonwebtoken/jjwt-api", "0.12.5"),
      ("maven", "org.bouncycastle/bcprov-jdk18on", "1.77")]),
    ("jar-pom-properties", {"lib/bcprov.jar": _pom_jar("org.bouncycastle", "bcprov-jdk18on", "1.77")},
     [("maven", "org.bouncycastle/bcprov-jdk18on", "1.77")]),
]


# ---------------------------------------------------------------- §5.3 one case per ecosystem


@pytest.mark.parametrize(
    ("files", "expected"),
    [pytest.param(files, expected, id=case) for case, files, expected in ECOSYSTEM_CASES],
)
def test_each_ecosystem_lists_its_libraries(neutral_dir, files, expected):
    inv = _repo(neutral_dir, files)
    for kind, name, version in expected:
        hits = _find(inv, kind, name, version)
        assert len(hits) == 1, (kind, name, version, [lib.purl for lib in inv.libraries])
        assert hits[0].purl.startswith(f"pkg:{kind}/")
        assert hits[0].name


def test_gemfile_lock_dependency_constraint_is_not_a_version(neutral_dir):
    """`ffi (~> 1)` under rbnacl is a constraint line, not a second ffi spec."""
    inv = _repo(neutral_dir, {"Gemfile.lock": GEMFILE_LOCK})
    assert [lib.version for lib in _named(inv, "gem", "ffi")] == ["1.16.3"]


def test_gradle_lockfile_empty_marker_is_not_a_library(neutral_dir):
    inv = _repo(neutral_dir, {"gradle.lockfile": GRADLE_LOCK})
    assert len(_named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")) == 1
    assert not any("empty" == _purl(lib.purl)[1].rsplit("/", 1)[-1] for lib in inv.libraries)


def test_nuget_package_in_two_frameworks_is_one_library(neutral_dir):
    lock = json.loads(NUGET_LOCK)
    lock["dependencies"]["net6.0"] = lock["dependencies"]["net8.0"]
    inv = _repo(neutral_dir, {"packages.lock.json": json.dumps(lock)})
    assert len(_named(inv, "nuget", "bouncycastle.cryptography")) == 1


def test_jar_manifest_mf_is_the_fallback(neutral_dir):
    manifest = (
        "Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.77\r\n"
        "Implementation-Title: bcprov\r\nImplementation-Version: 1.77\r\n"
        "Implementation-Vendor-Id: org.bouncycastle\r\n\r\n"
    ).encode()
    inv = _repo(neutral_dir, {"lib/bcprov.jar": _jar([("META-INF/MANIFEST.MF", manifest)])})
    hits = [lib for lib in inv.libraries if lib.purl.startswith("pkg:maven/")]
    assert len(hits) == 1, [lib.purl for lib in inv.libraries]
    assert hits[0].version == "1.77"
    assert "bcprov" in _purl(hits[0].purl)[1]


def test_pom_properties_wins_over_manifest_mf(neutral_dir):
    manifest = b"Manifest-Version: 1.0\r\nImplementation-Title: other\r\nImplementation-Version: 9.9\r\n\r\n"
    jar = _jar([
        ("META-INF/MANIFEST.MF", manifest),
        (_pom_name("org.bouncycastle", "bcprov-jdk18on"),
         _pom("org.bouncycastle", "bcprov-jdk18on", "1.77")),
    ])
    inv = _repo(neutral_dir, {"lib/bcprov.jar": jar})
    assert len(_find(inv, "maven", "org.bouncycastle/bcprov-jdk18on", "1.77")) == 1
    assert not any(lib.version == "9.9" for lib in inv.libraries)


# ---------------------------------------------------------------- one component per purl


def test_same_purl_in_two_lock_files_is_one_library(neutral_dir):
    inv = _repo(neutral_dir, {
        "web/package-lock.json": NPM_V2,
        "admin/package-lock.json": NPM_V2,
    })
    assert len(_find(inv, "npm", "node-forge", "1.3.1")) == 1
    assert len(_find(inv, "npm", "@noble/hashes", "1.3.2")) == 1


def test_same_purl_from_lock_and_requirements_is_one_library(neutral_dir):
    inv = _repo(neutral_dir, {
        "poetry.lock": POETRY_LOCK,
        "requirements.txt": "cryptography==42.0.5\n",
    })
    assert len(_find(inv, "pypi", "cryptography", "42.0.5")) == 1


def test_package_json_beside_its_lock_takes_the_locked_version(neutral_dir):
    inv = _repo(neutral_dir, {"package.json": PACKAGE_JSON, "package-lock.json": NPM_V1})
    assert [lib.version for lib in _named(inv, "npm", "node-forge")] == ["1.3.1"]
    assert [lib.version for lib in _named(inv, "npm", "jose")] == ["4.15.4"]


# ---------------------------------------------------------------- manifests are not code


def test_manifest_under_a_tests_directory_is_still_read(neutral_dir):
    """§5.3: manifests are exempt from is_test_file."""
    inv = _repo(neutral_dir, {"tests/integration/requirements.txt": "cryptography==42.0.5\n"})
    assert len(_find(inv, "pypi", "cryptography", "42.0.5")) == 1


def test_package_json_is_not_dropped_as_generated(neutral_dir):
    """§5.3: is_generated_file classes package.json as generated; manifests are exempt."""
    inv = _repo(neutral_dir, {"package.json": PACKAGE_JSON})
    assert _named(inv, "npm", "jose")


def test_root_under_a_directory_named_tests_is_inventoried(neutral_dir):
    """F25 / §5.5: classification is root-relative."""
    root = neutral_dir / "tests" / "repo"
    root.mkdir(parents=True)
    _write(root, {"poetry.lock": POETRY_LOCK, "lib/bcprov.jar": _pom_jar(
        "org.bouncycastle", "bcprov-jdk18on", "1.77")})
    inv = _scan(root)
    assert len(_find(inv, "pypi", "cryptography", "42.0.5")) == 1
    assert len(_find(inv, "maven", "org.bouncycastle/bcprov-jdk18on", "1.77")) == 1


def test_vultureignored_lock_file_is_not_inventoried(neutral_dir):
    inv = _repo(neutral_dir, {
        ".vultureignore": "legacy/\n",
        "legacy/Cargo.lock": CARGO_LOCK,
        "poetry.lock": POETRY_LOCK,
    })
    assert _named(inv, "pypi", "cryptography")
    assert not _named(inv, "cargo", "ring")


# ---------------------------------------------------------------- D25 version rule


@pytest.mark.parametrize(
    ("raw", "kept"),
    [
        pytest.param("1.3.1", True, id="semver"),
        pytest.param("1.0.0-beta.1", True, id="prerelease"),
        pytest.param("1.2.3+build.5", True, id="build-metadata"),
        pytest.param("2.0.0_rc~1!", True, id="all-allowed-punctuation"),
        pytest.param("v0.21.0", True, id="leading-v"),
        pytest.param("1" + "a" * 127, True, id="128-chars"),
        pytest.param("1" + "a" * 128, False, id="129-chars"),
        pytest.param(".1.0", False, id="bad-first-char-dot"),
        pytest.param("-1.0", False, id="bad-first-char-dash"),
        pytest.param("^1.2.0", False, id="range"),
        pytest.param("1.2.3 4", False, id="space"),
        pytest.param("file:../local-x", False, id="file-path"),
        pytest.param("https://registry.example/x/-/x-1.0.0.tgz", False, id="tarball-url"),
        pytest.param("github:owner/repo#abc", False, id="github-shorthand"),
        pytest.param("npm:other@1.0.0", False, id="npm-alias"),
        pytest.param(
            "git+https://s3cr3tUser:s3cr3tPass@git.example/x.git?s3cr3tQuery=1#s3cr3tFrag",
            False, id="credentialed-git-url",
        ),
    ],
)
def test_lock_version_kept_only_when_it_matches_the_version_pattern(neutral_dir, raw, kept):
    lock = json.dumps({
        "name": "app", "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, "node_modules/node-forge": {"version": raw}},
    })
    inv = _repo(neutral_dir, {"package-lock.json": lock})
    hits = _named(inv, "npm", "node-forge")
    assert len(hits) == 1, [lib.purl for lib in inv.libraries]
    assert hits[0].version == (raw if kept else None)
    if not kept:
        assert raw not in _library_text(inv)


# ---------------------------------------------------------------- D25 credentials never stored

_CRED = "https://s3cr3tUser:s3cr3tPass@private.example/simple?s3cr3tQuery=1#s3cr3tFrag"

CREDENTIAL_CASES = [
    ("package-lock-resolved", {"package-lock.json": json.dumps({
        "name": "app", "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, "node_modules/node-forge": {
            "version": "1.3.1", "resolved": _CRED.replace("/simple", "/node-forge-1.3.1.tgz")}},
    })}, ("npm", "node-forge")),
    ("package-lock-git-version", {"package-lock.json": json.dumps({
        "name": "app", "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, "node_modules/node-forge": {
            "version": "git+" + _CRED.replace("/simple", "/x.git"),
            "resolved": "git+" + _CRED.replace("/simple", "/x.git")}},
    })}, ("npm", "node-forge")),
    ("yarn-v1-resolved", {"yarn.lock": (
        "# yarn lockfile v1\n\n\nnode-forge@^1.3.1:\n  version \"1.3.1\"\n"
        f"  resolved \"{_CRED}\"\n  integrity sha512-abc\n"
    )}, ("npm", "node-forge")),
    ("poetry-source", {"poetry.lock": POETRY_LOCK.replace(
        'files = []\n\n[[package]]\nname = "pynacl"',
        f'files = []\n\n[package.source]\ntype = "legacy"\nurl = "{_CRED}"\nreference = "private"\n\n'
        '[[package]]\nname = "pynacl"',
    )}, ("pypi", "cryptography")),
    ("uv-registry", {"uv.lock": UV_LOCK.replace("https://pypi.org/simple", _CRED)},
     ("pypi", "pycryptodome")),
    ("pipfile-source", {"Pipfile.lock": PIPFILE_LOCK.replace("https://pypi.org/simple", _CRED)},
     ("pypi", "pyopenssl")),
    ("requirements-index-and-direct-url", {"requirements.txt": (
        f"--index-url {_CRED}\ncryptography==42.0.5\n"
        f"pynacl @ {_CRED.replace('/simple', '/pynacl-1.5.0.tar.gz')}\n"
    )}, ("pypi", "cryptography")),
    ("cargo-git-source", {"Cargo.lock": CARGO_LOCK.replace(
        "registry+https://github.com/rust-lang/crates.io-index", "git+" + _CRED, 1,
    )}, ("cargo", "rustls")),
    ("composer-dist", {"composer.lock": json.dumps({"packages": [{
        "name": "phpseclib/phpseclib", "version": "3.0.37",
        "dist": {"type": "zip", "url": _CRED}, "source": {"type": "git", "url": _CRED},
    }]})}, ("composer", "phpseclib/phpseclib")),
    ("gemfile-remote", {"Gemfile.lock": GEMFILE_LOCK.replace("https://rubygems.org/", _CRED)},
     ("gem", "rbnacl")),
]


@pytest.mark.parametrize(
    ("files", "control"),
    [pytest.param(files, control, id=case) for case, files, control in CREDENTIAL_CASES],
)
def test_lock_file_credentials_never_reach_the_inventory(neutral_dir, files, control):
    fixture = "".join(files.values())
    assert all(canary in fixture for canary in CANARIES)  # the fixture really carries them
    inv = _repo(neutral_dir, files)
    assert _named(inv, *control), [lib.purl for lib in inv.libraries]
    text = _library_text(inv) + repr(inv.not_scanned)
    for canary in CANARIES:
        assert canary not in text


def test_lock_file_credentials_never_reach_the_document(neutral_dir):
    """§10.1a: a git+https://user:token@host version leaves no userinfo in the document."""
    from cbom_agent.core.assemble import assemble
    from cbom_agent.core.policy import load_policy

    case = dict((c[0], c[1]) for c in CREDENTIAL_CASES)["package-lock-git-version"]
    inv = _repo(neutral_dir, case)
    out = assemble(inv, load_policy(), scope="full", status="complete")
    assert out.document is not None
    dumped = json.dumps(out.document) + json.dumps(out.findings) + json.dumps(out.pqc_readiness)
    assert "node-forge" in dumped
    for canary in CANARIES:
        assert canary not in dumped


# ---------------------------------------------------------------- caps


def test_lock_file_at_the_manifest_cap_is_read(neutral_dir):
    inv = _repo(neutral_dir, {"package-lock.json": _padded_lock(CAP)})
    assert len(_find(inv, "npm", "node-forge", "1.3.1")) == 1
    assert not _not_scanned_names(inv, "package-lock.json")


def test_lock_file_over_the_manifest_cap_is_not_read(neutral_dir):
    inv = _repo(neutral_dir, {"package-lock.json": _padded_lock(CAP + 1), **CONTROL_JAR})
    assert _named(inv, "maven", "com.nimbusds/nimbus-jose-jwt")
    assert not _named(inv, "npm", "node-forge")
    assert _not_scanned_names(inv, "package-lock.json")


def _padded_lock(size: int) -> str:
    doc = {"name": "app", "lockfileVersion": 3, "_pad": "",
           "packages": {"": {"name": "app"}, "node_modules/node-forge": {"version": "1.3.1"}}}
    base = len(json.dumps(doc).encode())
    doc["_pad"] = "p" * (size - base)
    text = json.dumps(doc)
    assert len(text.encode()) == size
    return text


# ---------------------------------------------------------------- F6 unparseable lock files

BROKEN_LOCKS = [
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {"node_modules/node-forge": '),
    ("Pipfile.lock", '{"default": {"pyopenssl": '),
    ("composer.lock", '{"packages": [{"name": "phpseclib/phpseclib"'),
    ("packages.lock.json", '{"version": 1, "dependencies": {'),
    ("poetry.lock", '[[package]\nname = "cryptography"\nversion = "42.0.5"\n'),
    ("uv.lock", 'version = 1\n[[package]]\nname = "pycryptodome\n'),
    ("Cargo.lock", '[[package]]\nname = "ring"\nversion = 0.17.8.\n'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  jose@5.2.0: [unclosed\n"),
    ("yarn.lock", '__metadata:\n  version: 8\n"jose@npm:^5": {unclosed\n'),
]


@pytest.mark.parametrize(("name", "body"), BROKEN_LOCKS, ids=[n for n, _ in BROKEN_LOCKS])
def test_unparseable_lock_file_is_listed_not_scanned_and_others_still_read(
    neutral_dir, name, body,
):
    """F6: each file is parsed alone; an error becomes a not_scanned entry, never a crash."""
    inv = _repo(neutral_dir, {f"svc/{name}": body, "gradle.lockfile": GRADLE_LOCK})
    assert len(_named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")) == 1
    assert _not_scanned_names(inv, f"svc/{name}")
    assert not inv.items


WRONG_SHAPES = [
    ("package-lock.json", "[]"),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": 5}'),
    ("composer.lock", '{"packages": "phpseclib/phpseclib"}'),
    ("packages.lock.json", '{"version": 1, "dependencies": []}'),
    ("Pipfile.lock", '{"default": ["pyopenssl"]}'),
    ("poetry.lock", 'package = "cryptography"\n'),
    ("Cargo.lock", "[[package]]\nversion = 3\n"),
    ("pnpm-lock.yaml", "- just\n- a list\n"),
    ("yarn.lock", "__metadata: 7\n"),
]


@pytest.mark.parametrize(("name", "body"), WRONG_SHAPES, ids=[f"{n}:{b[:12]}" for n, b in WRONG_SHAPES])
def test_lock_file_of_the_wrong_shape_never_crashes(neutral_dir, name, body):
    inv = _repo(neutral_dir, {f"svc/{name}": body, "gradle.lockfile": GRADLE_LOCK})
    assert len(_named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")) == 1


def test_unparseable_lock_file_raises_no_finding(neutral_dir):
    """F6: "no finding" -- the assembled result has none and the readiness is not failed."""
    from cbom_agent.core.assemble import assemble
    from cbom_agent.core.policy import load_policy

    inv = _repo(neutral_dir, {"poetry.lock": BROKEN_LOCKS[4][1], "gradle.lockfile": GRADLE_LOCK})
    assert _not_scanned_names(inv, "poetry.lock")
    out = assemble(inv, load_policy(), scope="full", status="complete")
    assert out.findings == []
    assert out.pqc_readiness["status"] != "failed"


# ---------------------------------------------------------------- F7 jar bounds

JAR_REFUSED = [
    ("over-16mb", lambda: _jar_of_size(file_scanner.MAX_MANIFEST_SIZE + 1)),
    ("no-eocd", lambda: _without_eocd(_pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77"))),
    ("zip64-locator", lambda: _with_zip64_locator(
        _pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77"))),
    ("4097-entries", lambda: _many_entries(4097)),
    ("cd-over-4mb", _big_central_directory),
    ("member-over-64kb", lambda: _big_member_jar(64 * 1024 + 1)),
    ("ratio-over-100", _high_ratio_jar),
    ("corrupt", lambda: _corrupt_central_directory(
        _pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77"))),
]


@pytest.mark.parametrize(("case", "build"), JAR_REFUSED, ids=[c for c, _ in JAR_REFUSED])
def test_jar_outside_its_bounds_gives_no_library_and_a_not_scanned_entry(
    neutral_dir, case, build: Callable[[], bytes],
):
    """F7: one bound broken per jar; the jar's pom.properties is otherwise valid."""
    inv = _repo(neutral_dir, {**CONTROL_JAR, "lib/case.jar": build()})
    assert len(_find(inv, "maven", "com.nimbusds/nimbus-jose-jwt", "9.37.3")) == 1
    assert not _named(inv, "maven", "org.bouncycastle/bcpkix-jdk18on"), case
    assert _not_scanned_names(inv, "lib/case.jar"), case


JAR_ACCEPTED = [
    ("4096-entries", lambda: _many_entries(4096)),
    ("member-exactly-64kb", lambda: _big_member_jar(64 * 1024)),
    ("plain", lambda: _pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77")),
]


@pytest.mark.parametrize(("case", "build"), JAR_ACCEPTED, ids=[c for c, _ in JAR_ACCEPTED])
def test_jar_at_its_bounds_is_read(neutral_dir, case, build):
    inv = _repo(neutral_dir, {"lib/case.jar": build()})
    assert len(_find(inv, "maven", "org.bouncycastle/bcpkix-jdk18on", "1.77")) == 1, case
    assert not _not_scanned_names(inv, "lib/case.jar")


def test_jar_at_the_16mb_cap_is_read(neutral_dir):
    """At the cap is read: the existing readers refuse only `st_size > cap`."""
    inv = _repo(neutral_dir, {"lib/case.jar": _jar_of_size(file_scanner.MAX_MANIFEST_SIZE)})
    assert len(_find(inv, "maven", "org.bouncycastle/bcpkix-jdk18on", "1.77")) == 1


def test_nested_jar_is_not_opened(neutral_dir):
    inner = _pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77")
    outer = _jar([
        (_pom_name("com.example", "app"), _pom("com.example", "app", "1.0.0")),
        ("BOOT-INF/lib/bcpkix-jdk18on-1.77.jar", inner),
    ])
    inv = _repo(neutral_dir, {"lib/app.jar": outer})
    assert len(_find(inv, "maven", "com.example/app", "1.0.0")) == 1
    assert not _named(inv, "maven", "org.bouncycastle/bcpkix-jdk18on")


@pytest.mark.parametrize("pruned", ["target", "build", "vendor"])
def test_jar_under_a_default_ignored_build_dir_is_pruned(neutral_dir, pruned):
    """§5.3 known gap: jars under build/, target/, vendor/ stay pruned by the ignore file."""
    inv = _repo(neutral_dir, {
        f"{pruned}/bcpkix.jar": _pom_jar("org.bouncycastle", "bcpkix-jdk18on", "1.77"),
        **CONTROL_JAR,
    })
    assert _named(inv, "maven", "com.nimbusds/nimbus-jose-jwt")
    assert not _named(inv, "maven", "org.bouncycastle/bcpkix-jdk18on")


# ---------------------------------------------------------------- F8 YAML locks

PNPM_ALIAS = """lockfileVersion: '6.0'

packages:

  /node-forge@1.3.1: &forge
    resolution: {integrity: sha512-abc}
    dev: false

  /jose@4.15.4: *forge
"""

YARN_ANCHOR_ONLY = YARN_BERRY.replace('"crypto-js@npm:^4.2.0":\n', '"crypto-js@npm:^4.2.0": &a\n')
assert "&a\n" in YARN_ANCHOR_ONLY and "*" not in YARN_ANCHOR_ONLY


@pytest.mark.parametrize(
    ("name", "body", "absent"),
    [
        pytest.param("pnpm-lock.yaml", PNPM_ALIAS, "node-forge", id="pnpm-alias"),
        pytest.param("yarn.lock", YARN_ANCHOR_ONLY, "crypto-js", id="yarn-berry-anchor-only"),
    ],
)
def test_yaml_lock_with_alias_or_anchor_is_refused(neutral_dir, name, body, absent):
    """F8: one event pass refuses any alias or anchor; the file is not parsed."""
    inv = _repo(neutral_dir, {f"web/{name}": body, "gradle.lockfile": GRADLE_LOCK})
    assert _named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")
    assert not _named(inv, "npm", absent)
    assert _not_scanned_names(inv, f"web/{name}")


def test_yaml_lock_over_the_cap_is_refused(neutral_dir):
    body = PNPM_V6
    pad = CAP + 1 - len(body.encode())
    line = "#" + "x" * 98 + "\n"
    filler = line * (pad // len(line))
    body = body + filler + "#" * (pad - len(filler) - 1) + "\n"
    assert len(body.encode()) == CAP + 1
    inv = _repo(neutral_dir, {"pnpm-lock.yaml": body, "gradle.lockfile": GRADLE_LOCK})
    assert _named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")
    assert not _named(inv, "npm", "node-forge")
    assert _not_scanned_names(inv, "pnpm-lock.yaml")


def test_yaml_lock_with_a_python_tag_is_refused(neutral_dir):
    """A safe loader refuses `!!python/tuple`; a full loader would build it."""
    body = PNPM_V6.replace("resolution: {integrity: sha512-abc}", "resolution: !!python/tuple [1, 2]")
    assert "!!python/tuple" in body
    inv = _repo(neutral_dir, {"pnpm-lock.yaml": body, "gradle.lockfile": GRADLE_LOCK})
    assert _named(inv, "maven", "org.bouncycastle/bcprov-jdk18on")
    assert not _named(inv, "npm", "node-forge")
    assert _not_scanned_names(inv, "pnpm-lock.yaml")


_UNSAFE_FUNCS = ("load", "full_load", "full_load_all", "unsafe_load", "unsafe_load_all")


def test_no_full_or_unsafe_yaml_loader_is_reachable(neutral_dir, monkeypatch):
    """Nothing is ever constructed by a full or unsafe constructor.

    The event pass may parse with any loader (events build no objects; a bare
    `yaml.parse(text)` defaults to the full `yaml.Loader`), so construction is what is
    watched: every full/unsafe loader shares `FullConstructor`, the safe ones do not.
    Calls are recorded, not raised, because the per-file `except Exception` would
    swallow a raise.
    """
    used: list[str] = []
    real_load = yaml.load

    def construct(self, node):
        used.append(type(self).__name__)
        return {}

    safe = (yaml.SafeLoader, getattr(yaml, "CSafeLoader", yaml.SafeLoader))

    def guarded_load(stream, Loader):
        if not issubclass(Loader, safe) or issubclass(
            Loader, yaml.constructor.FullConstructor,
        ):
            used.append(f"load:{Loader.__name__}")
        return real_load(stream, Loader=Loader)

    monkeypatch.setattr(yaml.constructor.FullConstructor, "construct_document", construct)
    for func in _UNSAFE_FUNCS[1:]:
        monkeypatch.setattr(yaml, func, lambda *_a, _f=func, **_k: used.append(_f))
    monkeypatch.setattr(yaml, "load", guarded_load)
    inv = _repo(neutral_dir, {"pnpm-lock.yaml": PNPM_V9, "yarn.lock": YARN_BERRY})
    assert used == []
    assert len(_find(inv, "npm", "jose", "5.2.0")) == 1
    assert len(_find(inv, "npm", "tweetnacl", "1.0.3")) == 1
    assert list(inv.not_scanned) == []


def test_yaml_error_text_never_reaches_not_scanned(neutral_dir):
    """A YAML error message quotes the bad line; only the exception class may be kept."""
    body = "lockfileVersion: '9.0'\npackages:\n  jose@5.2.0: {token: s3cr3tPass\n"
    inv = _repo(neutral_dir, {"pnpm-lock.yaml": body})
    assert _not_scanned_names(inv, "pnpm-lock.yaml")
    assert "s3cr3tPass" not in repr(inv.not_scanned)


def _pnpm_of_size(size: int) -> str:
    parts = ["lockfileVersion: '9.0'\n\npackages:\n\n"]
    total, i = len(parts[0]), 0
    while total < size:
        entry = f"  pkg-{i:07d}@1.0.{i % 97}:\n    resolution: {{integrity: sha512-{i:032x}}}\n\n"
        parts.append(entry)
        total += len(entry)
        i += 1
    return "".join(parts)


def _timed(files: list[Path], root: Path) -> float:
    gc.collect()
    start = time.perf_counter()
    analyze(files, root, CbomConfig())
    return time.perf_counter() - start


def test_yaml_lock_parse_is_linear(neutral_dir):
    """Explicitly timed (§5.3): 8 MB vs 16 MB pnpm lock; doubling costs < 2.6x.

    Min of three rounds, small and large interleaved, so one noisy run decides nothing.
    """
    small, large = neutral_dir / "small", neutral_dir / "large"
    for root, size in ((small, 8_000_000), (large, 16_000_000)):
        root.mkdir()
        _write(root, {"pnpm-lock.yaml": _pnpm_of_size(size)})
    probe = _scan(small)
    assert len(probe.libraries) > 50_000
    assert list(probe.not_scanned) == []
    small_files, large_files = list(tree_files(small)), list(tree_files(large))
    t_small, t_large = float("inf"), float("inf")
    for _ in range(3):
        t_small = min(t_small, _timed(small_files, small))
        t_large = min(t_large, _timed(large_files, large))
    assert t_large < 2.6 * t_small, (t_small, t_large)


# ---------------------------------------------------------------- registry table


DESIGN_MANIFEST_NAMES = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "package.json",
    "poetry.lock", "uv.lock", "Pipfile.lock", "Cargo.lock", "composer.lock",
    "packages.lock.json", "go.sum", "go.mod", "Gemfile.lock", "gradle.lockfile",
)
DESIGN_GLOB_SAMPLES = ("requirements.txt", "requirements-dev.txt", "requirements_test.txt", "bcprov.jar")
# Names CWE's DEPENDENCY_FILE_NAMES holds that §5.3 does not parse (pom.xml is §13).
NOT_PARSED_IN_0110 = frozenset({
    "Pipfile", "pyproject.toml", "Gemfile", "pom.xml", "build.gradle", "Cargo.toml",
    "composer.json",
})


def _registry():
    return importlib.import_module("shared.sbom.registry")


def _listed(reg, name: str) -> bool:
    return name in reg.MANIFEST_NAMES or any(fnmatchcase(name, g) for g in reg.MANIFEST_GLOBS)


@pytest.mark.parametrize("name", DESIGN_MANIFEST_NAMES + DESIGN_GLOB_SAMPLES)
def test_registry_lists_every_design_manifest_with_the_manifest_cap(name):
    reg = _registry()
    assert _listed(reg, name)
    assert reg.manifest_read_cap(Path(name)) == file_scanner.MAX_MANIFEST_SIZE


@pytest.mark.parametrize("name", ["pom.xml", "notes.txt", "requirements.md", "app.py"])
def test_registry_does_not_list_other_files(name):
    assert not _listed(_registry(), name)


def test_registry_and_cwe_dependency_names_cannot_drift():
    """§5.3: every CWE dependency file name is a manifest or in a short exclusion list."""
    from cwe_agent.skills.dependency_check import DEPENDENCY_FILE_NAMES

    reg = _registry()
    missing = {n for n in DEPENDENCY_FILE_NAMES if not _listed(reg, n)}
    assert missing <= NOT_PARSED_IN_0110, missing
