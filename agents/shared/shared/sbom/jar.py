"""Committed `*.jar` files: `META-INF/maven/*/*/pom.properties`, else `META-INF/MANIFEST.MF`.

Bounded before `zipfile` sees the file (design §5.3, F7): read once through the scanner under
the manifest cap, then the end-of-central-directory record from the last <= 65,557 bytes; refused when it is
missing, a ZIP64 locator precedes it, it counts over 4,096 entries or its directory is over
4 MB. Only the two member kinds are read, each <= 64 KB uncompressed with a ratio <= 100.
Nested jars are never opened.
"""

from __future__ import annotations

import io
import struct
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path

from shared.sbom.component import Component, ManifestRefused, component, refusal
from shared.tools.file_scanner import MAX_MANIFEST_SIZE, read_bytes_safe

EOCD = b"PK\x05\x06"
ZIP64_LOCATOR = b"PK\x06\x07"
EOCD_SIZE = 22
LOCATOR_SIZE = 20
TAIL_BYTES = EOCD_SIZE + 0xFFFF  # the record plus the longest comment
MAX_ENTRIES = 4096
MAX_DIRECTORY = 4 * 1024 * 1024
MAX_MEMBER = 64 * 1024
MAX_RATIO = 100
MAX_POMS = 64
MANIFEST = "META-INF/MANIFEST.MF"


def _end_record(tail: bytes) -> int:
    """Offset of the end-of-central-directory record in the tail."""
    pos = tail.rfind(EOCD)
    if pos < 0 or len(tail) - pos < EOCD_SIZE:
        raise ManifestRefused("jar_no_end_record")
    return pos


def _check_directory(tail: bytes) -> None:
    pos = _end_record(tail)
    if tail[max(0, pos - LOCATOR_SIZE):pos].startswith(ZIP64_LOCATOR):
        raise ManifestRefused("jar_zip64")
    entries, directory = struct.unpack("<HL", tail[pos + 10:pos + 16])
    if entries > MAX_ENTRIES or directory > MAX_DIRECTORY:
        raise ManifestRefused("jar_too_many_entries")


def _is_pom(name: str) -> bool:
    parts = name.split("/")
    return len(parts) == 5 and parts[:2] == ["META-INF", "maven"] and parts[4] == "pom.properties"


def _read_member(jar: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    ratio_ok = info.file_size <= MAX_RATIO * max(info.compress_size, 1)
    if info.file_size > MAX_MEMBER or not ratio_ok:
        raise ManifestRefused("jar_member_too_large")
    with jar.open(info) as member:
        return member.read(MAX_MEMBER + 1).decode("utf-8", errors="replace")


def _properties(text: str, separator: str) -> dict[str, str]:
    pairs = (line.partition(separator) for line in text.splitlines())
    return {key.strip(): value.strip() for key, sep, value in pairs if sep}


def _from_pom(props: Mapping[str, str]) -> Component | None:
    group, artifact = props.get("groupId"), props.get("artifactId")
    if not (group and artifact):
        return None
    return component("maven", f"{group}/{artifact}", props.get("version"))


def _from_manifest(props: Mapping[str, str]) -> Component | None:
    title = props.get("Implementation-Title") or props.get("Bundle-SymbolicName")
    if not title:
        return None
    group = props.get("Implementation-Vendor-Id")
    name = f"{group}/{title}" if group else title
    return component("maven", name, props.get("Implementation-Version") or props.get("Bundle-Version"))


def _components(jar: zipfile.ZipFile, infos: Iterable[zipfile.ZipInfo]) -> list[Component]:
    found = [_from_pom(_properties(_read_member(jar, info), "=")) for info in infos]
    return [item for item in found if item is not None]


def _members(jar: zipfile.ZipFile) -> list[Component]:
    """pom.properties when present (at most MAX_POMS), else MANIFEST.MF."""
    infos = jar.infolist()
    poms = [info for info in infos if _is_pom(info.filename)][:MAX_POMS]
    return _components(jar, poms) if poms else _manifest_component(jar, infos)


def _manifest_component(jar: zipfile.ZipFile, infos: list[zipfile.ZipInfo]) -> list[Component]:
    manifest = next((info for info in infos if info.filename == MANIFEST), None)
    found = _from_manifest(_properties(_read_member(jar, manifest), ":")) if manifest else None
    return [found] if found else []


def parse_jar(path: Path) -> list[Component]:
    data = read_bytes_safe(path, MAX_MANIFEST_SIZE)
    if data is None:
        raise refusal(path, MAX_MANIFEST_SIZE)
    _check_directory(data[-TAIL_BYTES:])
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        return _members(jar)
