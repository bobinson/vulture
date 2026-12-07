"""Go: go.sum gives the versions, go.mod marks the direct requirements."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from shared.sbom.component import Component, component, read_manifest

KIND = "golang"
_GO_MOD_SUFFIX = "/go.mod"
_REQUIRE_LINE = re.compile(r"(?:require\s{1,8})?([A-Za-z0-9][\w.~/-]{0,255})\s{1,8}(v[^\s/]{1,128})(\s{0,8}//\s{0,8}indirect)?")


def parse_go_sum(path: Path) -> list[Component]:
    seen: dict[tuple[str, str], Component] = {}
    for line in read_manifest(path).splitlines():
        fields = line.split()
        if len(fields) == 3:
            module, version = fields[0], fields[1].removesuffix(_GO_MOD_SUFFIX)
            seen.setdefault((module, version), component(KIND, module, version))
    return list(seen.values())


def _step(stripped: str, in_block: bool) -> tuple[bool, bool]:
    """(inside a `require ( ... )` block after this line, is this line a requirement)."""
    if stripped.startswith("require ("):
        return True, False
    if in_block:
        return stripped != ")", stripped != ")"
    return False, stripped.startswith("require ")


def _require_lines(text: str) -> Iterator[str]:
    """`require x v` lines and the lines inside `require ( ... )` blocks, stripped."""
    in_block = False
    for stripped in (line.strip() for line in text.splitlines()):
        in_block, wanted = _step(stripped, in_block)
        if wanted:
            yield stripped


def _requirements(text: str) -> Iterator[re.Match[str] | None]:
    return (_REQUIRE_LINE.fullmatch(line) for line in _require_lines(text))


def parse_go_mod(path: Path) -> list[Component]:
    """Required modules; `go.sum` beside it makes the versions locked."""
    locked = (path.parent / "go.sum").is_file()
    return [component(KIND, m.group(1), m.group(2), locked=locked,
                      scope="transitive" if m.group(3) else "direct")
            for m in _requirements(read_manifest(path)) if m]
