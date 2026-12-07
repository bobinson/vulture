"""Shared helpers of the 0110 round 3b tests (call over label, key-file line,
CreateCertificate): scan a written tree, then read the assembled output."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files

SOURCE = "vulture:function_source"
KE, SIG = "key_establishment", "signature"


def write(neutral_dir: Path, files: Mapping[str, str | bytes], name: str = "repo") -> Path:
    root = neutral_dir.resolve() / name
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
    return root


def scan(neutral_dir: Path, files: Mapping[str, str | bytes], name: str = "repo",
         ) -> tuple[Any, Any]:
    root = write(neutral_dir, files, name)
    clear_caches()
    inv = analyze(sorted(tree_files(str(root))), root, CbomConfig())
    return inv, assemble(inv, load_policy(), scope="full", status="complete")


def line_of(text: str, needle: str) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def go(*body: str, package: str = "auth") -> str:
    return f"package {package}\n\nfunc f() {{\n" + "".join(f"\t{b}\n" for b in body) + "}\n"


def show(inv: Any) -> list[tuple[str, int, str, Any, Any]]:
    return [(i.path, i.line, i.family, i.parameter, i.function) for i in inv.items]


def assets(doc: dict) -> list[dict]:
    return [c for c in doc.get("components", []) if c.get("type") == "cryptographic-asset"]


def asset_at(doc: dict, rel: str, line: int, family: str = "rsa") -> dict:
    """The one asset of `family` with an occurrence at `rel:line`."""
    found = [a for a in assets(doc) if a["bom-ref"].startswith(f"crypto/{family}/")
             and any((o["location"], o.get("line", 0)) == (rel, line)
                     for o in (a.get("evidence") or {}).get("occurrences", []))]
    assert len(found) == 1, ([a["bom-ref"] for a in assets(doc)], rel, line)
    return found[0]


def sources(asset: dict) -> list[str]:
    return [str(p.get("value", "")) for p in asset.get("properties", []) or []
            if p.get("name") == SOURCE]


def finding_at(out: Any, rel: str, line: int, family: str = "rsa") -> dict:
    found = [f for f in out.findings if f["file_path"] == rel and f["line_start"] == line
             and f["check_id"].endswith("." + family)]
    assert len(found) == 1, [(f["file_path"], f["line_start"], f["check_id"]) for f in out.findings]
    return found[0]


def cites(text: str, rel: str, line: int) -> bool:
    """`rel:line` appears in `text`, not as the prefix of a longer line number."""
    return re.search(re.escape(f"{rel}:{line}") + r"(?!\d)", text) is not None


def cited_from(finding: dict) -> set[tuple[str, int]]:
    """Every place the description says a use was inferred from."""
    return {(p, int(n)) for p, n in
            re.findall(r"use inferred from ([\w./-]+):(\d+)", finding["description"])}


def assert_signature_from(inv: Any, out: Any, rel: str, line: int,
                          evidence: tuple[str, int], hows: set[str]) -> dict:
    """The key at `rel:line` is a signature, its use inferred (as one of `hows`) from
    `evidence`, which the description cites (and no other place). Returns the asset.
    The finding's check_id is not pinned: D36 keeps it on the line's own item."""
    asset = asset_at(out.document, rel, line)
    assert asset["bom-ref"].endswith("/" + SIG), (asset["bom-ref"], show(inv))
    finding = finding_at(out, rel, line)
    assert cited_from(finding) == {evidence}, (finding["description"], evidence)
    assert {s.split(" ", 1)[0] for s in sources(asset)} & hows, sources(asset)
    return asset


def assert_default(out: Any, rel: str, line: int) -> None:
    """Key establishment, nothing inferred for it."""
    asset = asset_at(out.document, rel, line)
    assert asset["bom-ref"].endswith("/" + KE), asset["bom-ref"]
    assert sources(asset) == [], asset
    assert finding_at(out, rel, line)["check_id"] == f"cbom.{KE}.rsa"


def seen(inv: Any, rel: str, line: int, function: str, family: str = "rsa") -> None:
    """Live control: a use of `family` with `function` is detected at `rel:line`."""
    assert any(i.function == function for i in inv.items
               if i.path == rel and i.line == line and i.family == family), show(inv)
