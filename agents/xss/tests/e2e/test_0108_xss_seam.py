"""0108 S4 E2E: the generic engine runs xss's skills (design §4.2, §4.6, §4.7; Q2).

xss is not an engine in 0108: no ``xss_agent/offline_engine.py``, no
``ENGINES`` line, no Go registry field. This test proves the seam without a
user-visible type. A ``python -I`` child, with ``sys.path`` = shared, cwe, xss,
cbom, builds ``SkillEngine("xss_agent.skills:SKILL_MAP", default_gate="high")``
and runs it through ``run_engine`` with a test-local engine map, on a fixture
copied into a neutral temp dir (D4). Then:

- the full-mode finding set == the set of ``run_combined_audit`` with the LLM
  off (the server path), both built with ``shared.testing.parity.parity_keys``;
- the run has no engine error and ran all 5 skills;
- ``sys.modules`` after the run holds none of the server stack (§4.6) and the
  child made no name lookup or IP connect.

A second test pins that xss cannot ship by accident: it is not in ``ENGINES``
and has no engine file.

Calls ``requires_engine("xss")``: it skips only after a fast rollback.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

import shared
from shared.offline.engines import ENGINES
from shared.testing.offline_engines import requires_engine
from shared.testing.parity import parity_keys

AGENTS_DIR = Path(shared.__file__).resolve().parents[2]

# The server stack an offline check must never load (design §4.6).
SERVER_STACK = ("agents", "openai", "mcp", "starlette", "fastapi", "litellm")

# One file or more for each of the 5 xss skills.
FILES = {
    "app/views.py": "def view(request):\n    return render(user_input | safe)\n",
    "web/render.js": "function render() {\n  el.innerHTML = location.hash;\n}\n",
    "web/posts.js": (
        "async function load() {\n"
        '  const data = await db.query("SELECT body FROM posts");\n'
        "  for (const row of data) {\n"
        "    el.innerHTML = row.body;\n"
        "  }\n"
        "}\n"
    ),
    "web/preview.js": (
        'app.post("/preview", (req, res) => {\n'
        "  const html = ejs.render(req.body.template, {});\n"
        "  res.send(html);\n"
        "});\n"
    ),
    "web/csp.js": (
        "app.use((req, res, next) => {\n"
        "    res.setHeader('Content-Security-Policy', \"script-src 'unsafe-inline'\");\n"
        "    next();\n"
        "});\n"
    ),
    "server/handler.go": (
        "func handler(w http.ResponseWriter, r *http.Request) {\n"
        '    w.Header().Set("Location", r.FormValue("next"))\n'
        '    safe := template.HTML(r.FormValue("content"))\n'
        "}\n"
    ),
}

# The child: probe the network, run the engine with a test-local map, print
# the run and the loaded modules as one JSON line.
_CHILD = """\
import json, socket, sys
net = []
def _probe(ev, a):
    if ev == 'socket.getaddrinfo' or (
        ev == 'socket.connect' and a[0].family in (socket.AF_INET, socket.AF_INET6)
    ):
        net.append(ev + ' ' + repr(a[1:]))
sys.addaudithook(_probe)
sys.path[:0] = json.loads(sys.argv[1])
from pathlib import Path
from shared.offline import engines
from shared.offline.selection import select
from shared.offline.skills_engine import SkillEngine
local = {"xss": SkillEngine("xss_agent.skills:SKILL_MAP", default_gate="high")}
engines.load = local.__getitem__
run = engines.run_engine("xss", select(Path(sys.argv[2]), "full"))
print(json.dumps({
    "type": run.type,
    "engine_type": local["xss"].type,
    "findings": run.result.findings,
    "errors": run.result.errors,
    "inventory": run.result.inventory,
    "modules": sorted(sys.modules),
    "net": net,
}, default=str))
"""


@pytest.fixture(autouse=True)
def _documented_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [n for n in os.environ if n.startswith("VULTURE_")]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def root() -> Iterator[Path]:
    base = Path(tempfile.mkdtemp(prefix="vcheck-")).resolve()
    assert "tests" not in base.parts, base
    assert not any((d / ".git").exists() for d in base.parents), base
    tree = base / "repo"
    for rel, text in FILES.items():
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    yield tree
    shutil.rmtree(base, ignore_errors=True)


def _launch(root: Path) -> dict:
    """The xss engine run in a ``python -I`` child; its JSON line."""
    dirs = [str(AGENTS_DIR / name) for name in ("shared", "cwe", "xss", "cbom")]
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, json.dumps(dirs), str(root)],
        cwd=str(root.parent),
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.splitlines()[-1])


def _server(root: Path) -> list[dict]:
    """The findings of an LLM-off xss audit of ``root`` (the server path)."""
    from shared.audit_runner import run_combined_audit
    from shared.tools.file_scanner import clear_caches
    from xss_agent.config import ALL_CATEGORIES
    from xss_agent.skills import SKILL_MAP

    try:
        events = list(
            run_combined_audit(
                run_id="run-0108-s4-seam",
                source_path=str(root),
                categories=list(ALL_CATEGORIES),
                skill_map=SKILL_MAP,
                use_llm=False,
                validate_use_llm=False,
            )
        )
    finally:
        clear_caches()
    for event in events:
        lines = event.split("\n")
        if "event: result" in lines:
            data = json.loads(next(ln for ln in lines if ln.startswith("data:"))[5:])
            return [row for row in data["findings"] if not row.get("is_rollup")]
    pytest.fail("no result event")


def test_generic_engine_runs_xss_as_the_server_does(root: Path) -> None:
    requires_engine("xss")
    from xss_agent.skills import SKILL_MAP

    child = _launch(root)
    assert (child["type"], child["engine_type"], child["errors"]) == ("xss", "xss", [])
    inventory = child["inventory"]
    assert inventory["skills"] == len(SKILL_MAP) == 5
    assert {name: e["status"] for name, e in inventory["per_skill"].items()} == dict.fromkeys(
        SKILL_MAP, "ok"
    )
    server = parity_keys(_server(root), root)
    assert {key[1] for key in server} == set(FILES), "a fixture file gives the server no finding"
    assert parity_keys(child["findings"], root) == server
    loaded = {name.split(".")[0] for name in child["modules"]}
    assert "xss_agent" in loaded
    assert sorted(set(SERVER_STACK) & loaded) == [], "the xss run loaded the server stack"
    assert child["net"] == []


def test_xss_is_not_a_shipped_engine() -> None:
    assert "xss" not in ENGINES
    assert not (AGENTS_DIR / "xss" / "xss_agent" / "offline_engine.py").exists()
