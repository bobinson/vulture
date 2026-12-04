"""Helpers for the 0110 S7 agent-service tests (design §5.2, §5.11, §5.15, §8, §10.1, §10.1a).

Shared by `e2e/test_cbom_agent_run.py` and `unit/test_failure_modes.py`. Nothing here imports
the agent at module level: each test imports `cbom_agent.agent` / `cbom_agent.main` itself, so
a missing agent fails that test alone and these helpers stay usable.

Fixture builders write into a neutral temp dir (D4); heavy trees are generated, never stored.
"""

from __future__ import annotations

import contextvars
import importlib
import json
import socket
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from shared.cancellation import CancelToken, set_cancel_token

Event = tuple[str, dict[str, Any]]

SCHEMAS = Path(__file__).resolve().parents[1] / "cbom_agent" / "data" / "schemas"
BOM_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CBOM_KEYS = ("pqc_readiness", "cbom_document")
RSA_CALL = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"
RSA_SOURCE = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n\n\n"
    f"def make_key():\n    return {RSA_CALL}\n"
)
RSA_LINE = 5


# --------------------------------------------------------------------------- events


def parse_chunks(chunks: Iterable[str]) -> list[Event]:
    """Each chunk is one `event: X\\ndata: {...}\\n\\n` string (the emitter's `_format`)."""
    out: list[Event] = []
    for chunk in chunks:
        for block in chunk.split("\n\n"):
            if not block.strip():
                continue
            head, _, body = block.partition("\n")
            assert head.startswith("event: "), block[:80]
            assert body.startswith("data: "), block[:80]
            out.append((head[len("event: "):].strip(), json.loads(body[len("data: "):])))
    return out


def parse_sse(text: str) -> list[Event]:
    return parse_chunks([text])


def of(events: list[Event], name: str) -> list[dict[str, Any]]:
    return [data for kind, data in events if kind == name]


def thinking(events: list[Event]) -> list[str]:
    return [str(data.get("content", "")) for data in of(events, "thinking")]


def error_lines(events: list[Event]) -> list[str]:
    return [text for text in thinking(events) if text.strip().upper().startswith("ERROR:")]


def result_of(events: list[Event]) -> dict[str, Any]:
    """§5.2: 'The agent never emits its own `result` event' -- exactly one, the runner's."""
    results = of(events, "result")
    assert len(results) == 1, f"expected exactly one result event, got {len(results)}"
    return results[0]


def assert_stream_shape(events: list[Event]) -> None:
    kinds = [kind for kind, _ in events]
    assert kinds[0] == "agent_start", kinds[:3]
    assert kinds[-1] == "agent_end", kinds[-3:]
    assert kinds.count("agent_start") == 1 and kinds.count("agent_end") == 1
    result_of(events)
    assert kinds.index("result") < kinds.index("agent_end")


def index_of_result(events: list[Event]) -> int:
    return [kind for kind, _ in events].index("result")


def error_before_result_once(events: list[Event], prefix: str) -> str:
    """§5.2: the wrapper 'yields the `ERROR:` text once, before the `result` event'."""
    hits = [i for i, (kind, data) in enumerate(events)
            if kind == "thinking" and str(data.get("content", "")).strip().upper().startswith("ERROR:")]
    assert len(hits) == 1, [events[i][1]["content"] for i in hits]
    assert hits[0] < index_of_result(events)
    text = str(events[hits[0]][1]["content"]).strip()
    assert text.startswith(prefix), text
    return text


def agent_keys_bytes(result: dict[str, Any]) -> int:
    """§5.11 budget measure: findings plus the agent's own keys, encoded as the emitter does
    (`json.dumps` defaults, ensure_ascii, so characters == bytes)."""
    return len(json.dumps({"findings": result["findings"],
                           "pqc_readiness": result.get("pqc_readiness"),
                           "cbom_document": result.get("cbom_document")}))


# --------------------------------------------------------------------------- running


def run_agent(root: Path, config: dict[str, Any] | None = None, run_id: str = "s7-run",
              cancel: CancelToken | None = None) -> list[Event]:
    """Drive `cbom_agent.agent.run_audit` (the house pattern, owasp 0096 tests) and parse it.

    The run gets a fresh, empty context, as each `/run` does in production: the runner sets
    its deadline ContextVar in the caller's context, so a shared context would hand one test's
    deadline to the next. With `cancel`, the token is bound first and the stream shape is not
    asserted (a cancelled run may end early)."""
    agent = importlib.import_module("cbom_agent.agent")
    ctx = contextvars.Context()
    if cancel is not None:
        ctx.run(set_cancel_token, cancel)
    chunks = ctx.run(lambda: list(agent.run_audit(run_id, str(root), dict(config or {}), None)))
    events = parse_chunks(chunks)
    if cancel is None:
        assert_stream_shape(events)
    return events


def load_agent_modules() -> None:
    """Import the agent, its skill package and the module defining the skill, so patches
    reach them. The design places only `SKILL_MAP` (in `cbom_agent/skills/__init__.py`); the
    skill's own module is found through it, not named here."""
    importlib.import_module("cbom_agent.agent")
    skills = importlib.import_module("cbom_agent.skills")
    for fn in getattr(skills, "SKILL_MAP", {}).values():
        importlib.import_module(fn.__module__)


def patch_everywhere(monkeypatch: pytest.MonkeyPatch, original: object, replacement: object,
                     prefixes: tuple[str, ...] = ("cbom_agent",)) -> int:
    """Replace every module-level binding of `original` in the named packages, so a
    from-import in an agent module is patched as well as the defining module."""
    count = 0
    for name, module in list(sys.modules.items()):
        if module is None or not name.startswith(prefixes):
            continue
        for attr, value in list(vars(module).items()):
            if value is original:
                monkeypatch.setattr(module, attr, replacement)
                count += 1
    return count


def block_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Refuse every outbound connection and name lookup; return the attempt log."""
    attempts: list[str] = []

    def refuse(*args: Any, **kwargs: Any) -> Any:
        attempts.append(repr(args)[:120])
        raise OSError("network blocked by test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    return attempts


def call_recorder(monkeypatch: pytest.MonkeyPatch, module: object, attr: str) -> list[Any]:
    """Wrap `module.attr` (and its from-imported copies) so each call is recorded."""
    original = getattr(module, attr)
    calls: list[Any] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        return original(*args, **kwargs)

    patch_everywhere(monkeypatch, original, spy, prefixes=("cbom_agent", "shared"))
    return calls


# --------------------------------------------------------------------------- documents


def _registry() -> Registry:
    pairs = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        pairs.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)))
    return Registry().with_resources(pairs)


_REGISTRY = _registry()


def validate_bom(doc: dict[str, Any]) -> None:
    """CycloneDX 1.6, offline: the registry has no retrieve function (§5.11)."""
    validator = Draft7Validator(_REGISTRY.contents(BOM_ID), registry=_REGISTRY)
    errors = sorted(validator.iter_errors(doc), key=str)
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]


def assets(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [c for c in (doc or {}).get("components", []) if c.get("type") == "cryptographic-asset"]


def libraries(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [c for c in (doc or {}).get("components", []) if c.get("type") == "library"]


def occurrences(component: dict[str, Any]) -> list[dict[str, Any]]:
    return (component.get("evidence") or {}).get("occurrences") or []


def props(component: dict[str, Any]) -> dict[str, Any]:
    return {p["name"]: p.get("value") for p in component.get("properties", [])}


def composition_refs(doc: dict[str, Any] | None) -> set[str]:
    return {str(c.get("bom-ref", "")) for c in (doc or {}).get("compositions", [])}


def incomplete(doc: dict[str, Any] | None) -> bool:
    return any(str(c.get("aggregate", "")).startswith("incomplete")
               for c in (doc or {}).get("compositions", []))


def stable(doc: dict[str, Any]) -> dict[str, Any]:
    """§5.11: 'Only serialNumber and timestamp differ between two runs on the same tree'."""
    out = json.loads(json.dumps(doc))
    out.pop("serialNumber", None)
    out.get("metadata", {}).pop("timestamp", None)
    return out


def sources(result: dict[str, Any]) -> list[dict[str, Any]]:
    return list(result["pqc_readiness"].get("incomplete_sources") or [])


def source_for(result: dict[str, Any], path: str) -> list[dict[str, Any]]:
    return [s for s in sources(result) if s.get("path") == path]


def rel_path(root: Path, file_path: str) -> str:
    path = Path(file_path)
    if path.is_absolute():
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def leaves(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The skill's rows: the runner may add a rollup parent (`is_rollup`, no `check_id`) when
    one check fires many times in a file."""
    return [f for f in findings if not f.get("is_rollup")]


def check_ids(result: dict[str, Any]) -> list[str]:
    return [f["check_id"] for f in leaves(result["findings"])]


def triples(root: Path, findings: list[dict[str, Any]]) -> list[tuple[str, str, str, int]]:
    """What runner finalization keeps: check id, severity, file and line."""
    return sorted((f["check_id"], f["severity"], rel_path(root, f["file_path"]), f["line_start"])
                  for f in leaves(findings))


# --------------------------------------------------------------------------- fixtures


def line_of(path: Path, needle: str) -> int:
    """1-based line of the first line holding `needle`."""
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in text:
            return number
    raise AssertionError(f"{needle!r} not in {path}")


def write(root: Path, rel: str, body: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(body, bytes):
        path.write_bytes(body)
    else:
        path.write_text(body, encoding="utf-8")
    return path


def new_repo(base: Path, name: str = "repo") -> Path:
    root = base / name
    root.mkdir()
    return root


def npm_lock(root: Path, direct: dict[str, str], transitive: dict[str, str]) -> None:
    """`package.json` + `package-lock.json` (v3): `direct` listed by the root, `transitive` not."""
    write(root, "package.json", json.dumps({"name": "app", "version": "1.0.0", "dependencies": direct}))
    packages: dict[str, Any] = {"": {"name": "app", "version": "1.0.0", "dependencies": direct}}
    for name, version in {**direct, **transitive}.items():
        packages[f"node_modules/{name}"] = {"version": version}
    write(root, "package-lock.json",
          json.dumps({"name": "app", "lockfileVersion": 3, "requires": True, "packages": packages}))


def long_names(count: int, prefix: str) -> dict[str, str]:
    """`count` distinct 96-character npm names (a library component is then ~0.4 KB)."""
    return {f"{prefix}{i:05d}-" + "x" * 90: "1.0.0" for i in range(count)}


HUGE_DIRS = ("a" * 100, "b" * 100, "c" * 100)


def huge_repo(root: Path, files: int = 50, lines: int = 1000, rsa_calls: int = 30) -> list[int]:
    """§10.1 #21 shape: 50,000 SHA-256 occurrences under ~320-character paths (over twice the
    8 MiB budget untrimmed) plus one file of RSA-2048 key generation calls. Returns their lines."""
    deep = root.joinpath(*HUGE_DIRS)
    deep.mkdir(parents=True)
    body = "import hashlib\n" + "".join(f"h{i} = hashlib.sha256(b'{i}')\n" for i in range(lines))
    for n in range(files):
        (deep / f"digest_{n:04d}.py").write_text(body, encoding="utf-8")
    write(root, "keys.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
          + "".join(f"k{i} = {RSA_CALL}\n" for i in range(rsa_calls)))
    return list(range(3, 3 + rsa_calls))


def wrap_runner_options(monkeypatch: pytest.MonkeyPatch,
                        wrap: Callable[[dict[str, Any]], None]) -> None:
    """Wrap `run_combined_audit` everywhere it is bound, so `wrap` sees (and may replace) the
    keyword options the agent passes (§5.2, D6) before the real runner gets them."""
    import shared.audit_runner

    load_agent_modules()
    original = shared.audit_runner.run_combined_audit

    def wrapped(*args: Any, **kwargs: Any) -> Any:
        wrap(kwargs)
        return original(*args, **kwargs)

    patch_everywhere(monkeypatch, original, wrapped, prefixes=("cbom_agent", "shared"))


def _short_class(name: str | None) -> str | None:
    """`error_class` may be dotted; its last part is the class name (as the runner test reads it)."""
    return None if name is None else name.rsplit(".", 1)[-1]


def record_sink(monkeypatch: pytest.MonkeyPatch,
                values: list[Any] | None = None) -> list[tuple[str, str, str | None]]:
    """Observe the agent's `skill_output_sink` (§5.2, D6): put a recording proxy in front of
    the sink the agent passes. Each call is recorded as `(skill, output.status,
    output.error_class)`; with `values`, each `output.value` is appended to it too."""
    seen: list[tuple[str, str, str | None]] = []

    def wrap(kwargs: dict[str, Any]) -> None:
        sink = kwargs.get("skill_output_sink")
        assert callable(sink), "the agent must pass skill_output_sink"

        def proxy(skill: str, output: Any) -> Any:
            seen.append((skill, output.status, _short_class(output.error_class)))
            if values is not None:
                values.append(output.value)
            return sink(skill, output)

        kwargs["skill_output_sink"] = proxy

    wrap_runner_options(monkeypatch, wrap)
    return seen


def install_failing_hook(monkeypatch: pytest.MonkeyPatch, option: str, exc: type[Exception]) -> None:
    """Make the agent's `score_override` or `result_extra` option raise (§5.2: 'If
    `score_override` or `result_extra` itself raises ...'). The option the agent passes is
    replaced at the runner boundary, so no collector class or method name is assumed."""

    def wrap(kwargs: dict[str, Any]) -> None:
        assert callable(kwargs.get(option)), f"the agent must pass {option}"

        def boom(*_args: Any, **_kwargs: Any) -> Any:
            raise exc(f"{option} exploded")

        kwargs[option] = boom

    wrap_runner_options(monkeypatch, wrap)


# Settings that change what a run does; each test starts from their defaults (the conftest is
# frozen, so the test files apply this through their own autouse fixture).
RUN_ENV = (
    "VULTURE_AGENT_TOKEN", "VULTURE_AGENT_MAX_AUDIT_SECONDS", "VULTURE_USE_LLM",
    "VULTURE_LLM_TIER3", "VULTURE_DISABLE_VALIDATE", "VULTURE_MAX_FILES",
    "VULTURE_MAX_FILE_SIZE", "VULTURE_MAX_MANIFEST_SIZE", "VULTURE_IGNORE_GITIGNORE",
    "VULTURE_EXTRA_EXTENSIONS", "VULTURE_DISABLE_EXTENSION_WHITELIST", "VULTURE_SCAN_MINIFIED",
)


def clean_run_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in RUN_ENV:
        monkeypatch.delenv(name, raising=False)
