"""0110 S7 E2E: the cbom agent service (design §5.2, §5.11, §5.15, §10.1 items 14 and 21).

The agent is driven the way the fleet's E2E tests drive theirs: the FastAPI app from
`cbom_agent.main:app` (built by the shared `create_sse_app`) over `POST /run`, or the
`run_audit` generator directly (the owasp 0096 pattern). Every SSE event is parsed.

Every fixture is copied into, or generated in, a neutral temp dir (D4). The core path
(`analyze` + `assemble` over the walker's listing) is the oracle: §5.2 'It is the **only**
place those are built; the agent and the offline engine both call it'.
"""

from __future__ import annotations

import contextvars
import importlib
import inspect
import json
from pathlib import Path
from typing import Any

import pytest
from _agent_events import (
    CBOM_KEYS,
    RSA_CALL,
    agent_keys_bytes,
    assert_stream_shape,
    assets,
    block_network,
    call_recorder,
    check_ids,
    clean_run_env,
    composition_refs,
    error_lines,
    huge_repo,
    incomplete,
    leaves,
    libraries,
    line_of,
    load_agent_modules,
    long_names,
    new_repo,
    npm_lock,
    occurrences,
    of,
    parse_chunks,
    parse_sse,
    record_sink,
    rel_path,
    result_of,
    run_agent,
    stable,
    thinking,
    triples,
    validate_bom,
)

from cbom_agent.core.analyze import CbomConfig, analyze
from cbom_agent.core.assemble import assemble
from cbom_agent.core.model import Inventory
from cbom_agent.core.policy import load_policy
from shared.tools.file_scanner import clear_caches, tree_files
from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

AGENT_FRAME_CEILING = 16 << 20  # agentregistry.MaxAgentFrameBytes (§5.11)
DEFAULT_FUNCTIONS = {"key_establishment", "signature", "certificate", "protocol"}
ALL_DETECTORS = {"libraries", "algorithms", "keys", "tls", "owners"}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No setting from the shell (agent token, deadline, LLM switch, scan caps) reaches a run."""
    clean_run_env(monkeypatch)


def _client() -> Any:
    from fastapi.testclient import TestClient

    main = importlib.import_module("cbom_agent.main")
    return TestClient(main.app)


def _post_run(client: Any, root: Path, config: dict[str, Any] | None = None,
              run_id: str = "s7-http") -> list[tuple[str, dict[str, Any]]]:
    resp = client.post("/run", json={"run_id": run_id, "source_path": str(root),
                                     "config": config or {}})
    assert resp.status_code == 200, resp.text[:300]
    assert "text/event-stream" in resp.headers["content-type"]
    events = parse_sse(resp.text)
    assert_stream_shape(events)
    return events


def _core(root: Path, config: CbomConfig | None = None) -> Any:
    """The oracle: the whole-repository path, walker listing -> analyze -> assemble."""
    clear_caches()
    cfg = config or CbomConfig()
    inv = analyze(sorted(tree_files(str(root))), root, cfg)
    return assemble(inv, load_policy(), scope="full", status="complete", config=cfg)


# --------------------------------------------------------------------------- skill map


def test_skill_map_is_one_module_level_crypto_inventory_skill() -> None:
    # §5.2: 'SKILL_MAP = {"crypto_inventory": crypto_inventory}, a plain module-level map in
    # cbom_agent/skills/__init__.py ... No @function_tool wrappers and no skill_tools'.
    skills = importlib.import_module("cbom_agent.skills")
    assert type(skills.SKILL_MAP) is dict
    assert list(skills.SKILL_MAP) == ["crypto_inventory"]
    skill = skills.SKILL_MAP["crypto_inventory"]
    assert inspect.isfunction(skill)  # a plain function, not a @function_tool wrapper
    assert skill.__name__ == "crypto_inventory"
    assert skill.__module__.startswith("cbom_agent.skills")
    assert not getattr(skills, "SKILL_TOOLS", None)
    # The fleet guard reads the dispatched map off the agent module (0070).
    agent = importlib.import_module("cbom_agent.agent")
    assert agent.SKILL_MAP is skills.SKILL_MAP


# --------------------------------------------------------------------------- /info


def _default(prop: dict[str, Any]) -> Any:
    return prop.get("default")


def _means_all(prop: dict[str, Any]) -> bool:
    """[V] '(default all)' may be spelled as no default, an empty list, or the full enum."""
    assert prop.get("type") == "array"
    default = _default(prop)
    enum = prop.get("items", {}).get("enum")
    return default in (None, []) or (enum is not None and set(default) == set(enum))


def test_info_config_schema_has_the_section_5_15_keys_and_defaults() -> None:
    with _client() as client:
        body = client.get("/info").json()
    assert body["type"] == "cbom"
    props = body["config_schema"]["properties"]
    assert {"categories", "detectors", "ecosystems", "finding_functions",
            "severity_overrides"} <= set(props)
    # §5.15: 'categories: ["crypto_inventory"] (the one skill)'
    assert _default(props["categories"]) == ["crypto_inventory"]
    assert props["categories"]["items"]["enum"] == ["crypto_inventory"]
    # 'detectors: any of libraries, algorithms, keys, tls, owners (default all)'
    assert set(props["detectors"]["items"]["enum"]) == ALL_DETECTORS
    assert _means_all(props["detectors"])
    # 'ecosystems: restrict the lock-file parsers (default all)'
    assert _means_all(props["ecosystems"])
    # 'finding_functions: default key_establishment, signature, certificate, protocol (D10)'
    assert set(_default(props["finding_functions"])) == DEFAULT_FUNCTIONS
    # 'severity_overrides: {"<class>.<function>": severity}, default empty'
    assert _default(props["severity_overrides"]) == {}


# --------------------------------------------------------------------------- full run


def test_run_over_http_streams_the_audit_and_the_result_matches_the_core(neutral_copy) -> None:
    root = neutral_copy("asm_mixed")
    core = _core(root)
    with _client() as client:
        events = _post_run(client, root)
    result = result_of(events)
    # Findings: streamed one by one, and the same rows the core builds.
    assert of(events, "finding"), "expected finding events"
    assert len(leaves(of(events, "finding"))) == len(leaves(result["findings"]))
    assert triples(root, result["findings"]) == triples(root, core.findings)
    # §5.2: 'score_override returns the readiness score' (33 = half-up 1 of 3, §10.1 #23).
    assert core.score == 33
    assert result["score"] == core.score
    assert result["pqc_readiness"] == core.pqc_readiness
    assert result["pqc_readiness"]["status"] == "complete"
    # §5.11: CycloneDX 1.6, valid offline, and only serialNumber/timestamp vary per run.
    doc = result["cbom_document"]
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    validate_bom(doc)
    assert stable(doc) == stable(core.document)
    # A complete run is not truncated (§5.2: only a failed or partial result sets it) [V].
    assert not result.get("scan_truncated")
    assert error_lines(events) == []


# --------------------------------------------------------------------------- §10.1 #14


LLM_ENV = {
    "VULTURE_USE_LLM": "true", "VULTURE_LLM_TIER3": "true", "OPENAI_API_KEY": "sk-test-0110",
    "OPENAI_BASE_URL": "http://127.0.0.1:9/v1", "VULTURE_BACKEND_URL": "http://127.0.0.1:9",
    "VULTURE_EMBEDDING_URL": "http://127.0.0.1:9", "VULTURE_LLM_MODEL": "gpt-4o",
}
LLM_CONFIG = {"use_llm": True, "llm_tier3": True,
              "validate": {"llm": True, "llm_top_n": 5, "llm_batch_size": 2}}


def test_no_llm_no_judge_no_memory_with_every_llm_toggle_on(neutral_copy, monkeypatch) -> None:
    # §5.2: 'A test runs the agent with every LLM toggle on and asserts no LLM, L5 judge or
    # memory call happens (sockets blocked).'
    import shared.audit_kwargs
    import shared.audit_runner
    import shared.tools.memory_client
    import shared.validate

    for name, value in LLM_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(shared.audit_runner, "USE_LLM", True)  # read once at import
    root = neutral_copy("asm_mixed")
    load_agent_modules()
    runner_calls = call_recorder(monkeypatch, shared.audit_runner, "run_combined_audit")
    llm_calls = call_recorder(monkeypatch, shared.audit_runner, "_collect_llm_findings")
    judge_calls = call_recorder(monkeypatch, shared.validate, "run_l5")
    memory_calls = call_recorder(monkeypatch, shared.tools.memory_client, "build_prior_context")
    attempts = block_network(monkeypatch)
    with _client() as client:
        events = _post_run(client, root, LLM_CONFIG)
    assert attempts == []
    assert llm_calls == [] and judge_calls == [] and memory_calls == []
    # 'kw = shared_audit_kwargs(config, source_path, None, "cbom", prior_context="")' then
    # 'kw.update(use_llm=False, validate_use_llm=False, llm_tier3=False)'.
    assert len(runner_calls) == 1
    _args, kwargs = runner_calls[0]
    assert kwargs.get("use_llm") is False
    assert kwargs.get("validate_use_llm") is False
    assert kwargs.get("llm_tier3") is False
    assert kwargs.get("prior_context") == ""
    assert kwargs.get("skill_tools") in (None, [])
    for option in ("skill_output_sink", "score_override", "result_extra"):
        assert callable(kwargs.get(option)), option
    result = result_of(events)
    assert result["pqc_readiness"]["status"] == "complete"
    assert result["score"] == 33
    assert result["findings"]


# --------------------------------------------------------------------------- config


def test_config_reaches_the_skill_hash_findings_on_request(neutral_copy) -> None:
    # §10.1 #2: 'With config finding_functions plus hash, one high cbom.hash.md5 finding.'
    # Over HTTP, so the parsed config must cross the producer thread and the skill pool
    # (§5.2: 'The parsed config reaches the skill through a ContextVar').
    root = neutral_copy("asm_node_md5")
    with _client() as client:
        plain = result_of(_post_run(client, root, run_id="s7-md5-a"))
        hashed = result_of(_post_run(
            client, root, {"finding_functions": sorted(DEFAULT_FUNCTIONS) + ["hash"]},
            run_id="s7-md5-b"))
        again = result_of(_post_run(client, root, run_id="s7-md5-c"))
    assert plain["findings"] == []  # D10: hash items are inventory only by default
    assert plain["score"] == 100
    assert [(f["check_id"], f["severity"]) for f in leaves(hashed["findings"])] == [("cbom.hash.md5", "high")]
    assert rel_path(root, leaves(hashed["findings"])[0]["file_path"]) == "src/hash.js"
    assert hashed["score"] == 100  # hash is outside the score (D12)
    assert again["findings"] == []  # per-run state: the previous config did not stick


# [V] §5.15 names an unknown detector, function, class or severity. A value of the wrong type
# (`detectors` as a string) and an unknown ecosystem are read as invalid in the same way.
INVALID_CONFIGS = [
    pytest.param("detectors", {"detectors": ["algorithms", "quantum-telepathy"]}, id="unknown-detector"),
    pytest.param("detectors", {"detectors": "algorithms"}, id="detectors-not-a-list"),
    pytest.param("finding_functions", {"finding_functions": ["mind_reading"]}, id="unknown-function"),
    pytest.param("severity_overrides", {"severity_overrides": {"not_approved.key_establishment": "catastrophic"}},
                 id="unknown-severity"),
    pytest.param("severity_overrides", {"severity_overrides": {"imaginary.signature": "low"}},
                 id="unknown-class"),
    pytest.param("ecosystems", {"ecosystems": ["cobol-mainframe"]}, id="unknown-ecosystem"),
]


@pytest.mark.parametrize(("key", "config"), INVALID_CONFIGS)
def test_invalid_config_value_falls_back_to_default_with_a_note(neutral_copy, key, config) -> None:
    # §5.15: 'an invalid value (an unknown detector, function, class or severity) falls back to
    # that key's default with a thinking note naming it, and the run goes on [V].'
    root = neutral_copy("asm_py_rsa")
    events = run_agent(root, config)
    assert [t for t in thinking(events) if key in t], f"no thinking note names {key!r}"
    result = result_of(events)
    assert result["pqc_readiness"]["status"] == "complete"
    # Defaults in force: every detector (library listed too), the four functions, no override.
    assert [(f["check_id"], f["severity"], f["line_start"]) for f in leaves(result["findings"])] == [
        ("cbom.key_establishment.rsa", "high", line_of(root / "app" / "keys.py", RSA_CALL))]
    purls = [str(c.get("purl", "")) for c in libraries(result["cbom_document"])]
    assert any(p.startswith("pkg:pypi/cryptography@") for p in purls), purls


def test_valid_config_is_honoured(neutral_copy) -> None:
    root = neutral_copy("asm_py_rsa")
    events = run_agent(root, {"detectors": ["algorithms"]})
    result = result_of(events)
    assert check_ids(result) == ["cbom.key_establishment.rsa"]
    assert libraries(result["cbom_document"]) == []  # the libraries detector was off
    assert [t for t in thinking(events) if "detectors" in t] == []  # a valid value gets no note


def test_valid_severity_override_is_honoured(neutral_copy) -> None:
    # §5.15: 'severity_overrides: {"<class>.<function>": severity}'. RSA-2048 key generation
    # is `not_approved` key establishment (high by default, §10.1 #1).
    root = neutral_copy("asm_py_rsa")
    result = result_of(run_agent(
        root, {"severity_overrides": {"not_approved.key_establishment": "low"}}))
    assert [(f["check_id"], f["severity"]) for f in leaves(result["findings"])] == [
        ("cbom.key_establishment.rsa", "low")]


def test_skill_returns_findings_and_the_inventory(neutral_copy, monkeypatch) -> None:
    # §5.2: 'The skill runs analyze and assemble and returns {"findings": [...], "inventory":
    # inventory}'; the sink's ok value is that whole return value (D6).
    values: list[Any] = []
    sink = record_sink(monkeypatch, values)
    result = result_of(run_agent(neutral_copy("asm_py_rsa")))
    assert sink == [("crypto_inventory", "ok", None)]
    (value,) = values
    assert set(value) == {"findings", "inventory"}
    assert isinstance(value["inventory"], Inventory)
    assert value["inventory"].complete is True
    assert [f["check_id"] for f in leaves(value["findings"])] == check_ids(result)


def test_two_interleaved_runs_keep_their_own_config_and_state(neutral_copy) -> None:
    # §5.2 'Per-run state, no module state': two runs stepped alternately, each in its own
    # context (as two /run requests are), one asking for hash findings and one not. Shared
    # module state would hand one run's config, inventory or score to the other.
    agent = importlib.import_module("cbom_agent.agent")
    root = neutral_copy("asm_node_md5")
    plan = {"plain": {}, "hashed": {"finding_functions": sorted(DEFAULT_FUNCTIONS) + ["hash"]}}
    runs = {name: (contextvars.Context(), agent.run_audit(f"s7-{name}", str(root), dict(cfg), None))
            for name, cfg in plan.items()}
    chunks: dict[str, list[str]] = {name: [] for name in runs}
    live = set(runs)
    while live:
        for name in sorted(live):
            ctx, gen = runs[name]
            try:
                chunks[name].append(ctx.run(next, gen))
            except StopIteration:
                live.discard(name)
    plain = result_of(parse_chunks(chunks["plain"]))
    hashed = result_of(parse_chunks(chunks["hashed"]))
    assert plain["findings"] == []
    assert [(f["check_id"], f["severity"]) for f in leaves(hashed["findings"])] == [
        ("cbom.hash.md5", "high")]
    assert plain["score"] == hashed["score"] == 100
    assert plain["pqc_readiness"] == hashed["pqc_readiness"]


# --------------------------------------------------------------------------- §10.1 #21


def test_huge_inventory_agent_run_stays_in_budget_findings_intact(neutral_dir) -> None:
    # §10.1 #21: 'A huge inventory keeps findings plus the agent's own result keys (the §5.11
    # budget measure) under 8 MiB, findings intact, composition incomplete.'
    root = new_repo(neutral_dir)
    rsa_lines = huge_repo(root)
    npm_lock(root, {"node-forge": "1.3.1"}, long_names(5, "t"))
    events = run_agent(root)
    result = result_of(events)
    assert MAX_RESULT_FRAME_BYTES == 8 * 1024 * 1024
    assert agent_keys_bytes(result) <= MAX_RESULT_FRAME_BYTES
    frame = "event: result\ndata: " + json.dumps(result) + "\n\n"
    assert len(frame) < AGENT_FRAME_CEILING
    rsa = [f for f in leaves(result["findings"]) if f["check_id"] == "cbom.key_establishment.rsa"]
    assert sorted(f["line_start"] for f in rsa) == rsa_lines
    assert {rel_path(root, f["file_path"]) for f in rsa} == {"keys.py"}
    doc = result["cbom_document"]
    validate_bom(doc)
    assert result["pqc_readiness"]["document"] == "included"
    assert all(len(occurrences(a)) <= 20 for a in assets(doc))
    assert incomplete(doc)
    # Steps run in order: trimming occurrences (step 1) was enough, so the five non-crypto
    # transitive libraries (step 2) are still listed.
    assert "composition:occurrences_trimmed" in composition_refs(doc)
    assert "composition:transitive_libraries_dropped" not in composition_refs(doc)
    assert len(libraries(doc)) == 6
    # 'Each step is recorded in compositions and a thinking note' [V: wording].
    assert [t for t in thinking(events) if "occurrence" in t.lower()]
    for key in CBOM_KEYS:
        assert key in result

