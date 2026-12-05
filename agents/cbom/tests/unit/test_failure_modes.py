"""0110 S7: agent-side failure modes (design §8 F1-F4, F6-F11, F13; §5.2 failure signals;
§5.11 size budget; §10.1a `test_failure_modes.py`).

Each test runs `cbom_agent.agent.run_audit` and asserts the "observable result" column of §8:
status, score, `incomplete_sources`, `compositions`, thinking note, `degraded_reason`,
`scan_truncated`. Faults are injected in the frozen core (`cbom_agent.core.analyze._Run`,
`_stopped`, `cbom_agent.core.policy._vendored`) so the skill's own import style cannot matter.
"""

from __future__ import annotations

import ast
import importlib
import logging
import shutil
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from _agent_events import (
    CBOM_KEYS,
    RSA_CALL,
    RSA_LINE,
    RSA_SOURCE,
    agent_keys_bytes,
    assets,
    check_ids,
    clean_run_env,
    composition_refs,
    error_before_result_once,
    incomplete,
    install_failing_hook,
    libraries,
    load_agent_modules,
    long_names,
    new_repo,
    npm_lock,
    occurrences,
    patch_everywhere,
    props,
    record_sink,
    result_of,
    run_agent,
    source_for,
    thinking,
    validate_bom,
    write,
)
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

import cbom_agent.core.analyze as core_analyze
import cbom_agent.core.detect as core_detect
import cbom_agent.core.policy as core_policy
from shared.cancellation import CancelToken, current_audit_deadline
from shared.transport.event_emitter import MAX_RESULT_FRAME_BYTES

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MAX_AUDIT = "VULTURE_AGENT_MAX_AUDIT_SECONDS"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No setting from the shell (agent token, deadline, LLM switch, scan caps) reaches a run;
    the tests that need a deadline set it themselves."""
    clean_run_env(monkeypatch)


def _rsa_repo(base: Path, files: int = 1) -> Path:
    root = new_repo(base)
    for n in range(files):
        write(root, f"app/k{n}.py", RSA_SOURCE)
    return root


def _assert_failed_shape(result: dict[str, Any], status: str) -> None:
    """D8 'Failure is never "ready"': the status, score 0, `scan_truncated`, and an incomplete
    document whenever one is sent."""
    ready = result["pqc_readiness"]
    assert ready["status"] == status
    assert result["score"] == 0
    assert result.get("scan_truncated") is True  # §5.2 'Lineage stays safe'
    doc = result.get("cbom_document")
    if doc is not None:
        validate_bom(doc)
        assert incomplete(doc)


# --------------------------------------------------------------------------- F1


class InventoryBoom(RuntimeError):
    pass


def test_f1_skill_raises_failed_score_0_incomplete_degraded(neutral_dir, monkeypatch) -> None:
    root = _rsa_repo(neutral_dir)

    def explode(*_args: Any, **_kwargs: Any) -> None:
        raise InventoryBoom("secret-detail-0110")

    monkeypatch.setattr(core_analyze, "_Run", explode)
    sink = record_sink(monkeypatch)
    events = run_agent(root)
    assert sink == [("crypto_inventory", "error", "InventoryBoom")]
    texts = thinking(events)
    # The runner's existing text, then the wrapper's line naming only the class.
    runner_line = [i for i, t in enumerate(texts) if t.startswith("Skill crypto_inventory failed:")]
    assert runner_line, texts
    line = error_before_result_once(events, "ERROR: cbom inventory failed:")
    assert line == "ERROR: cbom inventory failed: InventoryBoom"
    assert "secret-detail-0110" not in line
    assert runner_line[0] < texts.index(line)
    result = result_of(events)
    _assert_failed_shape(result, "failed")
    assert result["findings"] == []
    # F1: 'document compositions incomplete' -- the policy loaded, so a document is sent.
    assert result["cbom_document"] is not None
    assert isinstance(result.get("degraded_reason"), str) and result["degraded_reason"].strip()


# --------------------------------------------------------------------------- F2


def test_f2_invalid_policy_table_is_a_failure_like_f1(neutral_dir, monkeypatch) -> None:
    root = _rsa_repo(neutral_dir)

    def bad_table(*_args: Any, **_kwargs: Any) -> Any:
        raise core_policy.PolicyError("malformed policy pqc_policy.json: KeyError")

    # 'the loader raises inside the skill': both the cached default and an explicit path fail.
    monkeypatch.setattr(core_policy, "_vendored", bad_table)
    monkeypatch.setattr(core_policy, "_load", bad_table)
    events = run_agent(root)
    assert error_before_result_once(events, "ERROR: cbom inventory failed:") == \
        "ERROR: cbom inventory failed: PolicyError"
    result = result_of(events)
    # [V] with no policy, `failed_result(None)` builds no document: compositions are checked
    # only when one is sent.
    _assert_failed_shape(result, "failed")
    assert result["findings"] == []
    assert isinstance(result.get("degraded_reason"), str) and result["degraded_reason"].strip()


def test_f2_invalid_detection_table_is_a_failure_like_f1(neutral_dir, monkeypatch) -> None:
    # F2 names 'Policy or data table invalid': the pattern tables fail to load inside the skill.
    root = _rsa_repo(neutral_dir)

    def bad_rows(*_args: Any, **_kwargs: Any) -> Any:
        raise core_detect.PatternError("duplicate pattern row id 'x'")

    load_agent_modules()
    assert patch_everywhere(monkeypatch, core_detect.rows_by_language, bad_rows) >= 1
    events = run_agent(root)
    assert error_before_result_once(events, "ERROR: cbom inventory failed:") == \
        "ERROR: cbom inventory failed: PatternError"
    result = result_of(events)
    _assert_failed_shape(result, "failed")
    assert result["findings"] == []
    assert result["cbom_document"] is not None  # the policy loaded, so the document is sent
    assert isinstance(result.get("degraded_reason"), str) and result["degraded_reason"].strip()


# --------------------------------------------------------------------------- F3


@pytest.mark.parametrize(("max_seconds", "margin"), [(100, 10.0), (20, 5.0)])
def test_f3_stop_time_is_deadline_minus_max_5s_or_10pct(neutral_dir, monkeypatch,
                                                        max_seconds, margin) -> None:
    # §5.2: 'stop_at = deadline - max(5 s, 10% of the time left)', the deadline read with
    # shared.cancellation.current_audit_deadline().
    monkeypatch.setenv(MAX_AUDIT, str(max_seconds))
    seen: list[tuple[float | None, float | None]] = []

    def record(stop_at: float | None) -> bool:
        seen.append((stop_at, current_audit_deadline()))
        return False

    monkeypatch.setattr(core_analyze, "_stopped", record)
    result = result_of(run_agent(_rsa_repo(neutral_dir)))
    assert seen, "analyze never checked its stop time"
    stop_at, deadline = seen[0]
    assert stop_at is not None and deadline is not None
    assert deadline - stop_at == pytest.approx(margin, abs=0.5)
    assert result["pqc_readiness"]["status"] == "complete"


def test_no_deadline_means_no_stop_time(neutral_dir, monkeypatch) -> None:
    # 'With no deadline (check, or the setting at 0) there is no stop time.'
    monkeypatch.setenv(MAX_AUDIT, "0")
    seen: list[float | None] = []

    def record(stop_at: float | None) -> bool:
        seen.append(stop_at)
        return False

    monkeypatch.setattr(core_analyze, "_stopped", record)
    result = result_of(run_agent(_rsa_repo(neutral_dir)))
    assert seen and all(s is None for s in seen)
    assert result["pqc_readiness"]["status"] == "complete"


def test_f3_stop_at_reached_partial_with_items_so_far(neutral_dir, monkeypatch) -> None:
    root = _rsa_repo(neutral_dir, files=4)
    answers = iter([False])  # read exactly one file, then the stop time has passed

    monkeypatch.setattr(core_analyze, "_stopped", lambda _stop_at: next(answers, True))
    sink = record_sink(monkeypatch)
    events = run_agent(root)
    assert sink == [("crypto_inventory", "ok", None)]  # the skill returned; the inventory is short
    # F3: 'ERROR: ... incomplete: deadline'
    assert error_before_result_once(events, "ERROR:") == "ERROR: cbom inventory incomplete: deadline"
    result = result_of(events)
    _assert_failed_shape(result, "partial")
    doc = result["cbom_document"]
    assert doc is not None  # 'items found so far in the document'
    rsa_assets = [a for a in assets(doc) if "rsa" in a["bom-ref"]]
    assert len(rsa_assets) == 1
    assert len(occurrences(rsa_assets[0])) == 1  # one file of four was read


# --------------------------------------------------------------------------- F4


def test_f4_runner_deadline_before_the_skill_returns(neutral_dir, monkeypatch) -> None:
    monkeypatch.setenv(MAX_AUDIT, "1")
    release = threading.Event()

    def hang(_stop_at: float | None) -> bool:
        release.wait(3)
        return True

    monkeypatch.setattr(core_analyze, "_stopped", hang)
    sink = record_sink(monkeypatch)
    try:
        started = time.monotonic()
        events = run_agent(_rsa_repo(neutral_dir))
        assert time.monotonic() - started < 5
    finally:
        release.set()
    assert sink == [("crypto_inventory", "timeout", None)]
    # F4: the runner's existing '[partial results]' text.
    assert [t for t in thinking(events) if t.startswith("[partial results]")]
    # [V] the sink status is `timeout`, a non-ok status, so the wrapper's ERROR line is sent once;
    # its exact wording is not fixed by §5.2 for this case.
    error_before_result_once(events, "ERROR: cbom inventory")
    result = result_of(events)
    _assert_failed_shape(result, "partial")
    assert result["findings"] == []
    assert result["pqc_readiness"]["in_scope_total"] == 0  # 'no items'
    assert assets(result.get("cbom_document")) == []


# --------------------------------------------------------------------------- cancel


def test_cancelled_run_never_reads_ready(neutral_dir, monkeypatch) -> None:
    # §5.2 'Cancel: sink status `cancelled`; status "partial" if a result is still sent'.
    # [V] that a result IS sent here: today's runner still sends one after a cancel seen in
    # the skill phase (checked against run_combined_audit with a pre-cancelled token).
    token = CancelToken()
    token.cancel("test")
    sink = record_sink(monkeypatch)
    events = run_agent(_rsa_repo(neutral_dir), cancel=token)
    assert events and events[0][0] == "agent_start"
    assert sink == [("crypto_inventory", "cancelled", None)]
    # 'once the sink has recorded a non-ok status ... yields the ERROR: text once, before the
    # result event' -- the wording for a cancel is not fixed, only the prefix.
    error_before_result_once(events, "ERROR: cbom inventory")
    _assert_failed_shape(result_of(events), "partial")


# --------------------------------------------------------------------------- F6-F11


def test_f6_unparseable_lock_file_noted_and_incomplete(neutral_dir) -> None:
    root = neutral_dir / "repo"
    shutil.copytree(FIXTURES / "asm_bad_lock", root)
    events = run_agent(root)
    result = result_of(events)
    # F6: 'thinking note; incomplete_sources entry; compositions incomplete; no finding'
    assert [t for t in thinking(events) if "package-lock.json" in t]  # [V: wording]
    assert source_for(result, "package-lock.json")
    assert incomplete(result["cbom_document"])
    assert check_ids(result) == ["cbom.key_establishment.rsa"]
    assert result["pqc_readiness"]["status"] == "complete"


def test_f7_corrupt_jar_is_an_incomplete_source(neutral_dir) -> None:
    root = _rsa_repo(neutral_dir)
    write(root, "lib/broken.jar", b"PK\x03\x04" + b"\x00garbage" * 40)
    result = result_of(run_agent(root))
    assert source_for(result, "lib/broken.jar")
    assert incomplete(result["cbom_document"])
    assert check_ids(result) == ["cbom.key_establishment.rsa"]


PNPM_ALIAS = """lockfileVersion: '6.0'

packages:

  /node-forge@1.3.1: &forge
    resolution: {integrity: sha512-abc}
    dev: false

  /jose@4.15.4: *forge
"""


def test_f8_yaml_lock_with_an_alias_is_not_parsed(neutral_dir) -> None:
    root = _rsa_repo(neutral_dir)
    write(root, "pnpm-lock.yaml", PNPM_ALIAS)
    result = result_of(run_agent(root))
    assert source_for(result, "pnpm-lock.yaml")
    names = " ".join(str(c.get("purl", "")) for c in libraries(result["cbom_document"]))
    assert "node-forge" not in names and "jose" not in names


def test_f9_encrypted_key_listed_unknown_not_ready(neutral_dir) -> None:
    root = new_repo(neutral_dir)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(root, "keys/locked.pem", key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"pw-0110")))
    result = result_of(run_agent(root))
    listed = [a for a in assets(result["cbom_document"])
              if any(o.get("location") == "keys/locked.pem" for o in occurrences(a))]
    assert len(listed) == 1
    assert props(listed[0])["vulture:pqc_class"] == "unknown"
    assert result["pqc_readiness"]["not_ready"] >= 1
    assert result["pqc_readiness"]["ready"] == 0
    assert source_for(result, "keys/locked.pem")


def test_f10_long_lines_not_matched_and_counted(neutral_dir) -> None:
    root = _rsa_repo(neutral_dir)
    line = f"k = {RSA_CALL}  # " + "z" * 450
    assert len(line) > 400
    write(root, "app/long.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n" + line + "\n")
    result = result_of(run_agent(root))
    # F10: 'not matched; long_lines_skipped: n'
    assert [(f["line_start"]) for f in result["findings"]] == [RSA_LINE]
    assert all("long.py" not in f["file_path"] for f in result["findings"])
    assert source_for(result, "app/long.py") == [
        {"path": "app/long.py", "reason": "long_lines_skipped", "detail": "1"}]


def test_f11_bad_codeowners_line_skipped_and_counted_others_kept(neutral_dir) -> None:
    root = new_repo(neutral_dir)
    write(root, "CODEOWNERS", "# owners\n[z-a] @bad-two\n/payments/ @payments-team\n")
    write(root, "payments/sign.py", RSA_SOURCE)
    result = result_of(run_agent(root))
    (finding,) = result["findings"]
    assert "owner:@payments-team" in finding["references"]
    assert "@bad-two" not in str(result)
    assert source_for(result, "CODEOWNERS") == [
        {"path": "CODEOWNERS", "reason": "codeowners_bad_lines", "detail": "1"}]


# --------------------------------------------------------------------------- F13 / §5.11


def test_f13_document_over_budget_dropped_findings_kept(neutral_dir) -> None:
    root = _rsa_repo(neutral_dir)
    # ~30,000 direct non-crypto libraries: the document alone is over 8 MiB after steps 1-2.
    npm_lock(root, long_names(30000, "d"), {})
    events = run_agent(root)
    result = result_of(events)
    ready = result["pqc_readiness"]
    assert ready["document"] == "dropped_for_size"
    assert result.get("cbom_document") is None
    assert check_ids(result) == ["cbom.key_establishment.rsa"]
    assert agent_keys_bytes(result) <= MAX_RESULT_FRAME_BYTES
    assert [t for t in thinking(events) if "size" in t.lower()]  # [V: wording]
    assert ready["status"] == "complete"  # a size drop is not a failure


def test_budget_step_2_drops_transitive_non_crypto_libraries(neutral_dir) -> None:
    root = _rsa_repo(neutral_dir)
    npm_lock(root, {"node-forge": "1.3.1", "left-pad": "1.3.0"}, long_names(30000, "t"))
    events = run_agent(root)
    result = result_of(events)
    doc = result["cbom_document"]
    assert result["pqc_readiness"]["document"] == "included"
    validate_bom(doc)
    names = sorted(str(c.get("name")) for c in libraries(doc))
    assert names == ["left-pad", "node-forge"]  # direct and crypto libraries survive step 2
    assert "composition:transitive_libraries_dropped" in composition_refs(doc)
    assert incomplete(doc)
    assert agent_keys_bytes(result) <= MAX_RESULT_FRAME_BYTES
    assert [t for t in thinking(events) if "transitive" in t.lower()]  # [V: wording]


# --------------------------------------------------------------------------- result hooks


@pytest.mark.parametrize("hook", ["score_override", "result_extra"])
def test_hook_that_raises_sends_the_result_without_cbom_keys(neutral_dir, monkeypatch, caplog,
                                                             hook) -> None:
    # §5.2: 'If score_override or result_extra itself raises, the runner logs it, sends the
    # result without the cbom keys ... the agent test pins that path.'
    class HookBoom(RuntimeError):
        pass

    install_failing_hook(monkeypatch, hook, HookBoom)
    caplog.set_level(logging.WARNING)
    events = run_agent(_rsa_repo(neutral_dir))
    result = result_of(events)
    for key in CBOM_KEYS:
        assert key not in result, key
    assert check_ids(result) == ["cbom.key_establishment.rsa"]
    logged = [r for r in caplog.records if r.levelno >= logging.WARNING and (
        hook in r.getMessage() or "HookBoom" in r.getMessage()
        or (r.exc_info and r.exc_info[0] is HookBoom))]
    assert logged, "the runner must log the hook failure"  # [V: message wording]


def test_agent_source_never_builds_its_own_result_event() -> None:
    # §5.2: 'The agent never emits its own `result` event.'
    agent = importlib.import_module("cbom_agent.agent")
    tree = ast.parse(Path(agent.__file__).read_text(encoding="utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "result_event"]
    assert calls == []
