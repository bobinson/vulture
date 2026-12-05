"""The LLM preflight reads the health status it is given (0110 live LLM check).

`_probe_llm_reachable` read `status.healthy`, a field `LLMHealthStatus` does not
have, so every probe answered "unreachable" with the reason "LLM ready: ...".
In the default `observe` mode that is one wrong log line per run; under
`VULTURE_LLM_PREFLIGHT=enforce` it skips the LLM tier on every run. The other
preflight tests replace `_probe_llm_reachable` itself, so they never ran the
line that was wrong. These run it, with only the network probe replaced.
"""

from __future__ import annotations

import pytest

from shared import audit_runner
from shared.llm import health
from shared.llm.health import LLMHealthStatus


def _status(reachable: bool) -> LLMHealthStatus:
    return LLMHealthStatus(
        provider="openai-compatible", endpoint="http://127.0.0.1:8090/v1",
        model="openai/m", reachable=reachable, error="" if reachable else "connection refused",
    )


def _serve(monkeypatch: pytest.MonkeyPatch, status: LLMHealthStatus) -> None:
    async def fake_check(*_a, **_k):
        return status

    monkeypatch.setattr(health, "check_llm_health", fake_check)


def test_a_reachable_provider_is_reported_reachable(monkeypatch):
    _serve(monkeypatch, _status(True))
    assert audit_runner._probe_llm_reachable() == (True, "")


def test_an_unreachable_provider_is_reported_with_its_reason(monkeypatch):
    _serve(monkeypatch, _status(False))
    reachable, reason = audit_runner._probe_llm_reachable()
    assert reachable is False
    assert reason.startswith("LLM unavailable") and "connection refused" in reason


def test_enforce_does_not_veto_a_reachable_provider(monkeypatch):
    _serve(monkeypatch, _status(True))
    monkeypatch.setenv("VULTURE_LLM_PREFLIGHT", "enforce")
    assert audit_runner._preflight_vetoes(True, "run-1", "agent") == (False, "")


def test_enforce_vetoes_an_unreachable_provider(monkeypatch):
    _serve(monkeypatch, _status(False))
    monkeypatch.setenv("VULTURE_LLM_PREFLIGHT", "enforce")
    veto, notice = audit_runner._preflight_vetoes(True, "run-1", "agent")
    assert veto is True and "connection refused" in notice
