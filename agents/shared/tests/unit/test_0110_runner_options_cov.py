"""Feature 0110 (D6): unit coverage of ``shared.runner_options`` on its own."""

from __future__ import annotations

import logging
from concurrent.futures import Future
from typing import Any

import pytest

from shared.runner_options import (
    RUNNER_RESULT_KEYS,
    ResultOptions,
    SkillOutput,
    SkillOutputs,
    merge_extra,
)


def _futures(*names: str) -> dict[Future[Any], str]:
    return {Future(): name for name in names}


def test_skill_outputs_without_sink_are_no_ops() -> None:
    outputs = SkillOutputs(None)
    futures = _futures("a")
    outputs.expect(futures)
    (future,) = futures
    outputs.ok(future, {"findings": []})
    outputs.error(future, ValueError("x"))
    outputs.stop("cancelled")  # nothing tracked, nothing raised


def test_skill_outputs_deliver_once_per_skill() -> None:
    seen: list[tuple[str, SkillOutput]] = []
    outputs = SkillOutputs(lambda skill, output: seen.append((skill, output)))
    futures = _futures("good", "bad", "late")
    outputs.expect(futures)
    good, bad, _late = futures
    value = {"findings": [], "inventory": 1}
    outputs.ok(good, value)
    outputs.ok(good, {})  # a second delivery for the same skill is dropped
    outputs.error(bad, KeyError("k"))
    outputs.stop("timeout")
    outputs.stop("cancelled")  # everything already delivered

    assert seen == [
        ("good", SkillOutput("ok", value=value)),
        ("bad", SkillOutput("error", error_class="KeyError")),
        ("late", SkillOutput("timeout")),
    ]
    with pytest.raises(AttributeError):
        seen[0][1].status = "error"  # type: ignore[misc]


def test_raising_sink_is_logged_and_later_skills_still_delivered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[str] = []

    def sink(skill: str, _output: SkillOutput) -> None:
        calls.append(skill)
        raise RuntimeError("sink exploded")

    outputs = SkillOutputs(sink)
    outputs.expect(_futures("a", "b"))
    with caplog.at_level(logging.WARNING):
        outputs.stop("cancelled")
    assert calls == ["a", "b"]
    assert sum("skill_output_sink" in r.getMessage() for r in caplog.records) == 2


def test_no_options_returns_default_score_and_the_same_block() -> None:
    calls: list[int] = []
    block = {"result_schema": 1}

    def default() -> float:
        calls.append(1)
        return 50.0

    score, out = ResultOptions("r").apply([], default, block)
    assert (score, calls) == (50.0, [1])
    assert out is block


def test_score_override_alone_replaces_default() -> None:
    block = {"result_schema": 1}
    opts = ResultOptions("r", score_override=lambda findings: len(findings))
    score, out = opts.apply([{}, {}], lambda: pytest.fail("default used"), block)
    assert score == 2
    assert out is block


def test_result_extra_alone_keeps_default_score() -> None:
    opts = ResultOptions("r", result_extra=lambda: {"pqc_readiness": {"status": "ready"}})
    score, out = opts.apply([], lambda: 7.0, {"result_schema": 1})
    assert score == 7.0
    assert out == {"result_schema": 1, "pqc_readiness": {"status": "ready"}}


def test_raising_score_override_skips_result_extra(caplog: pytest.LogCaptureFixture) -> None:
    extra_calls: list[int] = []

    def boom(_findings: list[dict[str, Any]]) -> int:
        raise ZeroDivisionError("bad score")

    def extra() -> dict[str, Any]:
        extra_calls.append(1)
        return {"x": 1}

    block = {"result_schema": 1}
    opts = ResultOptions("run-9", score_override=boom, result_extra=extra)
    with caplog.at_level(logging.WARNING):
        score, out = opts.apply([], lambda: 3.0, block)
    assert (score, out, extra_calls) == (3.0, block, [])
    (record,) = caplog.records
    assert "score_override" in record.getMessage() and "run-9" in record.getMessage()


def test_overlap_names_the_key_and_reverts_the_score(caplog: pytest.LogCaptureFixture) -> None:
    block = {"result_schema": 1}
    opts = ResultOptions("r", score_override=lambda _f: 99, result_extra=lambda: {"score": 1})
    with caplog.at_level(logging.WARNING):
        score, out = opts.apply([], lambda: 4.0, block)
    assert (score, out) == (4.0, block)
    message = caplog.records[0].getMessage()
    assert "result_extra" in message and "score" in message


@pytest.mark.parametrize("key", sorted(RUNNER_RESULT_KEYS))
def test_merge_refuses_every_static_runner_key(key: str) -> None:
    with pytest.raises(ValueError, match=key):
        merge_extra({}, {key: 1})


def test_merge_refuses_a_key_present_in_the_block() -> None:
    with pytest.raises(ValueError, match="custom_runner_key"):
        merge_extra({"custom_runner_key": 1}, {"custom_runner_key": 2})


@pytest.mark.parametrize(
    ("runner", "option", "expected"),
    [
        ("a", "b", "a; b"),
        ("a", None, "a"),
        (None, "b", "b"),
        (None, "", None),
        (None, None, None),
    ],
)
def test_degraded_reason_join(runner: str | None, option: str | None, expected: str | None) -> None:
    block: dict[str, Any] = {"result_schema": 1}
    if runner is not None:
        block["degraded_reason"] = runner
    extra: dict[str, Any] = {"k": 1}
    if option is not None:
        extra["degraded_reason"] = option
    merged = merge_extra(block, extra)
    assert merged.get("degraded_reason") == expected
    assert merged["k"] == 1 and merged["result_schema"] == 1
    assert "degraded_reason" in block if runner is not None else "degraded_reason" not in block


def test_failing_result_extra_computes_the_default_score_once() -> None:
    calls: list[int] = []

    def default() -> float:
        calls.append(1)
        return 5.0

    opts = ResultOptions("r", result_extra=lambda: {"findings": []})
    score, _ = opts.apply([], default, {})
    assert (score, calls) == (5.0, [1])
