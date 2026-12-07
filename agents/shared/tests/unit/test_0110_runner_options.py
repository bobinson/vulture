"""Feature 0110 (D6, design §5.2 "Runner options", §10.1a): three keyword-only options.

``run_combined_audit`` gains ``skill_output_sink``, ``score_override`` and ``result_extra``,
all defaulting to ``None``. The CBOM agent passes a per-run collector's three methods; every
other agent passes none of them and must see the very same event stream.

    | `skill_output_sink(skill, output)` | once per submitted skill, on the runner's thread,
    |   when its future resolves or the phase stops | `output` is a frozen
    |   `SkillOutput(status: "ok"|"error"|"timeout"|"cancelled", value: dict | None,
    |   error_class: str | None)`; `value` is the skill's whole return value, only when
    |   `status == "ok"`.
    | `score_override(findings) -> int` | once, in place of `compute_score`, before
    |   `result_extra` | Gets the final finding list; its value is the `score` of the result
    |   event.
    | `result_extra() -> dict` | once, after `score_override`, just before the `result` event |
    |   Its keys are added to the runner's extras block. They must not overlap the runner's
    |   keys (`result_schema`, `pruned_dirs`, `lineage_checks`, ...), except
    |   `degraded_reason`, which the runner joins to its own with `; `.

Only behaviour is tested: what the callbacks receive, when, on which thread, and what the
``result`` event then carries. ``SkillOutput`` is read by attribute, not imported, because the
design does not say which module defines it.

Every audit runs inside a fresh ``contextvars`` context, so the deadline and cancel token the
runner binds never leak into another test.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import socket
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from shared import audit_runner
from shared.audit_runner import RESULT_SCHEMA, run_combined_audit
from shared.cancellation import CancelToken, set_cancel_token
from tests.support.agent_run import DUMMY_TOOLS, RESULT_HEAD, event_data, result_payload

RUN_ID = "0110-runner-options"
STATUSES = frozenset({"ok", "error", "timeout", "cancelled"})
# Keys the runner itself puts in the `result` payload (emitter + extras block). A
# `result_extra` key equal to one of these is an overlap.
RUNNER_KEYS = (
    "result_schema", "pruned_dirs", "lineage_checks", "llm_emitted",
    "llm_collapsed_agent", "merged_llm_masked", "ast_coverage",
    "score", "findings", "findings_count", "summary",
)
CBOM_EXTRA: dict[str, Any] = {
    "pqc_readiness": {"status": "ready", "score": 100},
    "cbom_document": {"bomFormat": "CycloneDX", "specVersion": "1.6"},
}


class Boom(Exception):
    """A non-transient failure: ``retry_skill`` re-raises it at once, without a sleep."""


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """A skills-only run never opens a socket; a regression fails loudly instead of hanging."""

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted during a skills-only runner test")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)


@pytest.fixture(autouse=True)
def _default_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test starts at the runner's default deadline; the timeout test lowers it."""
    monkeypatch.delenv("VULTURE_AGENT_MAX_AUDIT_SECONDS", raising=False)
    monkeypatch.delenv("VULTURE_DISABLE_VALIDATE", raising=False)


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    """A one-file source tree the stub skills cite."""
    (tmp_path / "app.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\n", encoding="utf-8")
    return tmp_path


# --------------------------------------------------------------------------- helpers


def _row(title: str, line: int) -> dict[str, Any]:
    """One skill finding in ``app.py``."""
    return {
        "severity": "medium", "category": "crypto", "title": title, "description": "d",
        "file_path": "app.py", "line_start": line, "line_end": line, "recommendation": "r",
        "check_id": f"test.{title.lower().replace(' ', '_')}",
    }


@dataclass
class Skill:
    """A stub skill that returns two findings and a marker the runner does not know about.

    ``gate`` (optional) blocks the skill until the test sets it; ``thread_ids`` records the
    thread each call ran on, so the sink's thread can be told apart from it.
    """

    name: str
    gate: threading.Event | None = None
    raises: bool = False
    marker: object = field(default_factory=object)
    thread_ids: list[int] = field(default_factory=list)
    returned: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, _source_path: str) -> dict[str, Any]:
        self.thread_ids.append(threading.get_ident())
        if self.gate is not None:
            self.gate.wait(timeout=10)
        if self.raises:
            raise Boom(f"{self.name} exploded")
        result = {
            "findings": [_row(f"{self.name} one", 1), _row(f"{self.name} two", 3)],
            "inventory": self.marker,
        }
        self.returned.append(result)
        return result


@dataclass
class Recorder:
    """The three options, recording each call, the calling thread and the stream position.

    ``position`` is how many events the consumer had received when the call happened, so a
    call recorded at the ``result`` event's index happened just before that event.
    """

    events: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    sink_calls: list[tuple[str, Any, int, int]] = field(default_factory=list)
    score_calls: list[tuple[list[dict[str, Any]], int, int]] = field(default_factory=list)
    extra_calls: list[tuple[int, int]] = field(default_factory=list)
    score_value: int = 37
    extra_value: dict[str, Any] = field(default_factory=lambda: dict(CBOM_EXTRA))
    score_raises: bool = False
    extra_raises: bool = False

    def sink(self, skill: str, output: Any) -> None:
        self.calls.append("sink")
        self.sink_calls.append((skill, output, threading.get_ident(), len(self.events)))

    def score(self, findings: list[dict[str, Any]]) -> int:
        self.calls.append("score")
        self.score_calls.append((list(findings), threading.get_ident(), len(self.events)))
        if self.score_raises:
            raise Boom("score_override exploded")
        return self.score_value

    def extra(self) -> dict[str, Any]:
        self.calls.append("extra")
        self.extra_calls.append((threading.get_ident(), len(self.events)))
        if self.extra_raises:
            raise Boom("result_extra exploded")
        return dict(self.extra_value)

    def options(self) -> dict[str, Any]:
        return {
            "skill_output_sink": self.sink,
            "score_override": self.score,
            "result_extra": self.extra,
        }

    def outputs(self) -> dict[str, Any]:
        """Each skill's one ``SkillOutput``, by skill name (asserts one call per skill)."""
        names = [name for name, *_ in self.sink_calls]
        assert len(names) == len(set(names)), f"sink called more than once for a skill: {names}"
        return {name: output for name, output, *_ in self.sink_calls}


@dataclass
class Run:
    """One audit's events and the id of the thread that consumed them."""

    events: list[str]
    thread_id: int


def _audit(
    root: Path,
    skills: list[Skill],
    *,
    categories: list[str] | None = None,
    recorder: Recorder | None = None,
    on_event: Callable[[str], None] | None = None,
    cancel: CancelToken | None = None,
    **kwargs: Any,
) -> Run:
    """Drive one ``run_combined_audit`` by hand in a fresh context.

    Each event is appended to ``recorder.events`` before the next one is pulled, so a
    callback's recorded position says which events it came after.
    """
    sink = recorder.events if recorder is not None else []
    opts = recorder.options() if recorder is not None else {}

    def body() -> Run:
        # Bound even when None, so a token an earlier test left in the outer context
        # cannot reach this run.
        set_cancel_token(cancel)
        gen = run_combined_audit(
            run_id=RUN_ID, source_path=str(root),
            categories=categories if categories is not None else [s.name for s in skills],
            skill_map={s.name: s for s in skills},
            **{"use_llm": False, "validate_use_llm": False, **kwargs}, **opts,
        )
        for event in gen:
            sink.append(event)
            if on_event is not None:
                on_event(event)
        return Run(events=list(sink), thread_id=threading.get_ident())

    return contextvars.copy_context().run(body)


def _result_index(events: list[str]) -> int:
    """Index of the one ``result`` event."""
    found = [i for i, e in enumerate(events) if e.startswith(RESULT_HEAD)]
    assert len(found) == 1, f"expected one result event, got {len(found)}"
    return found[0]


def _event_names(events: list[str]) -> list[str]:
    return [e.split("\n", 1)[0] for e in events]


def _assert_frozen_output(output: Any) -> None:
    """The documented shape: status / value / error_class, and frozen."""
    assert output.status in STATUSES
    for attr in ("status", "value", "error_class"):
        assert hasattr(output, attr), f"SkillOutput lacks {attr!r}"
    with pytest.raises(AttributeError):
        output.status = "ok"  # "a frozen `SkillOutput`"


def _release(*skills: Skill) -> None:
    for s in skills:
        if s.gate is not None:
            s.gate.set()


# =========================================================================== E2E-style


def test_cbom_shaped_run_sees_ok_output_then_score_then_extra(tree: Path) -> None:
    """The whole contract on one run: sink -> score_override -> result_extra -> result."""
    rec = Recorder()
    inv = Skill("crypto_inventory")
    run = _audit(tree, [inv], recorder=rec)

    payload = result_payload(run.events)
    # "its value is the `score` of the result event"
    assert payload["score"] == rec.score_value
    # "Its keys are added to the runner's extras block"
    for key, value in CBOM_EXTRA.items():
        assert payload[key] == value
    # The runner's own keys stay in place beside them.
    assert payload["result_schema"] == RESULT_SCHEMA
    assert "pruned_dirs" in payload and "lineage_checks" in payload

    assert rec.calls == ["sink", "score", "extra"]
    output = rec.outputs()["crypto_inventory"]
    _assert_frozen_output(output)
    assert output.status == "ok"
    assert output.error_class is None
    # "`value` is the skill's whole return value": the key the runner does not read survives.
    assert output.value["inventory"] is inv.marker
    assert set(output.value) == {"findings", "inventory"}
    assert _event_names(run.events)[-1] == "event: agent_end"


def test_existing_agent_events_identical_with_options_passed_as_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """"Every existing agent passes none of them; a unit test runs one existing agent with and
    without the change and asserts identical events (timing fields removed)."

    The chaos agent's real skill map over a tiny tree, once with the options omitted and once
    with all three passed as ``None``. Skill completion order is fixed (submission order) so
    the two streams can differ only by what the options change.
    """
    from chaos_agent.config import ALL_CATEGORIES
    from chaos_agent.skills import SKILL_MAP

    (tmp_path / "app.py").write_text(
        "import requests\n\ndef fetch(url):\n    return requests.get(url).json()\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(audit_runner, "as_completed", _in_submission_order)

    def chaos(**options: Any) -> list[Any]:
        def body() -> list[str]:
            return list(run_combined_audit(
                run_id=RUN_ID, source_path=str(tmp_path), categories=list(ALL_CATEGORIES),
                skill_map=SKILL_MAP, domain_label="resilience categories",
                use_llm=False, validate_use_llm=False,
                category_enum=frozenset(ALL_CATEGORIES), **options,
            ))

        return [_untimed(e) for e in contextvars.copy_context().run(body)]

    without = chaos()
    with_none = chaos(skill_output_sink=None, score_override=None, result_extra=None)
    assert any(name == "event: finding" for name, _ in without), "the tree must yield findings"
    assert with_none == without


# =========================================================================== unit: sink


def test_sink_ok_carries_whole_return_value(tree: Path) -> None:
    rec = Recorder()
    first, second = Skill("first"), Skill("second")
    _audit(tree, [first, second], recorder=rec)

    outputs = rec.outputs()
    assert set(outputs) == {"first", "second"}  # "once per submitted skill"
    for skill in (first, second):
        output = outputs[skill.name]
        _assert_frozen_output(output)
        assert output.status == "ok"
        assert output.error_class is None
        assert output.value["inventory"] is skill.marker
        assert set(output.value) == {"findings", "inventory"}


def test_sink_runs_on_runner_thread_not_skill_thread(tree: Path) -> None:
    """"on the runner's thread": the thread that consumes the generator."""
    rec = Recorder()
    skill = Skill("only")
    run = _audit(tree, [skill], recorder=rec)

    assert len(rec.sink_calls) == 1
    _, _, sink_thread, _ = rec.sink_calls[0]
    assert sink_thread == run.thread_id
    assert skill.thread_ids and sink_thread not in skill.thread_ids


def test_sink_not_called_for_category_without_a_skill(tree: Path) -> None:
    """A category absent from ``skill_map`` is never submitted, so it gets no call."""
    rec = Recorder()
    _audit(tree, [Skill("real")], categories=["real", "ghost"], recorder=rec)
    assert [name for name, *_ in rec.sink_calls] == ["real"]


def test_sink_called_before_result_event(tree: Path) -> None:
    """"when its future resolves": every sink call precedes the result event."""
    rec = Recorder()
    run = _audit(tree, [Skill("a"), Skill("b")], recorder=rec)
    result_at = _result_index(run.events)
    assert rec.sink_calls
    assert all(position <= result_at for *_, position in rec.sink_calls)


def test_sink_error_status_for_raising_skill(tree: Path) -> None:
    rec = Recorder()
    good, bad = Skill("good"), Skill("bad", raises=True)
    run = _audit(tree, [good, bad], recorder=rec)

    outputs = rec.outputs()
    assert set(outputs) == {"good", "bad"}
    failed = outputs["bad"]
    _assert_frozen_output(failed)
    assert failed.status == "error"
    assert failed.value is None  # "`value` ... only when `status == "ok"`"
    assert failed.error_class is not None
    assert failed.error_class.rsplit(".", 1)[-1] == "Boom"
    assert outputs["good"].status == "ok"
    # The runner's existing failure line is unchanged by the option.
    assert any(
        event_data(e)["content"].startswith("Skill bad failed:")
        for e in run.events if e.startswith("event: thinking\n")
    )


def test_sink_timeout_status_when_runner_deadline_fires(
    tree: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runner deadline before the skill returns: "sink status `timeout`" (§5.2 D8 table).

    ``VULTURE_AGENT_MAX_AUDIT_SECONDS`` parses integers only, so 1 s is the tiniest deadline.
    """
    monkeypatch.setenv("VULTURE_AGENT_MAX_AUDIT_SECONDS", "1")
    rec = Recorder()
    fast, stuck = Skill("fast"), Skill("stuck", gate=threading.Event())
    try:
        run = _audit(tree, [fast, stuck], recorder=rec)
    finally:
        _release(stuck)

    assert any("[partial results]" in e for e in run.events)
    outputs = rec.outputs()
    assert set(outputs) == {"fast", "stuck"}
    assert outputs["fast"].status == "ok"
    timed_out = outputs["stuck"]
    _assert_frozen_output(timed_out)
    assert timed_out.status == "timeout"
    assert timed_out.value is None
    assert all(thread == run.thread_id for _, _, thread, _ in rec.sink_calls)
    assert _result_index(run.events) >= 0


def test_sink_cancelled_status_when_cancel_token_fires(tree: Path) -> None:
    """Cancel between two skills: the one the runner never read is `cancelled`.

    ``late`` waits until the test has cancelled the token after ``early``'s progress event,
    then returns, so the runner sees it only after the cancel.
    """
    rec = Recorder()
    token = CancelToken()
    early, late = Skill("early"), Skill("late", gate=threading.Event())

    def on_event(event: str) -> None:
        if event.startswith("event: progress\n") and not token.cancelled():
            token.cancel("client_disconnected")
            _release(late)

    try:
        run = _audit(tree, [early, late], recorder=rec, cancel=token, on_event=on_event)
    finally:
        _release(late)

    outputs = rec.outputs()
    assert set(outputs) == {"early", "late"}
    assert outputs["early"].status == "ok"
    cancelled = outputs["late"]
    _assert_frozen_output(cancelled)
    assert cancelled.status == "cancelled"
    assert cancelled.value is None
    assert all(thread == run.thread_id for _, _, thread, _ in rec.sink_calls)


# =========================================================================== unit: score


def test_score_override_called_once_with_final_findings(
    tree: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """"once, in place of `compute_score` ... Gets the final finding list"."""
    default_calls: list[int] = []
    real = audit_runner.compute_score

    def spy(findings: list[dict], total: int) -> float:
        default_calls.append(total)
        return real(findings, total)

    monkeypatch.setattr(audit_runner, "compute_score", spy)
    rec = Recorder(score_value=13)
    run = _audit(tree, [Skill("a"), Skill("b")], recorder=rec)

    payload = result_payload(run.events)
    assert payload["score"] == 13
    assert len(rec.score_calls) == 1
    findings, thread, _ = rec.score_calls[0]
    # The final list, not the public view, but the same rows in the same order (§5.11).
    assert [f.get("id") for f in findings] == [f.get("id") for f in payload["findings"]]
    assert len(findings) == payload["findings_count"] == 4
    assert thread == run.thread_id
    assert default_calls == []  # "in place of `compute_score`"


def test_score_override_before_result_extra_before_result_event(tree: Path) -> None:
    rec = Recorder()
    run = _audit(tree, [Skill("a")], recorder=rec)
    result_at = _result_index(run.events)

    assert rec.calls[-2:] == ["score", "extra"]
    assert rec.calls.count("score") == 1 and rec.calls.count("extra") == 1
    (_, _, score_at), = rec.score_calls
    (extra_thread, extra_at), = rec.extra_calls
    # Both after the skill phase streamed and before the result event was received.
    last_progress = max(
        i for i, name in enumerate(_event_names(run.events)) if name == "event: progress"
    )
    assert last_progress < score_at <= extra_at <= result_at
    # "just before the `result` event": nothing was streamed between the call and the event.
    assert extra_at == result_at
    assert extra_thread == run.thread_id


# =========================================================================== unit: extra


def test_result_extra_keys_join_the_runner_extras(tree: Path) -> None:
    rec = Recorder(extra_value={**CBOM_EXTRA, "scan_truncated": True})
    run = _audit(tree, [Skill("a")], recorder=rec)
    payload = result_payload(run.events)
    assert payload["pqc_readiness"] == CBOM_EXTRA["pqc_readiness"]
    assert payload["cbom_document"] == CBOM_EXTRA["cbom_document"]
    assert payload["scan_truncated"] is True
    assert payload["result_schema"] == RESULT_SCHEMA
    assert payload["merged_llm_masked"] is True


@pytest.mark.parametrize("key", RUNNER_KEYS)
def test_result_extra_overlapping_a_runner_key_raises(
    tree: Path, caplog: pytest.LogCaptureFixture, key: str,
) -> None:
    """"They must not overlap the runner's keys" / §10.1a "keys that overlap the runner's
    raise" [V, lead]: the overlap is a ``ValueError`` inside the option, handled like any
    raising ``result_extra`` -- logged, and the result still sent with the runner's own
    value and none of the option's keys. The runner's value is never silently replaced,
    and an audit never loses its result to a programming error in an option."""
    expected = _baseline(tree, [Skill("a")])
    caplog.set_level(logging.WARNING)
    rec = Recorder(extra_value={**CBOM_EXTRA, key: "from-extra"})
    run = _audit(tree, [Skill("a")], recorder=rec)
    payload = result_payload(run.events)
    assert set(payload) == set(expected)
    assert payload.get(key) != "from-extra"
    for extra_key in CBOM_EXTRA:
        assert extra_key not in payload
    assert _event_names(run.events)[-1] == "event: agent_end"
    assert _warned(caplog, "result_extra") or any(
        key in r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING
    )


def test_degraded_reason_joined_to_runner_reason(
    tree: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """"except `degraded_reason`, which the runner joins to its own with `; `".

    The runner's own reason comes from a vetoed LLM preflight (no provider is contacted).
    """
    monkeypatch.setattr(
        audit_runner, "_preflight_vetoes", lambda *_a, **_k: (True, "LLM provider unreachable"),
    )
    rec = Recorder(extra_value={**CBOM_EXTRA, "degraded_reason": "cbom inventory failed"})
    run = _audit(
        tree, [Skill("a")], recorder=rec,
        use_llm=True, skill_tools=DUMMY_TOOLS, instructions="unused",
    )
    payload = result_payload(run.events)
    assert payload["degraded_reason"] == "LLM provider unreachable; cbom inventory failed"


def test_degraded_reason_alone_when_runner_has_none(tree: Path) -> None:
    rec = Recorder(extra_value={**CBOM_EXTRA, "degraded_reason": "cbom inventory failed"})
    run = _audit(tree, [Skill("a")], recorder=rec)
    assert result_payload(run.events)["degraded_reason"] == "cbom inventory failed"


# =========================================================================== unit: raise paths


def _baseline(tree: Path, skills: list[Skill]) -> dict[str, Any]:
    """The same audit with no options: the default score and the runner's own keys."""
    return result_payload(_audit(tree, skills).events)


def _warned(caplog: pytest.LogCaptureFixture, option: str) -> bool:
    """A WARNING-or-worse record naming the option or carrying its ``Boom``."""
    for record in caplog.records:
        if record.levelno < logging.WARNING:
            continue
        exc = record.exc_info[1] if record.exc_info else None
        text = record.getMessage()
        if isinstance(exc, Boom) or "Boom" in text or option in text:
            return True
    return False


@pytest.mark.parametrize(
    ("option", "flags"),
    [
        ("score_override", {"score_raises": True}),
        ("result_extra", {"extra_raises": True}),
    ],
)
def test_raising_option_is_logged_and_result_still_sent(
    tree: Path, caplog: pytest.LogCaptureFixture, option: str, flags: dict[str, bool],
) -> None:
    """"If `score_override` or `result_extra` itself raises, the runner logs it, sends the
    result without the cbom keys" -- and with the default ``compute_score``."""
    expected = _baseline(tree, [Skill("a"), Skill("b")])
    caplog.set_level(logging.WARNING)
    rec = Recorder(score_value=99, **flags)
    run = _audit(tree, [Skill("a"), Skill("b")], recorder=rec)

    payload = result_payload(run.events)
    assert payload["score"] == expected["score"] != 99
    assert set(payload) == set(expected)
    for key in CBOM_EXTRA:
        assert key not in payload
    assert _event_names(run.events)[-1] == "event: agent_end"
    assert _warned(caplog, option)


# =========================================================================== normaliser


_DURATION = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s)\b")
_TIMING_KEYS = frozenset({"validated_at", "timestamp", "elapsed_ms", "duration_ms"})


def _strip_timing(value: Any) -> Any:
    """Remove wall-clock fields and durations; everything else compares exactly."""
    if isinstance(value, dict):
        return {k: _strip_timing(v) for k, v in value.items() if k not in _TIMING_KEYS}
    if isinstance(value, list):
        return [_strip_timing(v) for v in value]
    if isinstance(value, str):
        return _DURATION.sub("<t>", value)
    return value


def _untimed(event: str) -> tuple[str, Any]:
    """``(event line, payload without timing)`` of one raw SSE event."""
    head = event.split("\n", 1)[0]
    data = next((ln[5:] for ln in event.split("\n") if ln.startswith("data:")), "null")
    return head, _strip_timing(json.loads(data))


def _in_submission_order(futures: Iterable[Future], timeout: float | None = None) -> Iterator[Future]:
    """An ``as_completed`` that waits for every skill and yields them in submission order."""
    submitted = list(futures)
    wait(submitted, timeout=timeout)
    return iter(submitted)
