"""Feature 0110 (D6): the three keyword-only options of ``run_combined_audit``.

- ``skill_output_sink(skill, output)``: once per submitted skill, on the runner's thread,
  when its future resolves or the skill phase stops. ``output`` is a frozen
  :class:`SkillOutput`; ``value`` is the skill's whole return value, only when ``ok``.
- ``score_override(findings) -> int``: once, in place of ``compute_score``.
- ``result_extra() -> dict``: once, after ``score_override``; its keys join the runner's
  extras block. A key the runner owns is refused (``ValueError``, handled like any raising
  option), except ``degraded_reason``, which is joined to the runner's with ``"; "``.

A raising option never costs the audit its result: it is logged, the default score is used,
and none of the option's keys are sent.

This module imports only the standard library, so an agent can import :class:`SkillOutput`
without loading the runner.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from dataclasses import dataclass
from typing import Any, Literal

logger = logging.getLogger(__name__)

SkillStatus = Literal["ok", "error", "timeout", "cancelled"]

# The one key both the runner and ``result_extra`` may set; the two values are joined.
JOINED_KEY = "degraded_reason"
REASON_SEPARATOR = "; "

# Keys of the ``result`` payload the runner writes (the emitter's four plus the extras
# block). Static, so a key the runner sends only on some runs is still refused on every run.
RUNNER_RESULT_KEYS = frozenset({
    "findings", "findings_count", "summary", "score",
    "result_schema", "pruned_dirs", "lineage_checks", "llm_emitted",
    "llm_collapsed_agent", "merged_llm_masked", "ast_coverage",
})


@dataclass(frozen=True, slots=True)
class SkillOutput:
    """What one submitted skill produced, as handed to ``skill_output_sink``."""

    status: SkillStatus
    value: dict[str, Any] | None = None
    error_class: str | None = None


SkillOutputSink = Callable[[str, SkillOutput], None]
ScoreOverride = Callable[[list[dict[str, Any]]], int]
ResultExtra = Callable[[], dict[str, Any]]


class SkillOutputs:
    """Hands each submitted skill exactly one :class:`SkillOutput`.

    With no sink nothing is tracked, so every method is a no-op.
    """

    def __init__(self, sink: SkillOutputSink | None) -> None:
        self._sink = sink
        self._pending: dict[Future[Any], str] = {}

    def expect(self, futures: Mapping[Future[Any], str]) -> None:
        """Track the submitted skills (future -> skill name)."""
        if self._sink is not None:
            self._pending = dict(futures)

    def ok(self, future: Future[Any], value: dict[str, Any]) -> None:
        self._deliver(future, SkillOutput("ok", value=value))

    def error(self, future: Future[Any], exc: BaseException) -> None:
        self._deliver(future, SkillOutput("error", error_class=type(exc).__name__))

    def stop(self, status: SkillStatus) -> None:
        """The phase stopped: every skill not yet delivered gets ``status``."""
        for future in list(self._pending):
            self._deliver(future, SkillOutput(status))

    def _deliver(self, future: Future[Any], output: SkillOutput) -> None:
        skill = self._pending.pop(future, None)
        if skill is None:
            return
        try:
            self._sink(skill, output)  # type: ignore[misc]  # tracked only with a sink
        except Exception:
            logger.warning("skill_output_sink option failed skill=%s", skill, exc_info=True)


class OptionFailed(Exception):
    """A runner option raised (or ``result_extra`` named a runner key); the message names
    the option and the cause is chained."""


def _invoke(name: str, fn: Callable[..., Any], *args: Any) -> Any:
    try:
        return fn(*args)
    except Exception as exc:
        raise OptionFailed(f"{name} option failed: {exc!r}") from exc


@dataclass(frozen=True, slots=True)
class ResultOptions:
    """``score_override`` and ``result_extra`` for one run."""

    run_id: str
    score_override: ScoreOverride | None = None
    result_extra: ResultExtra | None = None

    def apply(
        self, findings: list[dict[str, Any]], default: Callable[[], float],
        block: dict[str, Any],
    ) -> tuple[float, dict[str, Any]]:
        """``(score, extras block)`` for the ``result`` event.

        ``score_override`` runs first, then ``result_extra``. If either fails, the result
        carries the runner's own values: ``default()`` and ``block`` unchanged.
        """
        default = functools.cache(default)  # computed at most once, on either path
        try:
            return self._applied(findings, default, block)
        except OptionFailed as exc:
            logger.warning(
                "runner option failed run_id=%s; default score sent, no option keys: %s",
                self.run_id, exc, exc_info=True,
            )
            return default(), block

    def _applied(
        self, findings: list[dict[str, Any]], default: Callable[[], float],
        block: dict[str, Any],
    ) -> tuple[float, dict[str, Any]]:
        override = self.score_override
        score = default() if override is None else _invoke("score_override", override, findings)
        extra = self.result_extra
        if extra is None:
            return score, block
        return score, _invoke("result_extra", lambda: merge_extra(block, extra()))


def merge_extra(block: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Merge ``extra`` into a copy of ``block``; raise ``ValueError`` on a runner key."""
    overlap = sorted((extra.keys() & (RUNNER_RESULT_KEYS | block.keys())) - {JOINED_KEY})
    if overlap:
        raise ValueError(f"result_extra overlaps the runner's keys: {', '.join(overlap)}")
    reason = _joined_reason(block, extra)
    merged = {**block, **extra}
    merged.pop(JOINED_KEY, None)
    if reason:
        merged[JOINED_KEY] = reason
    return merged


def _joined_reason(block: dict[str, Any], extra: dict[str, Any]) -> str:
    """The runner's ``degraded_reason`` and the option's, non-empty ones joined by ``; ``."""
    return REASON_SEPARATOR.join(r for r in (block.get(JOINED_KEY), extra.get(JOINED_KEY)) if r)
