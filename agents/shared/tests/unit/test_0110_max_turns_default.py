"""The default turn limit per LLM call is 50 (0110 live LLM check).

At 12, every batch on a local reasoning model (strata, qwen3.8) stopped with
`MaxTurnsExceeded` and a default run added no LLM findings at all; with 40 the
same scan added 43. The working setup the user runs sets 50. Rule 6: the
default is the right value, so no one has to discover the setting. An explicit
value still wins, and a blank or invalid one falls back to the default.
"""

from __future__ import annotations

import pytest

from shared import audit_runner

KEY = "VULTURE_LLM_MAX_TURNS"


def test_unset_turn_limit_is_50(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(KEY, raising=False)
    assert audit_runner._max_turns() == 50


@pytest.mark.parametrize("value", ["", "abc", "  "])
def test_blank_or_invalid_falls_back_to_50(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(KEY, value)
    assert audit_runner._max_turns() == 50


def test_an_explicit_value_still_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY, "12")
    assert audit_runner._max_turns() == 12
