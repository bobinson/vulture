"""0108 S3: ``requires_engine`` skips only after a fast rollback (test support).

Every 0108 test that runs a real offline engine calls
``shared.testing.offline_engines.requires_engine(type)`` first. It skips only
when the engine file ``AGENTS_DIR/*/<type>_agent/offline_engine.py`` exists
(exactly one match) and ``type`` is not in ``ENGINES``: a fast rollback. In
every other case it returns, so a test of an engine that is not built yet runs
and fails instead of hiding.

Green at RED (guard): the helper is test support, written whole in the stub
commit.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.offline import engines
from shared.testing import offline_engines
from shared.testing.offline_engines import requires_engine


def _engine_file(base: Path, folder: str, package: str) -> Path:
    path = base / folder / package / "offline_engine.py"
    path.parent.mkdir(parents=True)
    path.write_text("ENGINE = None\n", encoding="utf-8")
    return path


def test_a_registered_engine_returns() -> None:
    assert "cbom" in engines.ENGINES
    assert requires_engine("cbom") is None


def test_an_engine_file_without_its_entry_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    assert (offline_engines.AGENTS_DIR / "cbom" / "cbom_agent" / "offline_engine.py").is_file()
    monkeypatch.delitem(engines.ENGINES, "cbom")
    with pytest.raises(pytest.skip.Exception, match="cbom"):
        requires_engine("cbom")


def test_a_type_with_no_engine_file_and_no_entry_returns() -> None:
    kind = "nosuchengine0108"
    assert kind not in engines.ENGINES
    assert not list(offline_engines.AGENTS_DIR.glob(f"*/{kind}_agent/offline_engine.py"))
    assert requires_engine(kind) is None


def test_the_folder_need_not_be_named_after_the_type(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _engine_file(tmp_path, "chaos_engineering", "chaos_agent")
    monkeypatch.setattr(offline_engines, "AGENTS_DIR", tmp_path)
    assert "chaos" not in engines.ENGINES
    with pytest.raises(pytest.skip.Exception, match="chaos"):
        requires_engine("chaos")


def test_an_entry_with_its_file_returns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _engine_file(tmp_path, "chaos_engineering", "chaos_agent")
    monkeypatch.setattr(offline_engines, "AGENTS_DIR", tmp_path)
    monkeypatch.setitem(engines.ENGINES, "chaos", "chaos_agent.offline_engine:ENGINE")
    assert requires_engine("chaos") is None


def test_two_engine_files_for_one_type_return(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _engine_file(tmp_path, "chaos_engineering", "chaos_agent")
    _engine_file(tmp_path, "chaos", "chaos_agent")
    monkeypatch.setattr(offline_engines, "AGENTS_DIR", tmp_path)
    assert "chaos" not in engines.ENGINES
    assert requires_engine("chaos") is None
