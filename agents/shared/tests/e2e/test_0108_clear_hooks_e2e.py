"""0108 S1 E2E (design §4.5, P5): a check run clears every registered cache once.

Only ``shared.offline.check.main`` clears the scan caches, once per run, before
it selects the files. A cache that lives outside ``file_scanner`` (such as
``info_exposure_check.served_roots``) registers its clear with
``run_scope.on_clear``, so each ``vulture check`` run starts it empty, and a
fn registered twice is still cleared once per run.

The run goes through the real entry with a stand-in engine that reads nothing,
so the test needs no agent.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shared.offline import engines
from shared.offline.check import main
from shared.offline.engines import EngineResult
from shared.tools import run_scope

SCHEMA = "vulture-check/1"


class _NoopEngine:
    """Reads nothing, finds nothing."""

    def run(self, _selection: object) -> EngineResult:
        return EngineResult([], {}, {}, [], [])


NOOP = _NoopEngine()


def _run(root: Path, capsys: pytest.CaptureFixture[str]) -> dict:
    capsys.readouterr()
    code = main(["--types", "noop", "--root", str(root)])
    out, err = capsys.readouterr()
    assert code == 0, err
    report = json.loads(out)
    assert report["schema"] == SCHEMA
    return report


def test_each_check_run_clears_a_registered_cache_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setitem(engines.ENGINES, "noop", f"{__name__}:NOOP")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("print('hello')\n")
    cleared: list[int] = []

    def clear() -> None:
        cleared.append(1)

    run_scope.on_clear(clear)
    run_scope.on_clear(clear)
    report = _run(root, capsys)
    assert [e["type"] for e in report["engines"]] == ["noop"]
    assert cleared == [1]
    _run(root, capsys)
    assert cleared == [1, 1]
