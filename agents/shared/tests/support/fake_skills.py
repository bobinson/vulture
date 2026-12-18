"""Fake skill maps for the 0108 skill-engine tests (design §4.2).

A test describes an agent by a dict ``{skill name: fn(root) -> output}``.
``install_map`` registers it as the module ``<kind>_agent.skills`` (with its
package ``<kind>_agent``), so ``SkillEngine("<kind>_agent.skills:SKILL_MAP")``
imports it and names itself ``<kind>``. ``register`` also puts the engine in
``shared.offline.engines.ENGINES`` under ``<kind>``, so ``vulture check
--types <kind>`` runs it through the real registry. Everything is undone by
``monkeypatch``.

``patch_everywhere`` replaces a function where the code under test may look it
up: its home module and ``shared.offline.skills_engine`` (which may have
imported it by name). It sets an attribute on the second even when the module
does not have it; ``monkeypatch`` removes it again.

``neutral_root`` makes a temp folder whose path has no part a skill classifies
(``tests``, ``test_...``), outside any git work tree.
"""

from __future__ import annotations

import importlib
import os
import shutil
import subprocess
import sys
import tempfile
import types
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

SkillFn = Callable[[str], Any]

ENGINE_MODULE = "shared.offline.skills_engine"


def install_map(monkeypatch: pytest.MonkeyPatch, kind: str, skills: dict[str, SkillFn]) -> str:
    """Register ``skills`` as ``<kind>_agent.skills:SKILL_MAP``; that spec."""
    package = types.ModuleType(f"{kind}_agent")
    package.__path__ = []  # a package, so the dotted import resolves
    module = types.ModuleType(f"{kind}_agent.skills")
    module.SKILL_MAP = dict(skills)  # type: ignore[attr-defined]
    package.skills = module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, package.__name__, package)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    return f"{module.__name__}:SKILL_MAP"


def engine_for(
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    skills: dict[str, SkillFn],
    default_gate: str | None = None,
) -> Any:
    """A ``SkillEngine`` over a fake map installed as ``kind``."""
    from shared.offline.skills_engine import SkillEngine

    return SkillEngine(install_map(monkeypatch, kind, skills), default_gate=default_gate)


def register(
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    skills: dict[str, SkillFn],
    default_gate: str | None = None,
) -> Any:
    """``engine_for`` plus an ``ENGINES`` entry ``kind``; the engine."""
    from shared.offline import engines

    engine = engine_for(monkeypatch, kind, skills, default_gate)
    holder = types.ModuleType(f"_vulture_0108_engine_{kind}")
    holder.ENGINE = engine  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, holder.__name__, holder)
    monkeypatch.setitem(engines.ENGINES, kind, f"{holder.__name__}:ENGINE")
    return engine


def patch_everywhere(monkeypatch: pytest.MonkeyPatch, home: str, name: str, value: Any) -> None:
    """Replace ``home.name`` and ``shared.offline.skills_engine.name`` with ``value``."""
    monkeypatch.setattr(importlib.import_module(home), name, value)
    monkeypatch.setattr(importlib.import_module(ENGINE_MODULE), name, value, raising=False)


def finalize_as_is(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make finalize return the rows unchanged, so a test sees what the engine
    itself does to them (design §4.2 step 6 (c))."""
    patch_everywhere(
        monkeypatch,
        "shared.audit_runner",
        "finalize_skill_findings",
        lambda rows, _root, _run_id: rows,
    )


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _inside_git(path: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        return False
    return proc.stdout.strip() == "true"


@contextmanager
def neutral_root() -> Iterator[Path]:
    """An empty, resolved temp folder with no classified part, removed after."""
    base = Path(tempfile.mkdtemp(prefix="v0108-")).resolve()
    try:
        assert not any(part == "tests" or part.startswith("test_") for part in base.parts), base
        assert not _inside_git(base), f"{base} is inside a git work tree"
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def git(repo: Path, *args: str) -> str:
    """Run git in ``repo`` (no global or system config); its stdout."""
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.fsmonitor=false", *args],
        capture_output=True,
        text=True,
        timeout=60,
        env={**_clean_env(), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _clean_env() -> dict[str, str]:
    drop = {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"}
    return {k: v for k, v in os.environ.items() if k not in drop}


def init_repo(repo: Path) -> Path:
    """A git repository in ``repo`` with a local identity."""
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "Vulture Test")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "commit.gpgsign", "false")
    return repo


def commit_all(repo: Path, message: str = "c") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


def stderr_lines(err: str) -> list[str]:
    return [line for line in err.splitlines() if line.strip()]


def selection_of(
    root: Path, files: list[Path], mode: str = "full", not_scanned: tuple[dict, ...] = ()
) -> Any:
    """A ``Selection`` built by hand (the files must exist under ``root``)."""
    from shared.offline.selection import Selection

    return Selection(root, mode, tuple(files), not_scanned=not_scanned)
