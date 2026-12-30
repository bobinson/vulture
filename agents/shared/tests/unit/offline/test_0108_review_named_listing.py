"""0108 review: a selection of named files lists each folder once (design §4.1).

In files mode (the pre-commit hook passes every changed file, and every
tracked file under ``pre-commit run --all-files``) and in a change set, each
candidate is probed with ``walk_reaches``, which checks that every step down
from the root is spelled as its folder lists it and is not ignored. That
listed and classified each parent folder again for every file below it. A
selection now does each folder at most once; outside a selection (a server
audit, the model's tools) nothing is cached, so a file made later is seen.
"""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

import pytest

from shared.offline.selection import select
from shared.tools.file_scanner import clear_caches, walk_reaches
from tests.unit.offline._support import commit_all, git, init_repo, write

DEEP = "src/pkg/sub"
COUNT = 30


def _counting(monkeypatch: pytest.MonkeyPatch) -> Counter:
    seen: Counter = Counter()
    real = os.listdir

    def listdir(path: str | os.PathLike = ".") -> list[str]:
        seen[os.fspath(path)] += 1
        return real(path)

    monkeypatch.setattr(os, "listdir", listdir)
    return seen


def _tree(root: Path) -> list[Path]:
    return [write(root, f"{DEEP}/m{i}.py", "x = 1\n") for i in range(COUNT)]


def test_files_mode_lists_each_folder_at_most_once(
    monkeypatch: pytest.MonkeyPatch, neutral_dir: Path
) -> None:
    root = (neutral_dir / "repo").resolve()
    files = _tree(root)
    clear_caches()
    seen = _counting(monkeypatch)
    picked = select(root, "files", names=[str(p) for p in files])
    assert len(picked.files) == COUNT
    assert seen and max(seen.values()) == 1, seen


def test_a_change_set_lists_each_folder_at_most_once(
    monkeypatch: pytest.MonkeyPatch, neutral_dir: Path
) -> None:
    repo = init_repo(neutral_dir / "git")
    write(repo, "README.md", "x\n")
    commit_all(repo)
    _tree(repo)
    git(repo, "add", "-A")
    clear_caches()
    seen = _counting(monkeypatch)
    picked = select(repo.resolve(), "changed")
    assert len(picked.files) == COUNT
    assert seen and max(seen.values()) == 1, seen


def test_a_misspelled_name_is_still_dropped(neutral_dir: Path) -> None:
    root = (neutral_dir / "repo").resolve()
    files = _tree(root)
    wrong = root / DEEP.upper() / files[0].name
    picked = select(root, "files", names=[str(files[1]), str(wrong)])
    assert picked.files == (files[1],)


def test_outside_a_selection_a_file_made_later_is_reached(neutral_dir: Path) -> None:
    root = (neutral_dir / "repo").resolve()
    _tree(root)
    later = root / DEEP / "later.py"
    assert walk_reaches(root, later) is False
    later.write_text("x = 1\n")
    assert walk_reaches(root, later) is True
