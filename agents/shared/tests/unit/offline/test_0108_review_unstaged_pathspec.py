"""0108 review: the unstaged diff of ``--changed`` asks only about the kept
files (design §4.11).

The one extra git call of ``--changed`` compared the index with the whole
work tree. On a stale index (a fresh clone, CI, ``git add`` without a refresh)
git then stats every tracked file and re-reads each racily clean one, and the
cost grew with the repository, not with the change. The call now names the
kept staged files as ``:(literal)`` pathspecs (after ``--``, in chunks that stay far
below any command-line limit), with the names git gave, so the answer for
those files is the same and the cost follows the change set.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from shared.offline import selection
from tests.unit.offline._support import commit_all, git, init_repo, write

CODE = "x = 1\n"


@pytest.fixture
def repo(neutral_dir: Path) -> Path:
    repo = init_repo(neutral_dir / "git")
    for i in range(20):
        write(repo, f"other/o{i}.py", CODE)
    write(repo, "app/a[1].py", CODE)
    write(repo, "app/b.py", CODE)
    commit_all(repo, "base")
    return repo


def _spy(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []
    real = selection.git

    def spy(cwd: Path, *args: str) -> bytes:
        calls.append(args)
        return real(cwd, *args)

    monkeypatch.setattr(selection, "git", spy)
    return calls


def _unstaged_calls(calls: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
    return [c for c in calls if "diff" in c and "--cached" not in c and len(c) > 1 and "HEAD" not in c]


def test_the_unstaged_diff_names_only_the_kept_files_literally(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    write(repo, "app/a[1].py", "x = 2\n")
    write(repo, "app/b.py", "x = 2\n")
    git(repo, "add", "app")
    write(repo, "app/a[1].py", "x = 3\n")  # staged, then changed again
    write(repo, "other/o1.py", "x = 3\n")  # changed, never staged
    calls = _spy(monkeypatch)
    picked = selection.select(repo.resolve(), "changed")
    assert picked.unstaged == ("app/a[1].py",)
    [call] = _unstaged_calls(calls)
    assert call[0] == "diff"
    assert sorted(call[call.index("--") + 1 :]) == [":(literal)app/a[1].py", ":(literal)app/b.py"]


def test_many_kept_files_are_asked_in_chunks_with_the_same_answer(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    monkeypatch.setattr(selection, "_PATHSPEC_BYTES", 60)
    names = [f"other/o{i}.py" for i in range(20)]
    for name in names:
        write(repo, name, "x = 2\n")
    git(repo, "add", "other")
    for name in names[::3]:
        write(repo, name, "x = 3\n")
    calls = _spy(monkeypatch)
    picked = selection.select(repo.resolve(), "changed")
    assert picked.unstaged == tuple(sorted(names[::3]))
    asked = _unstaged_calls(calls)
    assert len(asked) > 1
    spelled = [name for call in asked for name in call[call.index("--") + 1 :]]
    assert sorted(spelled) == sorted(f":(literal){name}" for name in names)


def test_chunks_keep_order_and_stay_near_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection, "_PATHSPEC_BYTES", 10)
    names = ["aaaa", "bbbb", "cc", "dddddddddddd", "e"]
    chunks = selection._chunks(names)
    assert [n for chunk in chunks for n in chunk] == names
    assert all(sum(len(n) + 1 for n in chunk) <= 10 + 13 for chunk in chunks)
    assert len(chunks) > 1
