"""0108 S3 (design §4.2 step 5, P3): 0098's ``_extract`` is the shared one.

``extract`` moved from ``cwe_agent/offline.py`` to
``shared/offline/skills_engine.py``; ``offline.py`` imports it back as
``_extract`` (a one-line edit), so the 0098 runner and the skill engine read a
skill's output the same way and ``offline._extract`` still resolves for the
frozen 0098 tests. 0098's own ``_run_skill`` is not shared: its error record is
pinned by the frozen 0098 gate test.
"""

from __future__ import annotations

from cwe_agent import offline
from shared.offline import skills_engine


def test_the_0098_runner_uses_the_shared_extract() -> None:
    assert offline._extract is skills_engine.extract


def test_the_shared_extract_reads_both_shapes() -> None:
    rows = [{"check_id": "cwe.x"}]
    assert offline._extract({"findings": rows}) == rows
    assert offline._extract(rows) == rows
    assert offline._extract(None) == []
