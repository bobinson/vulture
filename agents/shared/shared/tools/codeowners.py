"""Owners from CODEOWNERS (feature 0110, design §5.8).

GitHub's search order; the first location the walk reaches wins (read through `present`, so
an ignored location does not count). Each pattern is compiled alone, once, with `pathspec`'s
gitignore pattern; a line that fails is skipped and counted. A path is normalised once per
lookup and matched against each rule's compiled regex: the same test `PathSpec.match_file`
applies to a one-pattern spec (a negated or null pattern never matches). The last matching
rule wins. Owner strings are never resolved (no network).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from pathspec.util import lookup_pattern, normalize_file

from shared.tools.file_scanner import MAX_FILE_SIZE, present, read_file_uncached

CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
_GITIGNORE = lookup_pattern("gitignore")


@dataclass(frozen=True, slots=True)
class _Rule:
    """`regex` is None for a pattern that includes nothing (`!negated`): it never matches."""

    regex: re.Pattern[str] | None
    owners: tuple[str, ...]

    def matches(self, path: str) -> bool:
        return self.regex is not None and self.regex.search(path) is not None


@dataclass(frozen=True, slots=True)
class CodeOwners:
    """The rule set of one repository, built once per run."""

    source: str | None = None
    rules: tuple[_Rule, ...] = ()
    bad_lines: int = 0

    def owners_of(self, rel: str) -> tuple[str, ...]:
        """Owners of a root-relative POSIX path; the last matching rule wins."""
        path = normalize_file(rel)
        return next((rule.owners for rule in reversed(self.rules) if rule.matches(path)), ())


def _rule(line: str) -> _Rule | None:
    """One rule, or None for a comment or blank line; raises when the pattern is invalid."""
    fields = line.split()
    if not fields or fields[0].startswith("#"):
        return None
    pattern = _GITIGNORE(fields[0])
    return _Rule(pattern.regex if pattern.include else None, tuple(fields[1:]))


def parse(text: str, source: str | None = None) -> CodeOwners:
    """Every valid rule of `text`, in order, and the count of lines that did not compile."""
    rules: list[_Rule] = []
    bad = 0
    for line in text.splitlines():
        try:
            rule = _rule(line)
        except Exception:  # any pathspec failure is one bad line (F11)
            bad += 1
            continue
        if rule is not None:
            rules.append(rule)
    return CodeOwners(source, tuple(rules), bad)


def load(root: str | Path) -> CodeOwners:
    """The first CODEOWNERS the walk reaches under `root`, parsed; empty when there is none."""
    for rel in CODEOWNERS_LOCATIONS:
        if present(root, rel):
            text = read_file_uncached(Path(root) / rel, MAX_FILE_SIZE)
            return parse(text or "", rel)
    return CodeOwners()
