"""0108 S9: the arguments after the first ``--`` are file names (design §4.8).

``check._parse`` keeps every argument after the first ``--`` out of the
parser: each one is a file name, in order, whatever it looks like (a flag, a
``--``, ``-h``). Only the part before it is parsed. Go passes the files it was
given after its own ``--`` (``childArgs``), and the shipped pre-commit hook
passes every tracked file (P23), so a tracked file named ``--types=cbom`` or
``--exit-on=critical`` must never change the run.

No engine runs: ``_parse`` only checks that a type is in ``ENGINES``.

Interpreter (design §4.8 [M]): on Python 3.12.3, ``parse_intermixed_args``
does not stop at ``--``, and every case below that is not a guard fails at
HEAD. Python 3.12.12 and later, and 3.14.3 (``agents/.venv-dev`` since the
3.14 move), keep the names as files, so on such an interpreter those cases
pass at HEAD too; the RED record names the interpreter of each run.

Green at RED (guard), on every interpreter: names between flags
(``a.py --exit-on high b.py``), names before and after ``--``, nothing after
``--`` (a full run), ``TAIL_FLAGS`` naming every flag of the parser.
``argv=None`` reading ``sys.argv[1:]`` is a guard where the interpreter keeps
the names after ``--`` (it passes one).
"""

from __future__ import annotations

import sys

import pytest

from shared.offline import check
from shared.offline.selection import CheckError

FLAG_NAMES = ["--types=cwe", "--exit-on=critical", "--changed", "--root", "-x.py"]
GIVEN = ["--types", "cbom", "--exit-on", "high"]
# Every flag of the parser but --help (its own test), as file names after
# ``--``: one turns the gate off, one is refused (the network flags), one reads
# a file (``--baseline``). A guard below keeps the list in step with the parser.
TAIL_FLAGS = [
    ["--exit-on=none"],
    ["--exit-on", "none"],
    ["--types", "cwe"],
    ["--changed"],
    ["--base", "main"],
    ["--root", "/"],
    ["--document"],
    ["--baseline", "missing.json"],
    ["--write-baseline", "b.json"],
    ["--tool-version", "9"],
    ["--server", "http://x"],
    ["--api-key", "k"],
    ["--publish"],
]


def test_names_after_the_dashdash_are_files_in_order() -> None:
    args = check._parse([*GIVEN, "--", *FLAG_NAMES])
    assert args.files == FLAG_NAMES
    assert args.types == ["cbom"]
    assert args.exit_on == "high"
    assert args.changed is False
    assert args.root is None
    assert args.mode == "files"


def test_names_between_flags_are_files() -> None:
    """Green at RED (guard): no ``--``, names among the flags."""
    args = check._parse(["--types", "cbom", "a.py", "--exit-on", "high", "b.py"])
    assert args.files == ["a.py", "b.py"]
    assert (args.exit_on, args.mode) == ("high", "files")


def test_names_before_and_after_the_dashdash_keep_their_order() -> None:
    """Green at RED (guard)."""
    args = check._parse(["--types", "cbom", "a.py", "--", "--x"])
    assert args.files == ["a.py", "--x"]
    assert args.mode == "files"


@pytest.mark.parametrize(
    ("after", "files"),
    [
        (["--", "a.py"], ["--", "a.py"]),
        (["a.py", "--", "b.py"], ["a.py", "--", "b.py"]),
    ],
    ids=["a file named --", "a later -- is a file"],
)
def test_only_the_first_dashdash_ends_the_flags(after: list[str], files: list[str]) -> None:
    args = check._parse(["--types", "cbom", "--", *after])
    assert args.files == files
    assert args.mode == "files"


@pytest.mark.parametrize("name", ["-h", "--help"])
def test_a_help_flag_after_the_dashdash_is_a_file(name: str) -> None:
    args = check._parse(["--types", "cbom", "--", name])
    assert args.files == [name]
    assert args.mode == "files"


@pytest.mark.parametrize("names", TAIL_FLAGS, ids=" ".join)
def test_a_flag_after_the_dashdash_changes_nothing_but_the_files(names: list[str]) -> None:
    plain = vars(check._parse(GIVEN))
    args = vars(check._parse([*GIVEN, "--", *names]))
    assert (args.pop("files"), args.pop("mode")) == (names, "files")
    assert (plain.pop("files"), plain.pop("mode")) == ([], "full")
    assert args == plain


def test_the_tail_flags_name_every_flag_of_the_parser() -> None:
    """Green at RED (guard): a flag added later must join ``TAIL_FLAGS``."""
    flags = {o for a in check._parser()._actions for o in a.option_strings if o.startswith("--")}
    assert flags, "the parser lists no flag"
    assert {names[0].split("=")[0] for names in TAIL_FLAGS} == flags - {"--help"}


def test_a_types_name_after_the_dashdash_does_not_name_the_types() -> None:
    with pytest.raises(CheckError, match=r"^pass --types \(available: "):
        check._parse(["--", "--types=cbom"])


def test_nothing_after_the_dashdash_is_a_full_run() -> None:
    """Green at RED (guard): a trailing ``--`` alone selects no file."""
    args = check._parse(["--types", "cbom", "--exit-on", "high", "--"])
    assert args.files == []
    assert args.mode == "full"


def test_no_argv_reads_the_process_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    """Green at RED (guard): ``argv=None`` parses ``sys.argv[1:]``, as argparse does."""
    monkeypatch.setattr(sys, "argv", ["vulture check", "--types", "cbom", "--", "--changed"])
    args = check._parse(None)
    assert args.files == ["--changed"]
    assert args.changed is False
    assert args.mode == "files"
