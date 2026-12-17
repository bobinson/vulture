"""0108 S12 (R11, design §4.12): finding ids for file names that are not UTF-8.

A file name that is not UTF-8 reaches Python through ``os.fsdecode`` as a lone
surrogate (byte 0xff -> ``\\udcff``). ``_assign_finding_id`` hashed
``raw.encode("utf-8")``, which raises on it, so finalize failed. The rules:

- ``go_decoded(s)`` gives ``s`` as Go reads it from the JSON ``json.dumps``
  writes: a lone surrogate (high or low) becomes U+FFFD, a high+low pair one
  character, and every valid string comes back unchanged.
- ``_assign_finding_id`` hashes the go-decoded string, so a surrogate name gets
  the id the backend's ``generateFindingID`` computes over the decoded JSON
  (``SURROGATE_ID`` is the literal the Go test
  ``backend/internal/handler/finding_id_surrogate_test.go`` shares).
- The row's ``file_path`` itself is not rewritten.
- The ids of valid names do not change: ``PINNED`` was computed at HEAD
  (8992db57), before any change.
"""

from __future__ import annotations

import hashlib

import pytest

from shared.audit_runner import _assign_finding_id
from shared.text_safety import go_decoded

AUDIT = "run-0108-s12"

# The surrogate row and its id, shared with the Go test: sha256 of
# "run-0108-s12:Certificate validation disabled:a\ufffd.py:7", first 32 hex digits.
SURROGATE_TITLE = "Certificate validation disabled"
SURROGATE_INDEX = 7
SURROGATE_ID = "e8aea351538e3f0115831607737989f1"

# A lone surrogate in the title takes the same mapping: "run-0108-s12:x\ufffd y:b.py:3".
TITLE_SURROGATE_ID = "faa4b0334df0b951d221bab584c88966"

# (title, file_path, index, id at HEAD). Shared with the Go test as well.
PINNED = [
    ("Weak hash", "src/app.py", 0, "90f538645d6a2f676608b0b23d712a89"),
    ("Weak hash", "src/caf\u00e9.py", 1, "c1aadedaa69d1c97c9a8dfa24554e219"),
    ("Weak hash", "src/\U0001f600.py", 2, "a35011f3acd67c8d05a9aaf682697cd7"),
    ("Weak hash", "src/\u65e5\u672c\u8a9e.py", 3, "38c41271237f2df1965e1bf804fdf2d7"),
    ("Caf\u00e9 \U0001f600 \u65e5\u672c", "", 4, "1a076a65d465c4ec46854b7f9727adcb"),
]


def _go_id(title: str, path: str, index: int) -> str:
    """The id Go computes over an already decoded (valid UTF-8) row."""
    return hashlib.sha256(f"{AUDIT}:{title}:{path}:{index}".encode()).hexdigest()[:32]


def _assigned(row: dict, index: int) -> str:
    """The id ``_assign_finding_id`` gives ``row``; a raise is a test failure."""
    try:
        _assign_finding_id(row, AUDIT, index)
    except UnicodeError as exc:
        pytest.fail(f"_assign_finding_id raised on {row!r}: {exc!r}")
    return row["id"]


# --- _assign_finding_id ---------------------------------------------------------


def test_the_shared_literals_are_the_go_ids_of_the_decoded_rows() -> None:
    """Green at RED (guard): the literals the Go test shares follow the formula
    of design §4.12, with U+FFFD where the raw row has the lone surrogate."""
    assert _go_id(SURROGATE_TITLE, "a\ufffd.py", SURROGATE_INDEX) == SURROGATE_ID
    assert _go_id("x\ufffd y", "b.py", 3) == TITLE_SURROGATE_ID


def test_lone_surrogate_name_gets_the_go_id() -> None:
    row = {"title": SURROGATE_TITLE, "file_path": "a\udcff.py"}
    assert _assigned(row, SURROGATE_INDEX) == SURROGATE_ID


def test_lone_surrogate_name_is_not_rewritten() -> None:
    row = {"title": SURROGATE_TITLE, "file_path": "a\udcff.py"}
    _assigned(row, SURROGATE_INDEX)
    assert row["file_path"] == "a\udcff.py"


def test_lone_high_surrogate_name_gets_the_same_id_as_a_low_one() -> None:
    """Both decode to U+FFFD, as Go reads them, so both get the one id."""
    row = {"title": SURROGATE_TITLE, "file_path": "a\ud800.py"}
    assert _assigned(row, SURROGATE_INDEX) == SURROGATE_ID


def test_lone_surrogate_in_the_title_takes_the_same_mapping() -> None:
    row = {"title": "x\udcff y", "file_path": "b.py"}
    assert _assigned(row, 3) == TITLE_SURROGATE_ID


@pytest.mark.parametrize(("title", "path", "index", "expected"), PINNED)
def test_valid_names_keep_their_id(title: str, path: str, index: int, expected: str) -> None:
    """Green at RED (guard): go_decoded is the identity on valid strings."""
    assert _assigned({"title": title, "file_path": path}, index) == expected


def test_a_set_id_is_kept_on_a_surrogate_row() -> None:
    """Green at RED (guard): the id is assigned once, never recomputed."""
    row = {"id": "kept", "title": SURROGATE_TITLE, "file_path": "a\udcff.py"}
    assert _assigned(row, SURROGATE_INDEX) == "kept"


# --- go_decoded -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\ud800", "\ufffd"),  # a lone high surrogate
        ("a\ud83db.py", "a\ufffdb.py"),  # a high surrogate not followed by a low one
        ("\udcff", "\ufffd"),  # a lone low surrogate (byte 0xff through os.fsdecode)
        ("bad\udcff.py", "bad\ufffd.py"),
        ("\ud83d\ude00", "\U0001f600"),  # a joined high+low pair is one character
        ("x\ud83d\ude00y", "x\U0001f600y"),
        ("\ud800\ud800", "\ufffd\ufffd"),  # two highs: two characters, as Go reads them
        ("\ude00\ud83d", "\ufffd\ufffd"),  # a low before a high is no pair
        ("a\udcffb\ud83d\ude00", "a\ufffdb\U0001f600"),
    ],
)
def test_go_decoded_maps_surrogates_as_go_reads_them(raw: str, expected: str) -> None:
    out = go_decoded(raw)
    assert out == expected
    out.encode("utf-8")  # never raises


@pytest.mark.parametrize(
    "valid",
    [
        "",
        "src/app.py",
        "caf\u00e9",
        "\U0001f600",
        "\u65e5\u672c\u8a9e",
        "\ufffd",
        "a\x00b",
        "\uffff",
        "\ud7ff\ue000",  # the code points just outside the surrogate block
    ],
)
def test_go_decoded_is_the_identity_on_valid_strings(valid: str) -> None:
    assert go_decoded(valid) == valid
