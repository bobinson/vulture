#!/usr/bin/env sh
#
# Tests for scripts/lib/stage-excludes.txt — what build-release.sh leaves out when
# it stages agent and plugin sources into the release tree (rsync --exclude-from).
#
# A developer's working tree holds tool caches next to the sources: pytest's
# .pytest_cache, coverage's .coverage database, ruff's .ruff_cache, Hypothesis's
# .hypothesis, Python's __pycache__, plus a .venv and *.egg-info. None of them is
# part of the product, and a release built from such a tree shipped them (about
# 1.8 MB in one local build, including a coverage database). The copy must leave
# every one of them out, at any depth, and keep every source file.
#
# Harness contract (matches scripts/tests/test_install_sh.sh): POSIX sh, set -u,
# lib.sh pass()/fail() counters, a final tally, exit 1 on any FAIL.

set -u

# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

REPO_ROOT=$(repo_root "$0")
LIST="$REPO_ROOT/scripts/lib/stage-excludes.txt"
BR="$REPO_ROOT/scripts/build-release.sh"

require_file_or_bail "stage-excludes-present" "$LIST"

make_sandbox
SRC="$SANDBOX/src/agent"
mkdir -p "$SRC/pkg/core" "$SRC/tests/unit" "$SRC/pkg/data"
printf 'x = 1\n' > "$SRC/pkg/core/mod.py"
printf '{}\n' > "$SRC/pkg/data/table.json"
printf 'def test(): pass\n' > "$SRC/tests/unit/test_mod.py"
printf '[project]\n' > "$SRC/pyproject.toml"
for junk in .pytest_cache/v/cache .ruff_cache/0.16.0 .hypothesis/examples \
            __pycache__ pkg/__pycache__ tests/.pytest_cache .venv/lib pkg.egg-info; do
    mkdir -p "$SRC/$junk"
    printf 'junk\n' > "$SRC/$junk/file"
done
printf 'sqlite\n' > "$SRC/.coverage"
printf 'sqlite\n' > "$SRC/tests/.coverage"

DST="$SANDBOX/stage"
mkdir -p "$DST"
rsync -a --exclude-from="$LIST" "$SRC" "$DST/"

# 1. Every source file is copied.
for f in pkg/core/mod.py pkg/data/table.json tests/unit/test_mod.py pyproject.toml; do
    if [ -f "$DST/agent/$f" ]; then pass "keeps-$f"; else fail "keeps-$f" "missing in the stage"; fi
done

# 2. No cache, venv or build leftover is copied, at any depth.
left=$(cd "$DST" && find . \( -name .pytest_cache -o -name .ruff_cache -o -name .hypothesis \
    -o -name __pycache__ -o -name .venv -o -name '*.egg-info' -o -name .coverage \) -print)
if [ -z "$left" ]; then pass "drops-every-cache"; else fail "drops-every-cache" "copied: $left"; fi

# 3. build-release.sh reads the list, and every rsync it runs uses it.
assert_file_matches "build-release-names-list" "$BR" \
    'scripts/lib/stage-excludes\.txt' \
    "build-release.sh does not name stage-excludes.txt"
# shellcheck disable=SC2016  # the literal text build-release.sh must hold
bare=$(grep -v '^[[:space:]]*#' "$BR" | grep 'rsync' | grep -v -- '--exclude-from="$STAGE_EXCLUDES"')
if [ -z "$bare" ]; then pass "build-release-every-rsync-uses-list"; else
    fail "build-release-every-rsync-uses-list" "rsync without the list: $bare"; fi

finish
