#!/usr/bin/env sh
#
# Tests of the install matrix (scripts/tests/docker/check-matrix.sh) without
# docker: which engine types it checks, and what it does with each image. The
# types come from the installed binary, so a new engine is in the matrix as soon
# as the binary lists it, and a type nobody wrote a case for fails.
#
# Fixed here:
#   check-matrix.sh --list-types <vulture>
#       Runs `<vulture> check` with no --types, reads the types from its
#       "available: a, b" line and prints them on one line, in that order.
#       TYPES=a,b (environment) narrows them. A type with no case file
#       check-matrix/<type>.sh beside the script gives "FAIL ... <type> ..." and a
#       non-zero exit, as does anything that leaves no type to check.
#   check-matrix.sh <tarball> [image ...]
#       Runs the matrix: one `docker run` without network per image, with TYPES
#       handed to the container.
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"
unset TYPES

ROOT=$(repo_root "$0")
make_sandbox
OUT="$SANDBOX/out.txt"
ERR="$SANDBOX/err.txt"
mkdir "$SANDBOX/bin"

# cases <type>... — put a new copy of the matrix script in its own folder, with
# exactly these case files beside it, and point $MATRIX at it.
sets=0
cases() {
    sets=$((sets + 1))
    docker_dir="$SANDBOX/set$sets/scripts/tests/docker"
    mkdir -p "$docker_dir/check-matrix"
    cp "$ROOT"/scripts/tests/docker/*.sh "$docker_dir/"
    for type; do
        printf '#!/bin/sh\nexit 0\n' > "$docker_dir/check-matrix/$type.sh"
        chmod +x "$docker_dir/check-matrix/$type.sh"
    done
    MATRIX="$docker_dir/check-matrix.sh"
}

# fake_vulture <list> — a binary that answers a bare `check` as the real one
# does: its usage line on stderr, exit 2. Anything else is a wrong call.
fake_vulture() {
    cat > "$SANDBOX/bin/vulture" <<SH
#!/bin/sh
[ "\$*" = check ] || { echo "unexpected arguments: \$*" >&2; exit 3; }
echo "vulture check: usage: pass --types (available: $1)" >&2
exit 2
SH
    chmod +x "$SANDBOX/bin/vulture"
}

# list_types [TYPES-value] — run the selection; stdout in $OUT, stderr in $ERR,
# exit code in $rc.
list_types() {
    rc=0
    if [ $# -gt 0 ]; then
        TYPES=$1 "$MATRIX" --list-types "$SANDBOX/bin/vulture" > "$OUT" 2> "$ERR" || rc=$?
    else
        "$MATRIX" --list-types "$SANDBOX/bin/vulture" > "$OUT" 2> "$ERR" || rc=$?
    fi
}

# selects <name> <want> [TYPES-value]
selects() {
    name=$1 want=$2
    shift 2
    list_types "$@"
    got=$(cat "$OUT")
    detail=""
    [ "$rc" -eq 0 ] || detail="exit $rc: $(tail -2 "$ERR" | tr '\n' '|');"
    [ "$got" = "$want" ] || detail="$detail got [$got], want [$want]"
    verdict "$name" "$detail"
}

# refuses <name> <ere> [TYPES-value] — non-zero exit and a FAIL line matching <ere>.
refuses() {
    name=$1 ere=$2
    shift 2
    list_types "$@"
    detail=""
    [ "$rc" -ne 0 ] || detail="exit 0, want a failure;"
    cat "$OUT" "$ERR" | grep -E '^FAIL' | grep -Eq -- "$ere" \
        || detail="$detail no FAIL line matching [$ere]: $(cat "$OUT" "$ERR" | tail -2 | tr '\n' '|')"
    verdict "$name" "$detail"
}

# --- the type selection ---------------------------------------------------------
fake_vulture "cwe, xss, cbom"
cases cwe xss cbom
selects "every type the binary lists is selected, in its order" "cwe xss cbom"
selects "TYPES narrows the selection to one type" "cwe" "cwe"
selects "TYPES takes a comma list" "cwe cbom" "cwe,cbom"
selects "an empty TYPES selects every type" "cwe xss cbom" ""
refuses "a TYPES entry the binary does not list fails by name" "nosuch" "cwe,nosuch"

cases cwe cbom
refuses "a listed type with no case file fails by name" "xss"
refuses "a type named in TYPES with no case file fails by name" "xss" "xss"
selects "a type left out by TYPES needs no case file" "cwe cbom" "cwe,cbom"

fake_vulture "cbom"
cases cbom
selects "one listed type is selected" "cbom"

printf '#!/bin/sh\necho "vulture: cannot start" >&2\nexit 1\n' > "$SANDBOX/bin/vulture"
refuses "a binary that lists no type fails instead of checking nothing" "type"

# --- the case that exists -------------------------------------------------------
# The steps of the former cbom matrix, moved: the text finding (not masked), the
# four output files and the exit code of --exit-on.
cbom_case="$ROOT/scripts/tests/docker/check-matrix/cbom.sh"
detail=""
for text in 'key_size=2048' 'RSA-2048' 'REDACTED' 'vulture-check/1' 'CycloneDX' '"1.6"' \
    '"2.1.0"' 'csv.reader' '--exit-on high'; do
    grep -qF -- "$text" "$cbom_case" 2>/dev/null || detail="$detail [$text]"
done
verdict "the cbom case keeps every check of the former cbom matrix" "${detail:+missing:$detail}"

# --- the images (docker replaced by a recorder) ---------------------------------
# The recorder writes one line per argument and fails for the image bad:1.
cat > "$SANDBOX/bin/docker" <<SH
#!/bin/sh
[ "\$1" = run ] || exit 0
echo "@run" >> "$SANDBOX/docker.log"
printf '%s\n' "\$@" >> "$SANDBOX/docker.log"
for arg; do [ "\$arg" != bad:1 ] || exit 1; done
exit 0
SH
chmod +x "$SANDBOX/bin/docker"
TARBALL="$SANDBOX/vulture-v0.0.0-linux-amd64.tar.gz"
: > "$TARBALL"

# matrix [image]... — run the matrix with the recorder in docker's place.
matrix() {
    : > "$SANDBOX/docker.log"
    rc=0
    TYPES=cbom PATH="$SANDBOX/bin:$PATH" "$MATRIX" "$TARBALL" "$@" > "$OUT" 2>&1 || rc=$?
    runs=$(grep -c '^@run$' "$SANDBOX/docker.log")
}

matrix
detail=""
[ "$rc" -eq 0 ] || detail="exit $rc: $(tail -2 "$OUT" | tr '\n' '|');"
[ "$runs" -eq 7 ] || detail="$detail $runs docker runs, want 7;"
grep -q '7/7' "$OUT" || detail="$detail no 7/7 in the summary"
verdict "the default matrix runs seven images" "$detail"

matrix good:1
detail=""
[ "$rc" -eq 0 ] || detail="exit $rc;"
[ "$runs" -eq 1 ] || detail="$detail $runs docker runs, want 1;"
tr '\n' ' ' < "$SANDBOX/docker.log" | grep -Eq -- '--network[ =]none' \
    || detail="$detail the container has a network;"
tr '\n' ' ' < "$SANDBOX/docker.log" | grep -Eq -- '(-e|--env)[ =]TYPES(=cbom)? ' \
    || detail="$detail TYPES is not handed to the container"
verdict "a container runs without network and gets TYPES" "$detail"

matrix good:1 bad:1 good:2
detail=""
[ "$rc" -ne 0 ] || detail="exit 0, want a failure;"
[ "$runs" -eq 3 ] || detail="$detail $runs docker runs, want 3 (the rest still run);"
grep -Eq '^FAIL.*bad:1' "$OUT" || detail="$detail no FAIL line naming bad:1"
verdict "an image that fails is named and fails the matrix" "$detail"

finish
