#!/usr/bin/env sh
#
# Static tests of the Make targets and CI jobs that every feature shares: the
# browser tests (e2e-ui), the coverage gate (coverage-gate) and the install
# matrix (install-matrix). One target serves every feature, so no target or job
# carries a feature number. Nothing heavy runs: the targets are read through
# `make -n`, and the install matrix runs with its two scripts replaced.
#
# The coverage list (scripts/coverage-gate.txt) holds one path per line, relative
# to the repository root, then `# why it is gated`. `<dir>/*` means every file
# below <dir>. `make -n coverage-gate` must print the report's --include, built
# from that list. test_coverage_gate.sh tests what the gate does.
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

# A calling make passes its own flags and variables down: drop them.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES MAKELEVEL COVERAGE_GATE_LIST TYPES

ROOT=$(repo_root "$0")
CI="$ROOT/.github/workflows/ci.yml"
GATE_LIST="$ROOT/scripts/coverage-gate.txt"
DOCKER_DIR="$ROOT/scripts/tests/docker"
make_sandbox

# dry <target> [VAR=value] — what `make <target>` would run.
dry() { make -C "$ROOT" -n "$@" 2>&1; }

# has <name> <ere> <text> — pass when a line of <text> matches <ere>.
has() {
    if printf '%s\n' "$3" | grep -Eq -- "$2"; then
        pass "$1"
    else
        fail "$1" "no line matching [$2] in: $(printf '%s\n' "$3" | tail -3 | tr '\n' '|')"
    fi
}

# --- names ------------------------------------------------------------------------
FEATURE_NAME='-[0-9]{4}([^0-9]|$)'

# target_names <makefile> — its target names and .PHONY entries, one per line.
target_names() {
    sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ta' -e '}' "$1" \
        | grep -E '^[A-Za-z0-9_.%/-][^:=]*:([^=]|$)' \
        | awk -F: '{ print $1; if ($1 == ".PHONY") print $2 }' | tr -s ' \t' '\n'
}

# job_names <workflow> — its job keys and the jobs' display names.
job_names() {
    noncomment "$1" | awk '
        /^jobs:/ { f = 1; next }
        f && /^[^[:space:]]/ { f = 0 }
        f && /^  [A-Za-z0-9_-]+:/ { print }
        f && /^    name:/ { print }'
}

# The two readers find a numbered name: without this, a reader that finds
# nothing would pass every file.
# Green at RED (guard): both cases test this file's own readers.
printf '.PHONY: a \\\n\tphony-0001\nplain:\n\techo x-0002\nrule-0003: plain\nV := d-0004\n' > "$SANDBOX/mk"
printf 'on: push\njobs:\n  job-0005:\n    name: shown-0006\n    steps:\n      - run: x-0007\n' > "$SANDBOX/wf"
got=$(target_names "$SANDBOX/mk" | grep -E -- "$FEATURE_NAME" | tr '\n' ' ')
[ "$got" = "phony-0001 rule-0003 " ] && got=""
verdict "self-test: numbered target names are found, and only those" "${got:+got [$got]}"
got=$(job_names "$SANDBOX/wf" | grep -Ec -- "$FEATURE_NAME")
[ "$got" = 2 ] && got=""
verdict "self-test: numbered job names are found, and only those" "${got:+found $got, want 2}"

bad=$(target_names "$ROOT/Makefile" | grep -E -- "$FEATURE_NAME" | sort -u | tr '\n' ' ')
verdict "no make target carries a feature number" "${bad:+numbered: $bad}"
bad=""
for workflow in "$ROOT"/.github/workflows/*.yml; do
    bad="$bad$(job_names "$workflow" | grep -E -- "$FEATURE_NAME" | tr -s ' \n' ' ')"
done
verdict "no CI job carries a feature number" "${bad:+numbered:$bad}"

# --- browser tests ------------------------------------------------------------------
E2E_UI='scripts/tests/docker/e2e-ui\.sh +mcr\.microsoft\.com/playwright:[^ ]+'
has "e2e-ui runs every browser spec in the Playwright image" "$E2E_UI +e2e/ *\$" "$(dry e2e-ui)"
has "e2e-ui-update remakes the snapshots of every spec, in the image" \
    "$E2E_UI +--update-snapshots=all +e2e/ *\$" "$(dry e2e-ui-update)"

plan=$(dry e2e)
has "make e2e runs the browser specs through e2e-ui" "$E2E_UI +e2e/ *\$" "$plan"
detail=""
! printf '%s\n' "$plan" | grep -q 'npx playwright' || detail="it still runs npx playwright on the host"
verdict "make e2e runs no browser on the host" "$detail"

job=$(job_block "$CI" e2e-ui)
has "the CI job e2e-ui runs make e2e-ui" 'run: make e2e-ui *$' "$job"
detail=""
for want in 'uses: actions/upload-artifact@' 'if:.*failure\(\)' 'path:.*frontend/test-results-docker'; do
    printf '%s\n' "$job" | grep -Eq -- "$want" || detail="$detail [$want]"
done
verdict "the CI job e2e-ui keeps its test results on failure" "${detail:+missing:$detail}"

# --- coverage gate ------------------------------------------------------------------
# entries — the paths of the gate list, comments and blank lines dropped.
entries() { sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d' "$GATE_LIST" 2>/dev/null; }

has "the CI job coverage-gate runs make coverage-gate" 'run: make coverage-gate *$' \
    "$(job_block "$CI" coverage-gate)"

# What the former cbom coverage target held to 100%, moved unchanged.
detail=""
while read -r path; do
    entries | grep -qxF -- "$path" || detail="$detail $path"
done <<'LIST'
agents/cbom/cbom_agent/*
agents/shared/shared/offline/*
agents/shared/shared/sbom/*
agents/shared/shared/crypto/*
agents/shared/shared/tools/codeowners.py
agents/shared/shared/text_safety.py
agents/shared/shared/transport/__init__.py
backend/pkg/cbomcsv/*
backend/pkg/findingid/*
backend/pkg/pyruntime/*
backend/pkg/report/*
backend/cmd/vulture/check*.go
backend/pkg/fileutil/atomic.go
cli/check.go
cli/output.go
cli/scan_output.go
LIST
verdict "the gate list holds every file that was gated before" "${detail:+missing:$detail}"

detail=""
[ -n "$(entries)" ] || detail="no path in $GATE_LIST"
bad=$(grep -Ev '^[[:space:]]*(#|$)' "$GATE_LIST" 2>/dev/null | grep -Ev '#[[:space:]]*[^[:space:]]' | tr '\n' ' ')
verdict "every path in the gate list says why it is gated" "$detail${bad:+ no reason: $bad}"

# files_of <entry> — the files a gate-list entry stands for.
files_of() {
    case $1 in
        */\*) find "$ROOT/${1%/\*}" -type f \( -name '*.py' -o -name '*.go' \) ! -path '*/__pycache__/*' 2>/dev/null ;;
        *) find "$ROOT/$(dirname -- "$1")" -maxdepth 1 -type f -name "$(basename -- "$1")" 2>/dev/null ;;
    esac
}

detail=""
[ -n "$(entries)" ] || detail="no path in $GATE_LIST"
bad=$(entries | while read -r entry; do
    [ -n "$(files_of "$entry")" ] || printf '%s ' "$entry"
done)
verdict "every path in the gate list names a file that exists" "$detail${bad:+ no file: $bad}"

plan=$(dry coverage-gate)
has "coverage-gate runs the packages' tests with pytest" 'pytest' "$plan"
detail=""
printf '%s\n' "$plan" | grep -q 'pytest' || detail="no pytest call in: $(printf '%s\n' "$plan" | tail -1)"
bad=$(printf '%s\n' "$plan" | grep -Eo 'tests?[/_][^ ]*[0-9]{4}[^ ]*' | sort -u | tr '\n' ' ')
verdict "coverage-gate picks no test by feature number" "$detail${bad:+ numbered: $bad}"

# The report's --include patterns, one per line.
printf '%s\n' "$plan" | grep -Eo -- "--include[= ]['\"]?[^'\" ]+" \
    | sed -e "s/^--include[= ]['\"]*//" | tr ',' '\n' > "$SANDBOX/include"

# included <file> — an --include pattern matches <file> (as an absolute path or
# relative to the repository root).
included() {
    while read -r pattern; do
        # shellcheck disable=SC2254 # the pattern must act as a glob
        case $1 in $pattern) return 0 ;; esac
        # shellcheck disable=SC2254
        case ${1#"$ROOT"/} in $pattern) return 0 ;; esac
    done < "$SANDBOX/include"
    return 1
}

detail=""
[ -s "$SANDBOX/include" ] || detail="make -n coverage-gate prints no --include"
bad=$(entries | grep '^agents/' | while read -r entry; do
    files_of "$entry" | while read -r file; do
        included "$file" || printf '%s ' "${file#"$ROOT"/}"
    done
done)
verdict "the coverage report includes every Python file in the gate list" "$detail${bad:+ left out: $bad}"

# --- install matrix -----------------------------------------------------------------
# The target runs for real in a small copy whose release build and matrix only
# record how they were called.
REPO="$SANDBOX/repo"
mkdir -p "$REPO/scripts/tests/docker"
cp "$ROOT/Makefile" "$REPO/Makefile"
cat > "$REPO/scripts/build-release.sh" <<'SH'
#!/bin/sh
mkdir -p dist
echo "build: bundle=${VULTURE_BUNDLE_PBS:-} version=$1"
: > "dist/vulture-$1-linux-amd64.tar.gz"
SH
cat > "$REPO/scripts/tests/docker/check-matrix.sh" <<'SH'
#!/bin/sh
echo "matrix: types=[${TYPES:-}] args=$*"
exit "${MATRIX_EXIT:-0}"
SH
chmod +x "$REPO/scripts/build-release.sh" "$REPO/scripts/tests/docker/check-matrix.sh"
out=$(make -s -C "$REPO" install-matrix 2>&1)
has "install-matrix builds a release that bundles Python" '^build: bundle=1 version=v' "$out"
has "install-matrix gives the matrix that tarball and, by default, no type" \
    '^matrix: types=\[\] args=[^ ]*vulture-v[^ ]*-linux-amd64\.tar\.gz$' "$out"
has "install-matrix TYPES=a,b narrows the matrix" '^matrix: types=\[cwe,cbom\]' \
    "$(make -s -C "$REPO" install-matrix TYPES=cwe,cbom 2>&1)"
out=$(MATRIX_EXIT=1 make -s -C "$REPO" install-matrix 2>&1) && rc=0 || rc=$?
detail=""
[ "$rc" -ne 0 ] || detail="exit 0, want a failure;"
printf '%s\n' "$out" | grep -q '^matrix:' || detail="$detail the matrix did not run"
verdict "a failing matrix fails install-matrix" "$detail"

detail=""
[ -x "$DOCKER_DIR/check-matrix.sh" ] || detail="check-matrix.sh is missing or not executable;"
[ ! -e "$DOCKER_DIR/cbom-check-matrix.sh" ] || detail="$detail cbom-check-matrix.sh is still there;"
types=$(find "$ROOT/agents" -maxdepth 2 -type d -name '*_agent' | sed -e 's|.*/||' -e 's/_agent$//' | sort | tr '\n' '|')
[ -n "$types" ] || detail="$detail no agent type found;"
bad=$(noncomment "$DOCKER_DIR/check-matrix.sh" 2>/dev/null \
    | grep -E -- "--types[= ]+[\"']?(${types%|})([^a-z0-9_]|\$)" | tr '\n' '|')
verdict "the matrix script names no engine type of its own" "$detail${bad:+ literal type: $bad}"

# --- these tests run ------------------------------------------------------------------
plan=$(dry test)
has "make test runs this test" 'scripts/tests/test_make_targets\.sh' "$plan"
has "make test runs the matrix type tests" 'scripts/tests/test_check_matrix_types\.sh' "$plan"
detail=""
for script in test_make_targets.sh test_check_matrix_types.sh test_coverage_gate.sh; do
    noncomment "$CI" | grep -qF "scripts/tests/$script" || detail="$detail $script"
done
verdict "CI runs the three shell tests" "${detail:+not run:$detail}"

finish
