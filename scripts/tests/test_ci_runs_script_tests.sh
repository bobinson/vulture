#!/usr/bin/env sh
#
# CI runs every shell test that `make test-scripts` runs. The workflow lists
# the scripts one step each, so a script added to the Make target but not to
# ci.yml ran on a laptop and never in CI (scripts/tests/test_check_0108_perf.sh
# did). This test reads both files, so the two lists cannot drift apart again.
#
# It also checks the job that runs the perf gate test has what that test needs:
# Go (it builds a client) and GNU time (/usr/bin/time, which the runner image
# does not always ship).
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

ROOT=$(repo_root "$0")
MAKEFILE="$ROOT/Makefile"
CI="$ROOT/.github/workflows/ci.yml"
require_file_or_bail Makefile "$MAKEFILE"
require_file_or_bail ci.yml "$CI"

# The scripts the test-scripts recipe runs: its tab-indented lines.
scripts=$(awk '/^test-scripts:/ { f = 1; next } f && !/^\t/ { f = 0 } f' "$MAKEFILE" \
    | grep -o 'scripts/tests/[A-Za-z0-9_]*\.sh' | sort -u)
detail=""
[ -n "$scripts" ] || detail="the test-scripts recipe names no script;"
verdict "make test-scripts names its scripts" "$detail"

ci_text=$(noncomment "$CI")
missing=""
for script in $scripts; do
    printf '%s\n' "$ci_text" | grep -qF "$script" || missing="$missing $script"
done
verdict "CI runs every script of make test-scripts" "${missing:+not run in ci.yml:$missing}"

# job_of <file> <text> — the name of the first job whose body holds <text>.
job_of() {
    noncomment "$1" | awk -v t="$2" '
        /^jobs:/ { f = 1; next }
        f && /^[^[:space:]]/ { f = 0 }
        f && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { c = $1; sub(/:$/, "", c); next }
        f && index($0, t) { print c; exit }'
}

job=$(job_of "$CI" scripts/tests/test_check_0108_perf.sh)
detail=""
if [ -z "$job" ]; then
    detail="no job runs it"
else
    body=$(job_block "$CI" "$job")
    printf '%s\n' "$body" | grep -q 'actions/setup-go@' || detail="job $job does not set up Go;"
    printf '%s\n' "$body" | grep -Eq 'apt-get install[^#]* time( |$)' \
        || detail="$detail job $job does not install GNU time"
fi
verdict "the perf gate test's CI job has Go and GNU time" "$detail"

finish
