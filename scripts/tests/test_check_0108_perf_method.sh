#!/usr/bin/env sh
#
# How scripts/perf/check_0108.sh measures, on a fake checkout (the fail-closed
# cases are in test_check_0108_perf.sh):
#
#   G3 refreshes the index   after it stages the fixture files, each clone's
#                            index is refreshed before the check is timed, as
#                            `git commit` does before a pre-commit hook. Without
#                            it the time depended on which gate ran first.
#   G1 records the wrapper   besides the gate against --s0, G1 prints one
#                            record-only INFO line: the check time over the
#                            same skills at HEAD, so a slowdown of the wrapper
#                            that a faster skill set hides still shows.
#
# A `git` shim on PATH and the fake client write each call to one log, so the
# order of the calls can be read. Needs bash, go, jq, git and GNU time, as the
# script itself does.
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

ROOT=$(repo_root "$0")
SCRIPT="$ROOT/scripts/perf/check_0108.sh"
require_file_or_bail check_0108.sh "$SCRIPT"
for tool in bash go jq git /usr/bin/time; do
    command -v "$tool" >/dev/null 2>&1 || { fail "tools" "$tool is missing"; finish; }
done
make_sandbox
GOCACHE=$(go env GOCACHE)
export GOCACHE
REAL_GIT=$(command -v git)

FAKE="$SANDBOX/repo"
LOG="$SANDBOX/calls.log"
mkdir -p "$FAKE/agents/.venv/bin" "$FAKE/scripts/perf/fixtures/g3" "$FAKE/cli" \
    "$SANDBOX/home" "$SANDBOX/shim"

# The interpreter stub answers the helper's subcommands as a working run would.
# A baseline takes a little time, so the ratios divide by more than zero.
cat > "$FAKE/agents/.venv/bin/python3" <<'EOF'
#!/bin/sh
for arg; do
    case $arg in
        compileall) exit 0 ;;
        baseline) sleep 0.1; echo '{"rows": 1}'; exit 0 ;;
        walks) echo '{"walks": {"skills": 0, "finalize": 1}, "wiring_rows": [1]}'; exit 0 ;;
    esac
done
echo '{}'
EOF
chmod +x "$FAKE/agents/.venv/bin/python3"
echo '# stub' > "$FAKE/scripts/perf/check_0108_helper.py"
echo 'x = 1' > "$FAKE/scripts/perf/fixtures/g3/a.py"
printf 'module fakecli\n\ngo 1.22\n' > "$FAKE/cli/go.mod"
cat > "$FAKE/cli/main.go" <<'EOF'
package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if f, err := os.OpenFile(os.Getenv("PERF_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, "client "+strings.Join(os.Args[1:], " "))
		f.Close()
	}
	time.Sleep(100 * time.Millisecond)
	fmt.Println("{}")
}
EOF
cat > "$SANDBOX/shim/git" <<EOF
#!/bin/sh
printf 'git %s\n' "\$*" >> "\$PERF_LOG"
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$SANDBOX/shim/git"
git -C "$FAKE" init -q -b main
git -C "$FAKE" add -A
git -C "$FAKE" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    commit -q -m fake
S0=$(git -C "$FAKE" rev-parse HEAD)

# run_gates GATES — the script on the fake checkout (also the large repository);
# output in $OUT, code in $CODE, the call log in $LOG.
OUT="$SANDBOX/out.txt"
run_gates() {
    CODE=0
    : > "$LOG"
    PATH="$SANDBOX/shim:$PATH" PERF_LOG="$LOG" HOME="$SANDBOX/home" bash "$SCRIPT" \
        --s0 "$S0" --large-commit "$S0" --gates "$1" "$FAKE" "$FAKE" >"$OUT" 2>&1 || CODE=$?
}

# refreshed_before_check CLONE — the index of CLONE is refreshed after the
# fixture is staged and before the first check of it.
refreshed_before_check() {
    awk -v c="$1" '
        $0 ~ "^git -C [^ ]*/" c " add perf_g3$" { added = 1 }
        added && $0 ~ "^git -C [^ ]*/" c " update-index -q --refresh$" { fresh = 1 }
        $0 ~ "^client check --types cwe --changed --root [^ ]*/" c "$" { print (fresh ? "yes" : "no"); exit }
    ' "$LOG"
}

run_gates G3
for clone in vulture large; do
    got=$(refreshed_before_check "$clone")
    if [ "$got" = yes ]; then
        pass "G3 refreshes the $clone clone's index before it times the check"
    else
        fail "G3 refreshes the $clone clone's index before it times the check" \
            "got '${got:-no check}'; output: $(tr '\n' ' ' <"$OUT")"
    fi
done

run_gates G1
if grep -Eq '^G1 [0-9.]+ - INFO .*HEAD' "$OUT" && grep -Eq '^G1 .* (PASS|FAIL) ' "$OUT"; then
    pass "G1 prints a record-only line against the skills at HEAD"
else
    fail "G1 prints a record-only line against the skills at HEAD" \
        "exit $CODE, output: $(tr '\n' ' ' <"$OUT")"
fi
if grep -Eq '^G1 .*FAIL' "$OUT"; then
    want=1
else
    want=0
fi
if [ "$CODE" -eq "$want" ]; then
    pass "the INFO line never changes the exit code"
else
    fail "the INFO line never changes the exit code" "exit $CODE, want $want"
fi

finish
