#!/usr/bin/env sh
#
# Tests of the performance gate script scripts/perf/check_0108.sh on a fake
# checkout: a gate must never pass when it measured nothing. Fixed here:
#
#   --gates ""            runs no gate: a FAIL line naming the cause, exit non-zero
#                         (it printed nothing and exited 0).
#   G6 with no cbom time  the helper's engine-times answer has no `cbom` entry:
#                         a G6 FAIL line, never PASS (a missing time was read as 0).
#   G1 baseline exit 1    the baseline helper (not `check`) exits 1, as it does
#                         when a skill crashed: a G1 FAIL line and no G1 PASS
#                         (`timed` took exit 1 as a finished run for every command).
#
# The fake checkout: agents/.venv/bin/python3 is a stub that answers the helper's
# subcommands, cli/ is a tiny Go program the script builds as its client, and
# the checkout is a git repository, so --s0 can name its commit. Needs bash, go,
# jq, git and GNU time, as the script itself does.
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

FAKE="$SANDBOX/repo"
mkdir -p "$FAKE/agents/.venv/bin" "$FAKE/scripts/perf" "$FAKE/cli" "$SANDBOX/home"

# The interpreter stub: `-m compileall` succeeds; the helper's subcommands
# answer as a broken run would; `check` (the Python entry) prints a report.
cat > "$FAKE/agents/.venv/bin/python3" <<'EOF'
#!/bin/sh
for arg; do
    case $arg in
        compileall) exit 0 ;;
        engine-times) echo '{"engine_s": {"cwe": 1.5}}'; exit 0 ;;
        baseline) echo '{"rows": 1}'; echo "skill injection failed" >&2; exit 1 ;;
    esac
done
echo '{}'
EOF
chmod +x "$FAKE/agents/.venv/bin/python3"
echo '# stub' > "$FAKE/scripts/perf/check_0108_helper.py"
printf 'module fakecli\n\ngo 1.22\n' > "$FAKE/cli/go.mod"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("{}") }\n' > "$FAKE/cli/main.go"
git -C "$FAKE" init -q -b main
git -C "$FAKE" add -A
git -C "$FAKE" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    commit -q -m fake
S0=$(git -C "$FAKE" rev-parse HEAD)

# run_gates GATES — the script on the fake checkout; output in $OUT, code in $CODE.
OUT="$SANDBOX/out.txt"
run_gates() {
    CODE=0
    HOME="$SANDBOX/home" bash "$SCRIPT" --s0 "$S0" --gates "$1" "$FAKE" "$SANDBOX/no-large" \
        >"$OUT" 2>&1 || CODE=$?
}

run_gates ""
if [ "$CODE" -ne 0 ] && grep -q 'FAIL' "$OUT"; then
    pass "no gate is a FAIL"
else
    fail "no gate is a FAIL" "exit $CODE, output: $(tr '\n' ' ' <"$OUT")"
fi

run_gates G6
if [ "$CODE" -ne 0 ] && grep -Eq '^G6 .*FAIL' "$OUT" && ! grep -Eq '^G6 .*PASS' "$OUT"; then
    pass "G6 without a cbom time is a FAIL"
else
    fail "G6 without a cbom time is a FAIL" "exit $CODE, output: $(tr '\n' ' ' <"$OUT")"
fi

run_gates G1
if [ "$CODE" -ne 0 ] && grep -Eq '^G1 .*FAIL' "$OUT" && ! grep -Eq '^G1 .*PASS' "$OUT"; then
    pass "G1 with a failed baseline is a FAIL"
else
    fail "G1 with a failed baseline is a FAIL" "exit $CODE, output: $(tr '\n' ' ' <"$OUT")"
fi

if git -C "$FAKE" worktree list | grep -q "check0108"; then
    fail "cleanup" "the s0 worktree was left in the fake checkout"
else
    pass "cleanup"
fi

finish
