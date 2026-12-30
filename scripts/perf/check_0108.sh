#!/usr/bin/env bash
#
# scripts/perf/check_0108.sh — the performance gates of `vulture check`
# (feature 0108). Not part of `make test`: a full run takes about 40 minutes
# and its times only mean something on a quiet machine.
#
# Usage:
#   scripts/perf/check_0108.sh [--s0 COMMIT] [--large-commit COMMIT]
#                              [--gates G1,G3b,...] <vulture-repo> <large-repo>
#
#   <vulture-repo>   the checkout whose code is measured; G1, G4, G5 and G6
#                    also scan it, in place
#   <large-repo>     a repository of about 13,500 scanned files (G3)
#   --s0             the commit G1 and G5 compare with, and the commit of the
#                    vulture clone that G3 and G3b scan
#   --large-commit   the commit of the large clone that G3 scans
#
# Prints one line per measurement, `G<n> <value> <limit> PASS|FAIL <detail>`,
# and exits 1 when any line is a FAIL. A `G<n> <value> - INFO <detail>` line is
# a record only: it never passes or fails. A gate that cannot run (no commit
# given, no large repository, an engine that does not exist yet) is a FAIL
# with its reason, never a PASS.
#
#   G1   check --types cwe against the same skills at --s0: time ratio, memory;
#        INFO: the same check against the skills at HEAD (the wrapper's cost)
#   G1b  the same check on 1,500 files of 500 KB: memory (about 15 minutes)
#   G2   the import time of the cwe and xss skill packages
#   G3   check --types cwe --changed with 3 staged files, in both clones
#   G3b  check --types cbom --changed with nothing staged
#   G4   check --types cwe gives the rows of a server audit
#   G5   check --types cbom against --s0: time ratio
#   G6   cbom's time beside cwe against its time alone
#   G7   rendering 10,000 findings in every format against preparing them once
#
# The measured repositories are never edited or staged: G3 works in local
# clones. Everything is written under ~/.cache/vtmp and removed at the end;
# the one trace in <vulture-repo> is a git worktree, removed at the end too.
# Needs bash, git, go, jq and Linux /proc (tree_rss.py samples the process tree).

# shellcheck disable=SC2317  # the gates are called by name: "gate_$g"

set -uo pipefail

# The limits. A run never moves one; only a recorded re-base does. G3b's is the
# start-up time measured before feature 0108 (0.24 s) plus 0.1 s. G1 and G1b
# measure the whole process tree since feature 0114 (the skills run in up to 8
# worker processes, each with AST helpers), so their memory limits were
# re-based on 2026-12-22 (24 CPUs, 125 GB RAM, 8 workers): G1 peaked at 1105 MB
# (check 10.77 s), G1b at 2752 MB (302.76 s); each limit is that plus about 25 %.
# The others were set by design.
G1_RATIO=1.05 G1_RSS_MB=1400
G1B_RSS_MB=3500
G2_CWE_S=0.25 G2_XSS_S=0.1
G3_VULTURE_S=1.2 G3_LARGE_S=2.2
G3B_S=0.34
G5_LOW=0.90 G5_HIGH=1.10
G6_FACTOR=1.1 G6_MARGIN_S=0.1
G7_RATIO=1.6

ALL_GATES="G2 G3b G3 G5 G6 G7 G1 G4 G1b" # quick ones first

# A fresh interpreter times one import and names the heavy modules it loaded.
IMPORT_TIMER='
import sys, time
sys.path[:0] = sys.argv[2:]
start = time.perf_counter()
__import__(sys.argv[1])
took = time.perf_counter() - start
heavy = [m for m in ("agents", "openai", "mcp", "starlette", "fastapi", "litellm") if m in sys.modules]
print(f"{took:.3f}", ",".join(heavy) or "none")
'
CHECK_MAIN='
import sys
sys.path[:0] = sys.argv[1:4]
from shared.offline.check import main
raise SystemExit(main(sys.argv[4:]))
'

FAILED=0
S0='' LARGE_COMMIT='' GATES=$ALL_GATES
WORK='' REPO='' LARGE='' PY='' VULTURE=''

die() { echo "check_0108: $*" >&2; exit 2; }

# --- results ----------------------------------------------------------------

# report GATE VALUE LIMIT PASS|FAIL DETAIL
report() {
    printf '%s %s %s %s %s\n' "$@"
    [ "$4" = PASS ] || FAILED=1
}

cannot_run() { report "$1" - - FAIL "$2"; }

# record GATE VALUE DETAIL — a line for the record: never a PASS or a FAIL.
record() { printf '%s %s - INFO %s\n' "$@"; }

calc() { awk "BEGIN { printf \"%.3f\", $1 }"; }

# verdict EXPRESSION — an awk comparison, decimals allowed.
verdict() { awk "BEGIN { print ($1) ? \"PASS\" : \"FAIL\" }"; }

# median FILE — of the first column.
median() { sort -n "$1" | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

# --- running things ---------------------------------------------------------

# timed OUT COMMAND... — append "seconds peak-KB" to OUT. The peak is that of the
# whole process tree (tree_rss.py: the command, its skill workers and their AST
# helpers, summed), not of the largest single process. Any non-zero exit is
# returned, and so is a run that printed nothing: it measured nothing.
timed() { run_timed 0 "$@"; }

# timed_check OUT COMMAND... — the same for a `check` run, which exits 1 when it
# blocks: a finished run. Only a check may exit 1 (a baseline whose skill
# crashed exits 1 too, and measured nothing).
timed_check() { run_timed 1 "$@"; }

# run_timed MAX_OK OUT COMMAND...
run_timed() {
    local ok=$1 out=$2 code=0
    shift 2
    "$PY" -I "$REPO/scripts/perf/tree_rss.py" "$WORK/time" -- "$@" >"$WORK/stdout" 2>"$WORK/stderr" || code=$?
    if [ "$code" -gt "$ok" ]; then
        echo "exit $code from: $*" >>"$WORK/stderr"
        return "$code"
    fi
    [ -s "$WORK/stdout" ] || { echo "no output from: $*" >>"$WORK/stderr"; return 1; }
    tail -n 1 "$WORK/time" >>"$out"
}

# repeat N COMMAND... — stops at the first failure.
repeat() {
    local n=$1
    shift
    while [ "$n" -gt 0 ]; do
        "$@" || return
        n=$((n - 1))
    done
}

why() { grep -v '^$' "$WORK/stderr" | tail -n 2 | paste -sd ' '; }

# peak_mb FILE — the highest second column of a `timed` file.
peak_mb() { awk '$2 > max { max = $2 } END { printf "%.0f", max / 1024 }' "$1"; }

# cbom_check OUT CHECKOUT — the Python entry alone, with that checkout's agents.
cbom_check() {
    local agents=$2/agents
    timed_check "$1" "$PY" -I -c "$CHECK_MAIN" "$agents/shared" "$agents/cwe" "$agents/cbom" \
        --types cbom --root "$REPO"
}

helper() { "$PY" -I "$REPO/scripts/perf/check_0108_helper.py" "$@" 2>"$WORK/stderr"; }

# --- set-up, each part on first use -----------------------------------------

interpreter() {
    local p
    for p in .venv/bin/python3 .venv/bin/python .venv-dev/bin/python3; do
        [ -x "$REPO/agents/$p" ] && { echo "$REPO/agents/$p"; return; }
    done
    return 1
}

# The client finds its agents by walking up from its own path, so a build in a
# folder that links to the checkout runs that checkout's code without writing
# a binary into it.
build_client() {
    mkdir "$WORK/run"
    ln -s "$REPO/agents" "$REPO/backend" "$WORK/run/"
    (cd "$REPO/cli" && go build -o "$WORK/run/vulture-ci" .) || die "cannot build the client"
    VULTURE=$WORK/run/vulture-ci
}

s0_worktree() {
    [ -d "$WORK/s0" ] && return
    [ -n "$S0" ] || { echo "no --s0 commit given" >"$WORK/stderr"; return 1; }
    git -C "$REPO" worktree add -q --detach "$WORK/s0" "$S0" 2>"$WORK/stderr" || return 1
    "$PY" -m compileall -q "$WORK/s0/agents/shared/shared" "$WORK/s0/agents/cwe/cwe_agent" \
        "$WORK/s0/agents/cbom/cbom_agent"
}

# clone_at NAME REPO COMMIT
clone_at() {
    [ -d "$WORK/$1" ] && return
    [ -n "$3" ] || { echo "no commit given for the $1 clone" >"$WORK/stderr"; return 1; }
    git clone -q --local --no-checkout "$2" "$WORK/$1" 2>"$WORK/stderr" &&
        git -C "$WORK/$1" checkout -q --detach "$3" 2>"$WORK/stderr"
}

cleanup() {
    [ -n "$WORK" ] || return
    [ -d "$WORK/s0" ] && git -C "$REPO" worktree remove --force "$WORK/s0"
    rm -rf "$WORK"
}

# --- the gates --------------------------------------------------------------

# The sides of a comparison alternate, so a change in the machine's load
# falls on both.
g1_round() {
    timed "$WORK/g1.base" "$PY" -I "$WORK/s0/scripts/perf/check_0108_helper.py" baseline --root "$REPO" &&
        timed_check "$WORK/g1.check" "$VULTURE" check --types cwe --root "$REPO" &&
        timed "$WORK/g1.head" "$PY" -I "$REPO/scripts/perf/check_0108_helper.py" baseline --root "$REPO"
}

gate_G1() {
    local base check ratio peak head
    { s0_worktree && repeat 3 g1_round; } || { cannot_run G1 "$(why)"; return; }
    base=$(median "$WORK/g1.base")
    check=$(median "$WORK/g1.check")
    ratio=$(calc "$check / $base")
    peak=$(peak_mb "$WORK/g1.check")
    report G1 "$ratio" "$G1_RATIO" "$(verdict "$ratio <= $G1_RATIO")" "check ${check}s, baseline ${base}s"
    report G1 "${peak}MB" "${G1_RSS_MB}MB" "$(verdict "$peak <= $G1_RSS_MB")" "peak memory"
    head=$(median "$WORK/g1.head")
    record G1 "$(calc "$check / $head")" "check over the skills at HEAD (${head}s): the wrapper's cost"
}

gate_G1b() {
    local peak
    helper large-tree --dir "$WORK/large-tree" >/dev/null || { cannot_run G1b "$(why)"; return; }
    # The tree takes longer than the default time limit of an offline check.
    if VULTURE_AGENT_MAX_AUDIT_SECONDS=0 timed_check "$WORK/g1b" "$VULTURE" check --types cwe --root "$WORK/large-tree"; then
        peak=$(peak_mb "$WORK/g1b")
        report G1b "${peak}MB" "${G1B_RSS_MB}MB" "$(verdict "$peak <= $G1B_RSS_MB")" "$(median "$WORK/g1b")s"
    else
        cannot_run G1b "$(why)"
    fi
    rm -rf "$WORK/large-tree"
}

gate_G2() {
    import_gate cwe "$G2_CWE_S"
    import_gate xss "$G2_XSS_S"
}

import_once() {
    "$PY" -I -c "$IMPORT_TIMER" "$1_agent.skills" "$REPO/agents/shared" "$REPO/agents/$1" \
        >>"$WORK/g2.$1" 2>"$WORK/stderr"
}

import_gate() {
    local agent=$1 limit=$2 out=$WORK/g2.$1 heavy took
    repeat 5 import_once "$agent" || { cannot_run G2 "$agent: $(why)"; return; }
    took=$(median "$out")
    heavy=$(awk 'END { print $2 }' "$out")
    report G2 "$took" "$limit" "$(verdict "$took <= $limit && \"$heavy\" == \"none\"")" \
        "import ${agent}_agent.skills, heavy modules: $heavy"
}

gate_G3() {
    hook_gate vulture "$REPO" "$S0" "$G3_VULTURE_S"
    hook_gate large "$LARGE" "$LARGE_COMMIT" "$G3_LARGE_S"
}

# hook_gate NAME REPO COMMIT LIMIT
hook_gate() {
    local clone=$WORK/$1 took walks ok
    clone_at "$1" "$2" "$3" || { cannot_run G3 "$1: $(why)"; return; }
    mkdir -p "$clone/perf_g3"
    cp "$REPO"/scripts/perf/fixtures/g3/* "$clone/perf_g3/"
    git -C "$clone" add perf_g3
    # `git commit` refreshes the index before it runs a pre-commit hook; so does
    # this, so the time does not depend on which gate touched the clone first.
    git -C "$clone" update-index -q --refresh
    repeat 5 timed_check "$WORK/g3.$1" "$VULTURE" check --types cwe --changed --root "$clone" ||
        { cannot_run G3 "$1: $(why)"; return; }
    walks=$(helper walks --types cwe --changed --root "$clone") || { cannot_run G3 "$1: $(why)"; return; }
    took=$(median "$WORK/g3.$1")
    ok=$(jq -r '.walks.skills == 0 and .walks.finalize == 1 and (.wiring_rows | length) > 0' <<<"$walks")
    [ "$ok" = true ] && ok=1 || ok=0
    report G3 "$took" "$4" "$(verdict "$took <= $4 && $ok")" "$1: $(jq -c '[.walks, .wiring_rows]' <<<"$walks")"
}

gate_G3b() {
    local took
    clone_at vulture "$REPO" "$S0" || { cannot_run G3b "$(why)"; return; }
    git -C "$WORK/vulture" reset -q
    repeat 5 timed_check "$WORK/g3b" "$VULTURE" check --types cbom --changed --root "$WORK/vulture" ||
        { cannot_run G3b "$(why)"; return; }
    took=$(median "$WORK/g3b")
    report G3b "$took" "$G3B_S" "$(verdict "$took <= $G3B_S")" "nothing staged"
}

gate_G4() {
    local diff
    diff=$(helper parity --root "$REPO") || { cannot_run G4 "$(why)"; return; }
    report G4 "$(jq -c 'map_values(length)' <<<"$diff")" 0 \
        "$(verdict "$(jq 'map(length) | add' <<<"$diff") == 0")" "rows only one side has"
}

g5_round() { cbom_check "$WORK/g5.base" "$WORK/s0" && cbom_check "$WORK/g5.check" "$REPO"; }

gate_G5() {
    local base check ratio
    { s0_worktree && repeat 3 g5_round; } || { cannot_run G5 "$(why)"; return; }
    base=$(median "$WORK/g5.base")
    check=$(median "$WORK/g5.check")
    ratio=$(calc "$check / $base")
    report G5 "$ratio" "$G5_LOW-$G5_HIGH" "$(verdict "$ratio >= $G5_LOW && $ratio <= $G5_HIGH")" \
        "cbom ${check}s, baseline ${base}s, peak $(peak_mb "$WORK/g5.check")MB"
}

# cbom_seconds TYPES OUT — fails when the answer holds no cbom time (a missing
# time is not 0 seconds).
cbom_seconds() {
    helper engine-times --types "$1" --root "$REPO" >"$WORK/engines" || return
    jq -e '.engine_s.cbom | numbers' "$WORK/engines" >>"$2" ||
        { echo "engine-times for $1 gave no cbom time: $(jq -c . "$WORK/engines")" >>"$WORK/stderr"; return 1; }
}

g6_round() { cbom_seconds cwe,cbom "$WORK/g6.beside" && cbom_seconds cbom "$WORK/g6.alone"; }

gate_G6() {
    local alone beside limit
    repeat 3 g6_round || { cannot_run G6 "$(why)"; return; }
    beside=$(median "$WORK/g6.beside")
    alone=$(median "$WORK/g6.alone")
    limit=$(calc "$G6_FACTOR * $alone + $G6_MARGIN_S")
    report G6 "$beside" "$limit" "$(verdict "$beside <= $limit")" "cbom beside cwe; alone ${alone}s"
}

bench_median() {
    awk -v name="^Benchmark$1" '$1 ~ name { print $3 }' "$WORK/bench" >"$WORK/bench.$1"
    median "$WORK/bench.$1"
}

gate_G7() {
    local prepare render ratio
    (cd "$REPO/backend" && go test -run '^$' -bench 'Prepare10k|Render10k' -benchmem -count 5 ./pkg/report) \
        >"$WORK/bench" 2>"$WORK/stderr" || { cannot_run G7 "$(tail -n 1 "$WORK/bench")"; return; }
    prepare=$(bench_median Prepare10k)
    render=$(bench_median Render10k)
    if [ -z "$prepare" ] || [ -z "$render" ]; then
        cannot_run G7 "no 10k benchmark in backend/pkg/report"
        return
    fi
    ratio=$(calc "$render / $prepare")
    report G7 "$ratio" "$G7_RATIO" "$(verdict "$ratio <= $G7_RATIO")" "render ${render}ns, prepare ${prepare}ns"
}

# --- main -------------------------------------------------------------------

parse() {
    while [ $# -gt 2 ]; do
        case $1 in
            --s0) S0=$2 ;;
            --large-commit) LARGE_COMMIT=$2 ;;
            --gates) GATES=${2//,/ } ;;
            *) die "unknown option $1" ;;
        esac
        shift 2
    done
    [ $# -eq 2 ] || die "usage: check_0108.sh [--s0 COMMIT] [--large-commit COMMIT] [--gates LIST] <vulture-repo> <large-repo>"
    REPO=$(cd "$1" 2>/dev/null && pwd -P) || die "$1 is not a directory"
    LARGE=$2
}

check_gates() {
    local g
    for g in $GATES; do
        [[ " $ALL_GATES " == *" $g "* ]] || die "unknown gate $g (of: $ALL_GATES)"
    done
}

# A run that names no gate measured nothing: a FAIL, never a silent pass.
some_gate() {
    [ -n "${GATES// /}" ] && return
    report gates - - FAIL "no gate to run (of: $ALL_GATES)"
    exit 1
}

main() {
    local tool g
    parse "$@"
    check_gates
    some_gate
    for tool in git go jq; do
        command -v "$tool" >/dev/null || die "$tool is missing"
    done
    PY=$(interpreter) || die "$REPO has no agents/.venv or agents/.venv-dev (run \`make build-agents-dev\`)"
    mkdir -p "$HOME/.cache/vtmp"
    WORK=$(mktemp -d "$HOME/.cache/vtmp/check0108.XXXXXX")
    trap cleanup EXIT
    build_client
    for g in $GATES; do
        "gate_$g"
    done
    exit "$FAILED"
}

main "$@"
