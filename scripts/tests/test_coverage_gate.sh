#!/usr/bin/env sh
#
# Behaviour tests of `make coverage-gate`: every file named in the gate list is
# measured by the tests of its own package and held to 100%. A listed file that
# no test reaches fails the gate by name; it is never left out of the report.
#
# The gate runs here in a small throwaway repository: this checkout's Makefile
# and scripts/, two Python packages (agents/demo, agents/other) and two Go
# modules (backend, cli). So the gate must take everything from the list and name no package of
# its own. Fixed here:
#   make coverage-gate COVERAGE_GATE_LIST=<file>   (default scripts/coverage-gate.txt)
#   The list holds one path per line, relative to the repository root. `#` starts
#   a comment. `<dir>/*` means every file below <dir>, at any depth.
#     agents/<package>/...   Python: line and branch coverage
#     backend/..., cli/...   Go: statement coverage
#   Every unit and e2e test of a package that owns a listed file runs.
#   Go test files are not gated. A Go file that a pattern matches but that this
#   platform does not build (a build tag) cannot be measured: the gate names it
#   and goes on. The same file listed by its own path fails.
#
# Needs agents/.venv-dev (`make build-agents-dev`) and Go. No network.
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

# A calling make passes its own flags and variables down: drop them.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES MAKELEVEL COVERAGE_FILE GOCOVERDIR COVERAGE_GATE_LIST \
    PYTEST_ADDOPTS

ROOT=$(repo_root "$0")
VENV="$ROOT/agents/.venv-dev"
require_file_or_bail "the agents' dev venv (run make build-agents-dev)" "$VENV/bin/python"
command -v go >/dev/null 2>&1 || { fail "go on PATH" "not found"; finish; }

make_sandbox
REPO="$SANDBOX/repo"
LIST="$SANDBOX/gate-list.txt"
OUT="$SANDBOX/out.txt"

# write <path> — stdin into <path> below the throwaway repository.
write() {
    mkdir -p "$REPO/$(dirname -- "$1")"
    cat > "$REPO/$1"
}

# --- the throwaway repository ---------------------------------------------------
mkdir -p "$REPO/agents"
cp "$ROOT/Makefile" "$REPO/Makefile"
cp -R "$ROOT/scripts" "$REPO/scripts"
# The real venv is used as it is: nothing here may rebuild or relink it.
ln -s "$VENV" "$REPO/agents/.venv-dev"
printf '#!/bin/sh\nexit 0\n' > "$REPO/scripts/locked-venv.sh"
PYTHONPATH="$REPO/agents/demo:$REPO/agents/other"
export PYTHONPATH

write agents/demo/pyproject.toml <<'PY'
[project]
name = "demo"
version = "0"
PY
write agents/demo/demo_agent/__init__.py </dev/null
# Full coverage needs both suites: each takes one side of the branch.
write agents/demo/demo_agent/both.py <<'PY'
def side(left):
    if left:
        return "left"
    return "right"
PY
write agents/demo/tests/unit/test_side.py <<'PY'
from demo_agent.both import side


def test_left():
    assert side(True) == "left"
PY
write agents/demo/tests/e2e/test_side_e2e.py <<'PY'
from demo_agent.both import side


def test_right():
    assert side(False) == "right"
PY
# Every line runs, one branch does not (`flag` is never false).
write agents/demo/demo_agent/halfbranch.py <<'PY'
def mark(flag):
    out = []
    if flag:
        out.append(1)
    return out
PY
write agents/demo/tests/unit/test_mark.py <<'PY'
from demo_agent.halfbranch import mark


def test_mark():
    assert mark(True) == [1]
PY
write agents/demo/demo_agent/orphan.py <<'PY'
VALUE = 1
PY
write agents/demo/demo_agent/tree/__init__.py </dev/null
write agents/demo/demo_agent/tree/deep/__init__.py </dev/null
write agents/demo/demo_agent/tree/deep/lost.py <<'PY'
VALUE = 1
PY

# A second package. Its test file has the name of one in the first package, as
# the real packages have, so one pytest call cannot take both.
write agents/other/pyproject.toml <<'PY'
[project]
name = "other"
version = "0"
PY
write agents/other/other_agent/__init__.py </dev/null
write agents/other/other_agent/deep/__init__.py </dev/null
write agents/other/other_agent/deep/value.py <<'PY'
def value():
    return 1
PY
write agents/other/tests/unit/test_side.py <<'PY'
from other_agent.deep.value import value


def test_value():
    assert value() == 1
PY

write backend/go.mod <<'GO'
module github.com/vulture/backend

go 1.21
GO
write backend/pkg/demo/full.go <<'GO'
package demo

// Full is covered by its test.
func Full() string { return "full" }
GO
write backend/pkg/demo/half.go <<'GO'
package demo

// Half has one return that no test reaches.
func Half(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
GO
# In the package, but in no build: the coverage profile holds no row for it.
write backend/pkg/demo/unbuilt.go <<'GO'
//go:build never_built

package demo

// Unbuilt is never compiled.
func Unbuilt() string { return "unbuilt" }
GO
write backend/pkg/demo/demo_test.go <<'GO'
package demo

import "testing"

func TestDemo(t *testing.T) {
	if Full() != "full" || Half(true) != "on" {
		t.Fatal("wrong value")
	}
}
GO
write backend/pkg/tree/tree.go <<'GO'
package tree

// Top is covered by its test.
func Top() string { return "top" }
GO
write backend/pkg/tree/tree_test.go <<'GO'
package tree

import "testing"

func TestTop(t *testing.T) {
	if Top() != "top" {
		t.Fatal("wrong value")
	}
}
GO
# A package with no test at all, below a listed folder.
write backend/pkg/tree/deep/deep.go <<'GO'
package deep

// Deep has no test.
func Deep() string { return "deep" }
GO
# A covered folder, with a file that no platform builds.
write backend/pkg/whole/whole.go <<'GO'
package whole

// Whole is covered by its test.
func Whole() string { return "whole" }
GO
write backend/pkg/whole/elsewhere.go <<'GO'
//go:build never_built

package whole

// Elsewhere is never compiled.
func Elsewhere() string { return "elsewhere" }
GO
write backend/pkg/whole/whole_test.go <<'GO'
package whole

import "testing"

func TestWhole(t *testing.T) {
	if Whole() != "whole" {
		t.Fatal("wrong value")
	}
}
GO

write cli/go.mod <<'GO'
module github.com/vulture/cli

go 1.21

require github.com/vulture/backend v0.0.0

replace github.com/vulture/backend => ../backend
GO
# main() runs only in a child process, as the real command's tests run it.
write cli/tool.go <<'GO'
package main

import "fmt"

func main() { fmt.Println("tool ran") }
GO
write cli/tool_test.go <<'GO'
package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("TOOL_CHILD") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestToolInAChild(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TOOL_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "tool ran") {
		t.Fatalf("child: %v %s", err, out)
	}
}
GO

# --- helpers --------------------------------------------------------------------

# gate <line>... — write the list, run the gate on it; output in $OUT, exit code
# in $rc. `-s` keeps the recipe text (which names the listed files) out of $OUT.
gate() {
    printf '# a comment line\n\n' > "$LIST"
    for line; do printf '%s   # why it is gated\n' "$line" >> "$LIST"; done
    rc=0
    make -s -C "$REPO" coverage-gate COVERAGE_GATE_LIST="$LIST" > "$OUT" 2>&1 || rc=$?
}

tail_of_out() { tail -5 "$OUT" | tr '\n' '|'; }

# not_passed — why the last gate run did not pass; empty when it did.
not_passed() { [ "$rc" -eq 0 ] || printf 'exit %s, want 0: %s' "$rc" "$(tail_of_out)"; }

# gate_passes <name> <line>...
gate_passes() {
    name=$1
    shift
    gate "$@"
    verdict "$name" "$(not_passed)"
}

# gate_fails_naming <name> <text> <line>... — the gate must fail, and a line that
# does not report 100% must hold <text>.
gate_fails_naming() {
    name=$1 text=$2
    shift 2
    gate "$@"
    detail=""
    [ "$rc" -ne 0 ] || detail="exit 0, want a failure;"
    grep -Ev '100(\.0)?%' "$OUT" | grep -qF -- "$text" \
        || detail="$detail exit $rc, output does not name $text: $(tail_of_out)"
    verdict "$name" "$detail"
}

# --- Python ---------------------------------------------------------------------
gate agents/demo/demo_agent/both.py
detail=$(not_passed)
! grep -q 'never imported' "$OUT" || detail="$detail the module was not measured: $(tail_of_out)"
verdict "a listed module is measured by its package's unit and e2e tests" "$detail"
gate_passes "a covered folder of a second package passes next to a module of the first" \
    agents/demo/demo_agent/both.py 'agents/other/other_agent/*'
gate_fails_naming "a listed Python file that no test imports fails by name" \
    demo_agent/orphan.py agents/demo/demo_agent/both.py agents/demo/demo_agent/orphan.py
gate_fails_naming "a file deep in a listed Python folder that no test imports fails by name" \
    tree/deep/lost.py 'agents/demo/demo_agent/tree/*'
gate_fails_naming "a Python branch that no test takes fails by name" \
    demo_agent/halfbranch.py agents/demo/demo_agent/halfbranch.py

# --- Go -------------------------------------------------------------------------
gate_passes "a covered Go file passes next to an uncovered one that is not listed" \
    backend/pkg/demo/full.go
gate_passes "Go statements that run only in a child process count" cli/tool.go
gate_fails_naming "a Go statement that no test reaches fails by name" \
    pkg/demo/half.go backend/pkg/demo/half.go
gate_fails_naming "a listed Go file with no row in the profile fails by name" \
    pkg/demo/unbuilt.go backend/pkg/demo/full.go backend/pkg/demo/unbuilt.go
gate_fails_naming "a Go package without tests below a listed folder fails by name" \
    pkg/tree/deep/deep.go 'backend/pkg/tree/*'
gate 'backend/pkg/whole/*'
detail=$(not_passed)
grep -qF pkg/whole/elsewhere.go "$OUT" || detail="$detail the file that is not built here is not named"
verdict "a covered Go folder passes, naming the file this platform does not build" "$detail"

# --- the list -------------------------------------------------------------------
gate_passes "one list holds Python and Go lines" \
    agents/demo/demo_agent/both.py backend/pkg/demo/full.go cli/tool.go
gate_fails_naming "a failing Go line is not hidden by a Python line that passes" \
    pkg/demo/half.go agents/demo/demo_agent/both.py backend/pkg/demo/half.go
gate_fails_naming "a failing Python line is not hidden by the lines after it" \
    demo_agent/halfbranch.py agents/demo/demo_agent/halfbranch.py agents/demo/demo_agent/both.py \
    backend/pkg/demo/full.go
gate_fails_naming "a listed path that does not exist fails by name" \
    demo_agent/gone.py agents/demo/demo_agent/both.py agents/demo/demo_agent/gone.py
gate_fails_naming "a list with no path fails, naming the list" "$LIST"

# --- the tests change ------------------------------------------------------------
# Last, because they rewrite tests that the cases above need.
rm "$REPO/agents/demo/tests/e2e/test_side_e2e.py"
gate_fails_naming "Python coverage of an earlier run does not count" \
    demo_agent/both.py agents/demo/demo_agent/both.py
write backend/pkg/demo/demo_test.go <<'GO'
package demo

import "testing"

func TestDemo(t *testing.T) { Half(true) }
GO
gate_fails_naming "Go coverage of an earlier run does not count" \
    pkg/demo/full.go backend/pkg/demo/full.go

# Every line runs, and the test fails.
write agents/demo/tests/unit/test_side.py <<'PY'
from demo_agent.both import side


def test_side():
    assert side(True) == "left"
    assert side(False) == "left"
PY
gate_fails_naming "a failing Python test fails the gate at full coverage" \
    test_side.py agents/demo/demo_agent/both.py
write backend/pkg/demo/demo_test.go <<'GO'
package demo

import "testing"

func TestDemo(t *testing.T) { t.Fatal("wrong value: " + Full()) }
GO
gate_fails_naming "a failing Go test fails the gate at full coverage" \
    TestDemo backend/pkg/demo/full.go

finish
