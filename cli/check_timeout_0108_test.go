package main

// Feature 0108 S6 RED tests (design §5.7, P25, audit #5): the offline child
// runs under the existing VULTURE_AGENT_MAX_AUDIT_SECONDS, read as the agents
// read it (_safe_int_env). Past the limit runChild sends SIGTERM, kills after
// childGrace, and returns "timed out after <N>s (VULTURE_AGENT_MAX_AUDIT_SECONDS; …)"
// whatever exit code the child gave.
//
// Every case that starts a child sets childGrace to 200 ms first (set0108
// restores it) and waits at most limit + grace + 2 s, so a RED run fails
// instead of hanging.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/pkg/pyruntime"
)

const (
	limitVar0108   = "VULTURE_AGENT_MAX_AUDIT_SECONDS"
	testGrace0108  = 200 * time.Millisecond
	waitSlack0108  = 2 * time.Second
	shortLimit0108 = time.Second
	// timeoutLine0108 starts the stderr line of a check stopped at a 1 s limit.
	timeoutLine0108 = engineFailed0108 + "timed out after 1s (" + limitVar0108
)

// shortGrace0108 sets childGrace to 200 ms for the test.
func shortGrace0108(t *testing.T) {
	t.Helper()
	set0108(t, &childGrace, testGrace0108)
}

// The default grace: no child is started.
func TestChildGraceDefault_0108(t *testing.T) {
	if childGrace != 5*time.Second {
		t.Fatalf("childGrace = %s, want 5s", childGrace)
	}
}

// childLimit follows _safe_int_env: unset, blank or not an integer -> 900 s;
// spaces trimmed; 0 or less -> no limit. The zero and negative subtests pass
// at RED because the stub answers "no limit" (green at RED, guard).
func TestChildLimitReadsTheVariable_0108(t *testing.T) {
	cases := []struct {
		name, value string
		unset       bool
		want        time.Duration
		limited     bool
	}{
		{name: "unset", unset: true, want: 900 * time.Second, limited: true},
		{name: "empty", value: "", want: 900 * time.Second, limited: true},
		{name: "spaces", value: "   ", want: 900 * time.Second, limited: true},
		{name: "not a number", value: "abc", want: 900 * time.Second, limited: true},
		{name: "a fraction", value: "1.5", want: 900 * time.Second, limited: true},
		{name: "spaces around", value: " 30 ", want: 30 * time.Second, limited: true},
		{name: "plain", value: "45", want: 45 * time.Second, limited: true},
		{name: "zero", value: "0", limited: false},
		{name: "negative", value: "-5", limited: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(limitVar0108, tc.value)
			if tc.unset {
				if err := os.Unsetenv(limitVar0108); err != nil {
					t.Fatal(err)
				}
			}
			got, limited := childLimit()
			if limited != tc.limited || (limited && got != tc.want) {
				t.Fatalf("childLimit() = %s, %v; want %s, %v", got, limited, tc.want, tc.limited)
			}
		})
	}
}

// The message counts whole seconds and names the variable.
func TestTimeoutErrWholeSeconds_0108(t *testing.T) {
	for _, tc := range []struct {
		limit time.Duration
		want  string
		never string
	}{
		{900 * time.Second, "timed out after 900s", "15m0s"},
		{time.Second, "timed out after 1s", "1.0s"},
		{3600 * time.Second, "timed out after 3600s", "1h0m0s"},
	} {
		err := timeoutErr(tc.limit)
		if err == nil {
			t.Fatalf("timeoutErr(%s) = nil", tc.limit)
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.want) || strings.Contains(msg, tc.never) || !strings.Contains(msg, limitVar0108) {
			t.Errorf("timeoutErr(%s) = %q, want %q and the variable, never %q", tc.limit, msg, tc.want, tc.never)
		}
		if !strings.Contains(msg, "0 for no limit") {
			t.Errorf("timeoutErr(%s) = %q does not say how to turn the limit off", tc.limit, msg)
		}
	}
}

// childResult0108 is what runChild returned.
type childResult0108 struct {
	out     []byte
	code    int
	err     error
	elapsed time.Duration
}

// runChild0108 runs runChild under the given limit value and fails the test
// when it has not returned after limit + grace + 2 s.
func runChild0108(t *testing.T, limit, script string) childResult0108 {
	t.Helper()
	shortGrace0108(t)
	t.Setenv(limitVar0108, limit)
	var r childResult0108
	r.elapsed = within0108(t, shortLimit0108+testGrace0108+waitSlack0108, func() {
		r.out, r.code, r.err = runChild([]string{"/bin/sh", "-c", script})
	})
	return r
}

// assertTimedOut0108 checks a stop at a 1 s limit: the timeout error, within
// 1 s + grace (plus scheduling slack), not before the limit.
func assertTimedOut0108(t *testing.T, r childResult0108) {
	t.Helper()
	if r.err == nil {
		t.Fatalf("runChild = %q, exit %d, no error; want the timeout error", r.out, r.code)
	}
	if !strings.Contains(r.err.Error(), "timed out after 1s") || !strings.Contains(r.err.Error(), limitVar0108) {
		t.Fatalf("error = %q, want \"timed out after 1s\" naming %s", r.err, limitVar0108)
	}
	if r.elapsed < shortLimit0108-100*time.Millisecond {
		t.Errorf("returned after %s, before the 1s limit", r.elapsed)
	}
	if r.elapsed > shortLimit0108+testGrace0108+time.Second {
		t.Errorf("returned after %s, want within 1s + grace", r.elapsed)
	}
}

// 0 means no limit: a quick child runs as before (green at RED, guard).
func TestRunChildNoLimit_0108(t *testing.T) {
	r := runChild0108(t, "0", "echo hi")
	if r.err != nil || r.code != 0 || string(r.out) != "hi\n" {
		t.Fatalf("runChild = %q, %d, %v; want hi, 0, nil", r.out, r.code, r.err)
	}
}

// A quick child under a limit is not touched: its own exit code, no error.
// The limit is wide, so a busy machine cannot turn this into a timeout. Green
// at RED (guard).
func TestRunChildUnderTheLimit_0108(t *testing.T) {
	r := runChild0108(t, "30", "echo hi; exit 3")
	if r.err != nil || r.code != 3 || string(r.out) != "hi\n" {
		t.Fatalf("runChild = %q, %d, %v; want hi, 3, nil", r.out, r.code, r.err)
	}
}

// A sleeping child is stopped at the limit.
func TestRunChildStopsASleepingChild_0108(t *testing.T) {
	assertTimedOut0108(t, runChild0108(t, "1", "sleep 30"))
}

// A child that ignores SIGTERM and leaves a grandchild holding stdout is
// still stopped: SIGKILL after the grace, and the pipes closed.
func TestRunChildStopsAChildThatIgnoresTERM_0108(t *testing.T) {
	assertTimedOut0108(t, runChild0108(t, "1", "trap '' TERM; sleep 5 & sleep 5"))
}

// A child that exits 1 on SIGTERM is a timeout, never exit code 1: the
// context is checked first.
func TestRunChildTimeoutBeatsTheExitCode_0108(t *testing.T) {
	r := runChild0108(t, "1", "trap 'exit 1' TERM; sleep 30 & wait")
	assertTimedOut0108(t, r)
	var ee *exec.ExitError
	if errors.As(r.err, &ee) {
		t.Fatalf("runChild error = %v is the child's exit, want the timeout", r.err)
	}
}

// sleepRuntime0108 is a runtime whose Python is a script that sleeps.
func sleepRuntime0108(t *testing.T) pyruntime.Runtime {
	t.Helper()
	dir := t.TempDir()
	py := filepath.Join(dir, "python")
	if err := os.WriteFile(py, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return pyruntime.Runtime{Python: py, AgentDirs: []string{dir}}
}

// Through runCheck with the real runChild: exit 2, the engine-failed line
// with the timeout, and no --output file written (F24).
func TestRunCheckTimeoutExits2WithoutOutput_0108(t *testing.T) {
	typ := firstOffline0108(t)
	shortGrace0108(t)
	t.Setenv(limitVar0108, "1")
	rt := sleepRuntime0108(t)
	out := filepath.Join(t.TempDir(), "out.json")
	var stdout, stderr bytes.Buffer
	env := checkEnv{
		Stdout: &stdout, Stderr: &stderr, Exe: "/opt/vulture/bin/vulture-ci",
		Resolve: func(string) (pyruntime.Runtime, error) { return rt, nil },
		Run:     runChild,
	}
	code := -1
	within0108(t, shortLimit0108+testGrace0108+waitSlack0108, func() {
		code = runCheck([]string{"--types", typ, "--output", "json=" + out}, env)
	})
	if code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), timeoutLine0108) {
		t.Fatalf("stderr = %q, want %q", stderr.String(), timeoutLine0108)
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists after a timeout (err %v)", out, err)
	}
}
