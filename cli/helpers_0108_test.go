package main

// Feature 0108 S6: helpers shared by the S6 cli tests (the *_0108_test.go
// files of this package). Every type a test passes to `check` comes from
// agentregistry.OfflineTypes(), never a literal (plan "Global constraints"):
// OfflineTypes() returns nil at RED, so each helper that hands out a type
// fails the test first instead of indexing an empty list, which would panic
// and stop the whole test binary.

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/pkg/agentregistry"
)

// offline0108 returns OfflineTypes(), after t.Fatal when it is empty.
func offline0108(t *testing.T) []string {
	t.Helper()
	types := agentregistry.OfflineTypes()
	if len(types) == 0 {
		t.Fatal("agentregistry.OfflineTypes() is empty: no offline type to run")
	}
	return types
}

// available0108 is "available: <the offline types, joined with ", ">)", the
// end of the --types usage error and of the check --types help line.
func available0108(t *testing.T) string {
	t.Helper()
	return "available: " + strings.Join(offline0108(t), ", ") + ")"
}

// firstOffline0108 is the first offline type.
func firstOffline0108(t *testing.T) string {
	t.Helper()
	return offline0108(t)[0]
}

// checkFlagList0108 is the checkFlags keys except "--", sorted, joined with
// ", ": the list the unknown-flag error gives.
func checkFlagList0108() string {
	var keys []string
	for k := range checkFlags {
		if k != "--" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return strings.Join(keys, ", ")
}

// set0108 sets *p to v for the test and restores the old value after it.
func set0108[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// words0108 joins the words of s with one space, so a help line that wraps
// reads as one line.
func words0108(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// between0108 is the text of s from the first from to the next to after it
// (to the end when to is absent); the test fails when from is absent.
func between0108(t *testing.T, s, from, to string) string {
	t.Helper()
	_, rest, ok := strings.Cut(s, from)
	if !ok {
		t.Fatalf("%q not found in:\n%s", from, s)
	}
	part, _, _ := strings.Cut(rest, to)
	return part
}

// help0108 is the full help text, printed in process.
func help0108(t *testing.T) string {
	t.Helper()
	return captureStdout(t, printUsage)
}

// checkHelp0108 is the "Check Options" section of the help, words joined.
func checkHelp0108(t *testing.T) string {
	t.Helper()
	return words0108(between0108(t, help0108(t), "Check Options", "API Key Management"))
}

// orList0108 joins a list as the scan warning does: ", " and " or " before
// the last item.
func orList0108(list []string) string {
	if len(list) < 2 {
		return strings.Join(list, "")
	}
	return strings.Join(list[:len(list)-1], ", ") + " or " + list[len(list)-1]
}

// within0108 runs fn and fails the test when it has not returned after d,
// so a RED run fails instead of hanging. It returns how long fn took.
func within0108(t *testing.T, d time.Duration, fn func()) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return time.Since(start)
	case <-time.After(d):
		t.Fatalf("still running after %s", d)
	}
	return 0
}

// engineFailed0108 starts the stderr line of an engine error.
const engineFailed0108 = "vulture check: engine failed: "

// engineFailedLine0108 is the one stderr line that starts with
// engineFailed0108; the test fails when there is none or more than one.
// Other stderr lines are not this test's business.
func engineFailedLine0108(t *testing.T, stderr string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, engineFailed0108) {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one %q line in stderr, got %d: %q", engineFailed0108, len(found), stderr)
	}
	return found[0]
}

// passChild0108 is a scripted child that answers a pass report whose one
// engine is agentType.
func passChild0108(t *testing.T, agentType string) chk0110Child {
	t.Helper()
	return chk0110Child{stdout: report0108(t, agentType, "pass", nil), code: 0}
}

// report0108 is a vulture-check/1 report (chk0110Report) whose one engine is
// agentType, with engineErrors on it.
func report0108(t *testing.T, agentType, verdict string, engineErrors []string) []byte {
	t.Helper()
	b := chk0110Report(t, verdict, nil, engineErrors, false)
	return chk0110Patch(t, b, func(rep map[string]any) {
		rep["engines"].([]any)[0].(map[string]any)["type"] = agentType
	})
}

// token0108 is a GitHub-token-shaped value, built at run time so no secret
// scanner reads a literal.
func token0108() string {
	return "gh" + "p_" + strings.Repeat("Ab3d", 9)
}
