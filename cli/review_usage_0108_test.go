package main

// Feature 0108 final review (chaos-6, completeness-15, correctness-3): a
// usage error the engine finds (a bad --baseline file, --baseline with
// --write-baseline, --write-baseline in a change-set run, an unknown --base
// ref) is exit 2 with nothing on stdout, after the engine printed its own
// "vulture check: error: ..." line. Go adds no second line saying the engine
// failed. Any other answer without a report still says the engine failed.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// usageLine0108 is what the engine prints for a usage error it finds.
const usageLine0108 = "vulture check: error: --write-baseline needs a full run (no file names, --changed or --base)"

func TestEngineUsageErrorAddsNoEngineFailedLine_0108(t *testing.T) {
	typ := firstOffline0108(t)
	h := &chk0110Harness{child: chk0110Child{stdout: nil, code: exitError}}
	if got := h.run("--types", typ); got != exitError {
		t.Fatalf("exit = %d, want 2", got)
	}
	if got := h.stderr.String(); got != "" {
		t.Fatalf("stderr = %q, want nothing from Go after the engine's own usage error", got)
	}
}

// Every other answer without a report still names the failed engine.
func TestNoReportStillSaysEngineFailed_0108(t *testing.T) {
	typ := firstOffline0108(t)
	for name, child := range map[string]chk0110Child{
		"exit 2 with text on stdout": {stdout: []byte("Traceback"), code: exitError},
		"exit 1 with nothing":        {stdout: nil, code: exitBlocked},
		"exit 0 with nothing":        {stdout: nil, code: exitPass},
		"exit 2 with blank stdout":   {stdout: []byte("\n"), code: exitError},
	} {
		t.Run(name, func(t *testing.T) {
			h := &chk0110Harness{child: child}
			if got := h.run("--types", typ); got != exitError {
				t.Fatalf("exit = %d, want 2", got)
			}
			if !strings.Contains(h.stderr.String(), "vulture check: engine failed (exit ") {
				t.Fatalf("stderr = %q, want the engine-failed line", h.stderr.String())
			}
		})
	}
}

// Through main(): the engine's usage line is the only line on stderr.
func TestE2E_0108EngineUsageErrorOneLineThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin := e2e0108Checkout(t, "echo '"+usageLine0108+"' >&2\nexit 2\n")
	out := filepath.Join(t.TempDir(), "out.json")
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, "--changed", "--write-baseline", out)
	if r.code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
	}
	if got := strings.TrimRight(r.stderr, "\n"); got != usageLine0108 {
		t.Fatalf("stderr = %q, want only the engine's usage line %q", r.stderr, usageLine0108)
	}
	if r.stdout != "" {
		t.Fatalf("stdout = %q, want nothing", r.stdout)
	}
}
