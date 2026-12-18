package main

// Feature 0108 S6 RED test (audit #22, design §5.1 last bullet, §8 F3): an
// engine error is printed before Prepare, so engineErrors passes it through
// report.CleanText: one stderr line, no control or bidi rune, a secret masked.

import (
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/textutil"
)

func TestCheckEngineErrorPrintedClean_0108(t *testing.T) {
	typ := firstOffline0108(t)
	msg := typ + " skill boom failed: \x1b[2J\x1b[31mred\u202e evil\u2067 first\nsecond line " + token0108()
	h := &chk0110Harness{child: chk0110Child{stdout: report0108(t, typ, "error", []string{msg}), code: 2}}
	if got := h.run("--types", typ); got != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", got, h.stderr.String())
	}
	errText := h.stderr.String()
	line := engineFailedLine0108(t, errText)
	if !strings.HasPrefix(line, engineFailed0108+typ+": ") {
		t.Fatalf("engine-failed line = %q, want it to name %s", line, typ)
	}
	if !strings.Contains(line, "first second line") {
		t.Errorf("the engine error is not on one line with its words kept: %q", errText)
	}
	if strings.ContainsAny(errText, "\x1b\u202e\u2067") {
		t.Errorf("a control or bidi rune reached stderr: %q", errText)
	}
	if strings.Contains(errText, token0108()) || !strings.Contains(line, textutil.RedactionPlaceholder) {
		t.Errorf("the token was not masked: %q", errText)
	}
}

// Two errors, on two engines, stay one line joined by "; ", each cleaned.
func TestCheckTwoEngineErrorsOneLine_0108(t *testing.T) {
	types := offline0108(t)
	last := types[len(types)-1]
	b := report0108(t, types[0], "error", []string{"one\nbad", "two\x1b[0m"})
	b = chk0110Patch(t, b, func(rep map[string]any) {
		second := map[string]any{"type": last, "status": "failed", "errors": []any{"three\u202e"}, "inventory": map[string]any{}}
		rep["engines"] = append(rep["engines"].([]any), second)
	})
	h := &chk0110Harness{child: chk0110Child{stdout: b, code: 2}}
	if got := h.run("--types", strings.Join(types, ",")); got != exitError {
		t.Fatalf("exit = %d, want 2", got)
	}
	want := engineFailed0108 + types[0] + ": one bad; " + types[0] + ": two[0m; " + last + ": three"
	if got := engineFailedLine0108(t, h.stderr.String()); got != want {
		t.Fatalf("engine-failed line = %q, want %q", got, want)
	}
}
