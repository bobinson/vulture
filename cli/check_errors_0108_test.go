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
	if !strings.HasPrefix(errText, "vulture check: engine failed: "+typ+": ") {
		t.Fatalf("stderr = %q, want the engine-failed line naming %s", errText, typ)
	}
	if strings.Count(strings.TrimRight(errText, "\n"), "\n") != 0 {
		t.Errorf("the engine error spans more than one line: %q", errText)
	}
	if strings.ContainsAny(errText, "\x1b\u202e\u2067") {
		t.Errorf("a control or bidi rune reached stderr: %q", errText)
	}
	if strings.Contains(errText, token0108()) || !strings.Contains(errText, textutil.RedactionPlaceholder) {
		t.Errorf("the token was not masked: %q", errText)
	}
	if !strings.Contains(errText, "first second line") {
		t.Errorf("the words of the error were lost: %q", errText)
	}
}

// Two errors, on two engines, stay one line joined by "; ", each cleaned.
func TestCheckTwoEngineErrorsOneLine_0108(t *testing.T) {
	types := offline0108(t)
	b := report0108(t, types[0], "error", []string{"one\nbad", "two\x1b[0m"})
	b = chk0110Patch(t, b, func(rep map[string]any) {
		engines := rep["engines"].([]any)
		second := map[string]any{"type": types[len(types)-1], "status": "failed", "errors": []any{"three\u202e"}, "inventory": map[string]any{}}
		rep["engines"] = append(engines, second)
	})
	h := &chk0110Harness{child: chk0110Child{stdout: b, code: 2}}
	if got := h.run("--types", strings.Join(types, ",")); got != exitError {
		t.Fatalf("exit = %d, want 2", got)
	}
	want := "vulture check: engine failed: " + types[0] + ": one bad; " + types[0] + ": two[0m; " + types[len(types)-1] + ": three\n"
	if got := h.stderr.String(); got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}
