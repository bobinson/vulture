package report

// Feature 0108 S6 RED test: CleanText is the exported form of clean (design
// §5.1 last bullet, audit #22). The CLI prints engine errors before Prepare,
// so it cleans them with this.

import (
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/textutil"
)

// token0108 is a GitHub-token-shaped value, built at run time so no secret
// scanner reads a literal.
func token0108() string {
	return "gh" + "p_" + strings.Repeat("Ab3d", 9)
}

func TestCleanTextIsClean_0108(t *testing.T) {
	inputs := []string{
		"plain engine error",
		"skill x failed: \x1b[31mred\x1b[0m",
		"bidi \u202egnp.exe\u202c here",
		"two\nlines\r\nand a tab\t",
		"token " + token0108() + " in an error",
		"",
	}
	for _, in := range inputs {
		if got, want := CleanText(in), clean(in); got != want {
			t.Errorf("CleanText(%q) = %q, want clean's %q", in, got, want)
		}
	}
}

func TestCleanTextOneSafeLine_0108(t *testing.T) {
	in := "cwe skill boom failed: \x1b[2J\u202eevil\u2066 line one\nline two " + token0108()
	got := CleanText(in)
	if got == "" {
		t.Fatal("CleanText returned nothing")
	}
	if strings.ContainsAny(got, "\x1b\u202e\u2066\n\r") {
		t.Errorf("CleanText left a control, bidi or line-break rune: %q", got)
	}
	if strings.Contains(got, token0108()) || !strings.Contains(got, textutil.RedactionPlaceholder) {
		t.Errorf("CleanText did not mask the token: %q", got)
	}
	if !strings.Contains(got, "line one line two") {
		t.Errorf("CleanText must keep the words on one line: %q", got)
	}
}
