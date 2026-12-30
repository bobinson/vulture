package main

// Feature 0108 final review (completeness-7): `vulture help` names every
// check flag, --color included, and says that every name after `--` is a
// file name.

import (
	"strings"
	"testing"
)

func TestE2E_0108HelpNamesColorAndDashDashThroughMain(t *testing.T) {
	r := scan0110Run(t, "help")
	if r.code != 0 {
		t.Fatalf("exit = %d (stderr %q)", r.code, r.stderr)
	}
	check := words0108(between0108(t, r.stdout, "Check Options", "API Key Management"))
	for _, want := range []string{"--color " + strings.Join(colorModes, "|"), "NO_COLOR", "-- <file>...", "after -- is a file"} {
		if !strings.Contains(check, want) {
			t.Errorf("the check help does not hold %q:\n%s", want, check)
		}
	}
	for flag := range checkFlags {
		if !strings.Contains(check, flag+" ") {
			t.Errorf("the check help does not name %s:\n%s", flag, check)
		}
	}
}
