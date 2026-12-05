package main

// Feature 0110 §5.1: "New helper `ExplicitOnlyAgentTypes()`. The CI client's
// usage lines print it as "opt-in: cbom", because they print only
// `ScanAgentTypes()` today (cli/main.go:340, :353, :604)."
//
// Each of the three usage texts is driven through the real main() in a child
// process (scan0110Run, scan_output_0110_test.go): `vulture scan` and
// `vulture prove` with no target print their one-line usage to stderr and
// exit 1; `vulture help` prints the full usage to stdout.

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/agentregistry"
)

// optInRe0110 accepts "opt-in: cbom" and the longer wording
// "Opt-in, run only when named: cbom": the label, then on the same line a
// colon and the explicit-only list.
func optInRe0110(t *testing.T) *regexp.Regexp {
	t.Helper()
	optIn := agentregistry.ExplicitOnlyAgentTypes()
	if len(optIn) == 0 {
		t.Fatal("ExplicitOnlyAgentTypes() is empty, so this check would be vacuous")
	}
	return regexp.MustCompile(`(?i)opt-in[^\n]*:\s*` + regexp.QuoteMeta(strings.Join(optIn, ",")))
}

// typesListRe0110 captures a list printed after `--types `. Only lists that
// hold cwe (a default scanner) are default lists; `check --types cbom` names
// cbom on purpose and is not one.
var typesListRe0110 = regexp.MustCompile(`--types ([a-z0-9_,-]+)`)

func TestUsageLinesPrintOptIn_0110(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantCode int
		stderr   bool
	}{
		{"scan without target", []string{"scan"}, 1, true},
		{"prove without target", []string{"prove"}, 1, true},
		{"help", []string{"help"}, 0, false},
	}
	re := optInRe0110(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := scan0110Run(t, tc.args...)
			if r.code != tc.wantCode {
				t.Fatalf("exit %d, want %d; stderr: %s", r.code, tc.wantCode, r.stderr)
			}
			out := r.stdout
			if tc.stderr {
				out = r.stderr
			}
			if !re.MatchString(out) {
				t.Errorf("usage does not name the opt-in agents (want %q):\n%s", "opt-in: cbom", out)
			}
			assertDefaultTypesExcludeCBOM0110(t, out)
		})
	}
}

// The default --types list stays ScanAgentTypes(): cbom is named only as
// opt-in, never inside the list a bare --types runs.
func assertDefaultTypesExcludeCBOM0110(t *testing.T, out string) {
	t.Helper()
	var lists []string
	for _, sm := range typesListRe0110.FindAllStringSubmatch(out, -1) {
		if slices.Contains(strings.Split(sm[1], ","), "cwe") {
			lists = append(lists, sm[1])
		}
	}
	if len(lists) == 0 {
		t.Fatalf("no default --types list in the usage:\n%s", out)
	}
	for _, list := range lists {
		for _, typ := range strings.Split(list, ",") {
			if typ == "cbom" {
				t.Errorf("the --types default list %q contains cbom", list)
			}
		}
	}
}

// Feature 0110 §5.1 / §10.1 #20: the CI client's default `--types` (scan at
// cli/main.go parseScanFlags, prove at parseProveFlags) never runs cbom, and
// naming it runs exactly cbom.
func TestCIClientDefaultTypesExcludeCBOM_0110(t *testing.T) {
	defaults := map[string][]string{
		"scan":  parseScanFlags(nil).types,
		"prove": parseProveFlags(nil).types,
	}
	for name, types := range defaults {
		if !slices.Contains(types, "cwe") {
			t.Errorf("%s default types = %v; lost the default scanner cwe", name, types)
		}
		for _, typ := range agentregistry.ExplicitOnlyAgentTypes() {
			if slices.Contains(types, typ) {
				t.Errorf("%s default types = %v; must not contain explicit-only %s", name, types, typ)
			}
		}
	}
	named := map[string][]string{
		"scan":  parseScanFlags([]string{"--types", "cbom"}).types,
		"prove": parseProveFlags([]string{"--types", "cbom"}).types,
	}
	for name, types := range named {
		if !slices.Equal(types, []string{"cbom"}) {
			t.Errorf("%s --types cbom = %v, want [cbom]", name, types)
		}
	}
}
