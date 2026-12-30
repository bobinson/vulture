package main

// Feature 0108 S6 RED tests (audit #2, design §5.1, P14): `scan` keeps its
// own format list. scanAccepts reads the scan lookup set, never the check
// one, so a format that only `check` gains (S8: github, gitlab, junit) still
// warns and falls back to the text summary in `scan`.

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/agentregistry"
)

// The ordered lists and their lookup sets (plan Interfaces).
func TestFormatListsAndLookups_0108(t *testing.T) {
	wantScan := []string{"text", "json", "sarif", "html", "md", "cyclonedx", "csv"}
	if !slices.Equal(scanFormatList, wantScan) {
		t.Fatalf("scanFormatList = %q, want %q", scanFormatList, wantScan)
	}
	if len(checkFormatList) < len(scanFormatList) || !slices.Equal(checkFormatList[:len(scanFormatList)], scanFormatList) {
		t.Fatalf("checkFormatList = %q must start with the scan list %q", checkFormatList, scanFormatList)
	}
	if got := slices.Sorted(maps.Keys(scanFormats)); !slices.Equal(got, slices.Sorted(slices.Values(scanFormatList))) {
		t.Errorf("scanFormats keys = %q, want the scan list", got)
	}
	if got := slices.Sorted(maps.Keys(checkFormats)); !slices.Equal(got, slices.Sorted(slices.Values(checkFormatList))) {
		t.Errorf("checkFormats keys = %q, want the check list", got)
	}
	for name, set := range map[string]map[string]bool{"scanFormats": scanFormats, "checkFormats": checkFormats} {
		for format, ok := range set {
			if !ok {
				t.Errorf("%s[%q] is false", name, format)
			}
		}
	}
}

// A format in the check lookup only is refused by scanAccepts, and
// resolveScanOutput warns about it and writes the text summary.
func TestScanRefusesACheckOnlyFormat_0108(t *testing.T) {
	const fake = "zz-check-only-0108"
	set0108(t, &checkFormats, maps.Clone(checkFormats))
	checkFormats[fake] = true
	for _, allowCBOM := range []bool{true, false} {
		if scanAccepts(fake, allowCBOM) {
			t.Fatalf("scanAccepts(%q, %v) = true; scan must read its own list", fake, allowCBOM)
		}
	}
	var stderr bytes.Buffer
	got, err := resolveScanOutput(&stderr, fake, nil, true)
	if err != nil || got != "text" {
		t.Fatalf("resolveScanOutput = %q, %v; want text, nil", got, err)
	}
	if !strings.Contains(stderr.String(), `unknown --output "`+fake+`"`) {
		t.Fatalf("no warning naming %q: %q", fake, stderr.String())
	}
}

// Every scan format is still accepted by scan (prove: not the cbom ones).
func TestScanAcceptsItsOwnList_0108(t *testing.T) {
	if len(scanFormatList) == 0 {
		t.Fatal("scanFormatList is empty")
	}
	for _, format := range scanFormatList {
		if !scanAccepts(format, true) {
			t.Errorf("scan refuses its own format %q", format)
		}
		if got := scanAccepts(format, false); got == cbomFormats[format] {
			t.Errorf("prove: scanAccepts(%q, false) = %v", format, got)
		}
	}
}

// github, gitlab and junit through the real main(): scan warns, prints the
// text summary and exits 0. Green at RED (guard); it must stay green after
// S8 adds the three formats to the check list.
func TestScanCheckOnlyFormatsWarnThroughMain_0108(t *testing.T) {
	scanType := agentregistry.ScanAgentTypes()[0]
	srv := scan0110Server(t, []string{scanType}, nil)
	for _, format := range []string{"github", "gitlab", "junit"} {
		t.Run(format, func(t *testing.T) {
			res := scan0110Run(t, scan0110Args(srv, scanType, "--output", format)...)
			if res.code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
			}
			if !strings.Contains(res.stderr, `Warning: unknown --output "`+format+`"`) {
				t.Fatalf("stderr has no warning naming %q: %s", format, res.stderr)
			}
			if !strings.Contains(res.stdout, "Audit: aud-0110") {
				t.Fatalf("stdout is not the text summary: %s", res.stdout)
			}
		})
	}
}
