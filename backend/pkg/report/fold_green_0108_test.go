package report_test

// Feature 0108 S13 GREEN (design §5.6): cases the frozen fold tests leave
// open. An engine whose only row was folded into another engine's row
// reported something, so its junit suite never holds the passing
// "no findings" case.

import (
	"encoding/xml"
	"testing"
)

func TestFoldJUnitKeepsTheFoldedEngineSuiteHonest_0108(t *testing.T) {
	r := report0108(t, pairDoc0108("high", []map[string]any{blocking0108(foldCWE0108("high"))}, []map[string]any{foldCBOM0108("high")}))
	out := render(t, "junit", r)
	var s junitPropSuites0108
	if err := xml.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("junit does not parse: %v\n%s", err, out)
	}
	seen := false
	for _, su := range s.Suites {
		if su.Name != "vulture.cbom" {
			continue
		}
		seen = true
		for _, c := range su.Cases {
			if c.Name == "no findings" {
				t.Errorf("suite vulture.cbom says no findings; its row was folded into the cwe row:\n%s", out)
			}
		}
	}
	if !seen {
		t.Fatalf("junit has no suite vulture.cbom:\n%s", out)
	}
}
