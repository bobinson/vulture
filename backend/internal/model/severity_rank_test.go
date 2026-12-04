package model

import "testing"

// Feature 0110 D37: SeverityRank orders the five known severities, worst
// highest; the match is exact and anything else ranks 0.
func TestSeverityRank(t *testing.T) {
	for s, want := range map[Severity]int{
		SeverityCritical: 5, SeverityHigh: 4, SeverityMedium: 3, SeverityLow: 2, SeverityInfo: 1,
		"": 0, "bogus": 0, "High": 0, "constructor": 0,
	} {
		if got := SeverityRank(s); got != want {
			t.Errorf("SeverityRank(%q) = %d, want %d", s, got, want)
		}
	}
}
