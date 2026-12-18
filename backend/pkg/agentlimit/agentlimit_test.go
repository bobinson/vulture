package agentlimit

// Feature 0108 final review (chaos-5, correctness-4, completeness-14,
// maintainability-9, reliability-8, dry-3): VULTURE_AGENT_MAX_AUDIT_SECONDS
// is read the way the agents' _safe_int_env reads it (Python int() of a str):
// spaces around it, an optional sign, ASCII digits with one "_" between two
// digits; a value past int64 is cut to the nearest end. Only "" is silent;
// any other value that is not an integer is the default and not valid.

import (
	"math"
	"testing"
)

func TestPyIntReadsWhatPythonIntReads(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"45", 45, true},
		{" 30 ", 30, true},
		{"\t30\n", 30, true},
		{"+5", 5, true},
		{"-5", -5, true},
		{"007", 7, true},
		{"1_800", 1800, true},
		{"-1_000_000", -1000000, true},
		{"0_0", 0, true},
		{"99999999999999999999", math.MaxInt64, true},
		{"-99999999999999999999", math.MinInt64, true},
		{"", 0, false},
		{"   ", 0, false},
		{"abc", 0, false},
		{"1.5", 0, false},
		{"_1", 0, false},
		{"1_", 0, false},
		{"1__0", 0, false},
		{"+_1", 0, false},
		{"0x10", 0, false},
		{"1e3", 0, false},
		{"+", 0, false},
		{"600 # ten minutes", 0, false},
	}
	for _, tc := range cases {
		got, ok := PyInt(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("PyInt(%q) = %d, %v; want %d, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSecondsFollowsSafeIntEnv(t *testing.T) {
	cases := []struct {
		in    string
		want  int64
		valid bool
	}{
		{"", DefaultSeconds, true},
		{"   ", DefaultSeconds, false},
		{"abc", DefaultSeconds, false},
		{"1_800", 1800, true},
		{"0", 0, true},
		{"-3", -3, true},
		{"99999999999999999999", math.MaxInt64, true},
	}
	for _, tc := range cases {
		got, valid := Seconds(tc.in)
		if got != tc.want || valid != tc.valid {
			t.Errorf("Seconds(%q) = %d, %v; want %d, %v", tc.in, got, valid, tc.want, tc.valid)
		}
	}
}

func TestTheDefaultIsTheAgentsDefault(t *testing.T) {
	if DefaultSeconds != 900 || Var != "VULTURE_AGENT_MAX_AUDIT_SECONDS" {
		t.Fatalf("DefaultSeconds = %d, Var = %q; want 900 and VULTURE_AGENT_MAX_AUDIT_SECONDS", DefaultSeconds, Var)
	}
}
