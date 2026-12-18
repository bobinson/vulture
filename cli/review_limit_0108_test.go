package main

// Feature 0108 final review (chaos-5, correctness-4, completeness-14,
// maintainability-9, reliability-8, dry-3): childLimit reads
// VULTURE_AGENT_MAX_AUDIT_SECONDS with agentlimit.Seconds, the twin of the
// agents' _safe_int_env: "1_800" is 1800 s, a value past int64 is the largest
// limit (a negative one is no limit), and a value that is not an integer is
// 900 s with one warning on stderr that names the variable.

import (
	"io"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

// stderrOf0108 runs fn with os.Stderr sent to a pipe and returns what fn wrote.
func stderrOf0108(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = saved }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestChildLimitReadsAsTheAgents_0108(t *testing.T) {
	largest := time.Duration(math.MaxInt64/int64(time.Second)) * time.Second
	cases := []struct {
		value   string
		want    time.Duration
		limited bool
	}{
		{"1_800", 1800 * time.Second, true},
		{" +60 ", 60 * time.Second, true},
		{"99999999999999999999", largest, true},
		{"-99999999999999999999", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(limitVar0108, tc.value)
			var got time.Duration
			var limited bool
			if warn := stderrOf0108(t, func() { got, limited = childLimit() }); warn != "" {
				t.Errorf("stderr = %q, want no warning for an integer", warn)
			}
			if limited != tc.limited || (limited && got != tc.want) {
				t.Fatalf("childLimit() = %s, %v; want %s, %v", got, limited, tc.want, tc.limited)
			}
		})
	}
}

func TestChildLimitWarnsOnANonInteger_0108(t *testing.T) {
	for _, value := range []string{"abc", "1.5", "600 # ten minutes"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(limitVar0108, value)
			var got time.Duration
			warn := stderrOf0108(t, func() { got, _ = childLimit() })
			if got != 900*time.Second {
				t.Errorf("childLimit() = %s, want the default 900s", got)
			}
			if strings.Count(warn, "\n") != 1 || !strings.Contains(warn, limitVar0108) || !strings.Contains(warn, "not an integer") ||
				!strings.Contains(warn, "900s") {
				t.Errorf("stderr = %q, want one warning naming %s, saying it is not an integer and the 900s used", warn, limitVar0108)
			}
		})
	}
}

func TestChildLimitIsSilentWhenUnsetOrEmpty_0108(t *testing.T) {
	t.Setenv(limitVar0108, "")
	if warn := stderrOf0108(t, func() { childLimit() }); warn != "" {
		t.Fatalf("stderr = %q, want nothing for an empty value", warn)
	}
}
