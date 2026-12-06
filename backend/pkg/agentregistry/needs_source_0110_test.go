package agentregistry

import "testing"

// Feature 0110: only the agents that work from a URL run without a source.
func TestNeedsSource(t *testing.T) {
	cases := map[string]bool{
		"discover": false, "prove": false,
		"cwe": true, "cbom": true, "owasp": true, "chaos": true,
		"opengrep": true, // a plugin reads the tree too
	}
	for typ, want := range cases {
		if got := NeedsSource(typ); got != want {
			t.Errorf("NeedsSource(%q) = %v, want %v", typ, got, want)
		}
	}
}
