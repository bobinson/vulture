package report

// Feature 0108 final review (efficiency-5): FromCheckJSON computes each row's
// v2 fingerprint once (markGroups) and SARIF, GitLab and the fold read that
// one; a row markGroups never saw (an audit report) computes it from its
// identity as given.

import "testing"

func TestMarkGroupsKeepsEachRowsV2_0108(t *testing.T) {
	r, err := FromCheckJSON([]byte(`{"schema":"vulture-check/1","verdict":"pass","engines":[{"type":"cwe","status":"complete"}],
		"findings":[{"check_id":"cwe.a","title":"A","file_path":"a.py","category":"CWE-79","agent_type":"cwe","line_start":1},
		{"check_id":"cwe.b","title":"B","file_path":"b.py","category":"CWE-89","agent_type":"cwe","line_start":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if want := identityOf(f).v2(); f.v2 != identityOf(f).v2Sum() || f.fingerprintV2() != want {
			t.Errorf("row %s: v2 %x, fingerprintV2 %q; want %q", f.CheckID, f.v2, f.fingerprintV2(), want)
		}
	}
	p := Prepare(r).r
	for _, f := range p.Findings {
		if f.fingerprintV2() != f.raw.v2() {
			t.Errorf("prepared row %s: fingerprintV2 %q, want the raw identity's %q", f.CheckID, f.fingerprintV2(), f.raw.v2())
		}
	}
}

func TestFingerprintV2WithoutMarkGroups_0108(t *testing.T) {
	f := Finding{CheckID: "x", Title: "T", FilePath: "a.go", Category: "CWE-1", AgentType: "cwe"}
	if got, want := f.fingerprintV2(), identityOf(f).v2(); got != want {
		t.Fatalf("fingerprintV2 = %q, want %q", got, want)
	}
}
