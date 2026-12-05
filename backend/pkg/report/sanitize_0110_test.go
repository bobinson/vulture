package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/findingid"
)

// Render sanitizes a copy: the caller's Report keeps its raw strings, and the
// SARIF fingerprint and URI come from the raw identity, not the masked text.
func TestRenderSanitizesACopy_0110(t *testing.T) {
	const title = `password = "hunter2xyz"`
	r := Report{Verdict: "pass", Readiness: map[string]any{"status": "ok\nx"}, Findings: []Finding{{
		CheckID: "cwe.secret", AgentType: "cwe", Title: title, Category: "CWE-798",
		FilePath: "a b.go", LineStart: 1, Severity: "high", References: []string{"owner:al\nice"},
	}}}
	var buf bytes.Buffer
	if err := Render(&buf, "sarif", r); err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].Title != title || r.Findings[0].References[0] != "owner:al\nice" || r.Readiness["status"] != "ok\nx" {
		t.Fatalf("Render changed its input: %+v %v", r.Findings[0], r.Readiness)
	}
	out := buf.String()
	want := findingid.V2("cwe.secret", title, "a b.go", "", "CWE-798", "cwe", false)
	if strings.Contains(out, "hunter2xyz") || !strings.Contains(out, want) || !strings.Contains(out, "a%20b.go") {
		t.Fatalf("sarif = %s", out)
	}
}

func TestFromCheckJSONKeepsTheCycloneDXDocument_0110(t *testing.T) {
	r, err := FromCheckJSON([]byte(" \n" + `{"schema":"vulture-check/1","documents":{"cbom":{"cyclonedx":{"bomFormat":"CycloneDX"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if json.Unmarshal(r.CycloneDX, &doc) != nil || doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("CycloneDX = %s", r.CycloneDX)
	}
	if _, err := FromCheckJSON([]byte(" [1]")); err == nil {
		t.Fatal("a non-object must be refused")
	}
}
