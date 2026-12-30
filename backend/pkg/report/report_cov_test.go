package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCleanTurnsTabsAndBreaksIntoSpaces_cov(t *testing.T) {
	if got := clean("a\tb c\rd"); got != "a b c d" {
		t.Fatalf("clean = %q", got)
	}
}

// Only the first readiness is kept; an inventory without a score leaves
// HasScore false and the renderers say so.
func TestTakeInventory_cov(t *testing.T) {
	r := Report{}
	r.takeInventory(map[string]any{"pqc_readiness": map[string]any{"status": "partial", "scope": "full"}})
	r.takeInventory(map[string]any{"pqc_readiness": map[string]any{"scope": "changed-files"}, "score": 9.0})
	if r.Scope != "full" || r.HasScore {
		t.Fatalf("Scope = %q HasScore = %v", r.Scope, r.HasScore)
	}
	if got := readinessValue(r); !strings.Contains(got, "score not given") {
		t.Fatalf("readinessValue = %q", got)
	}
}

func TestSmallHelpers_cov(t *testing.T) {
	if toolName("") != "vulture" || toolName("1.2") != "vulture 1.2" {
		t.Error("toolName")
	}
	if rank("weird") != unknownSeverity.rank || rank("HIGH") != 1 {
		t.Error("rank")
	}
	if location(Finding{FilePath: "a.go"}) != "a.go" {
		t.Error("location without a line")
	}
	if levelOf("weird") != "note" {
		t.Error("levelOf")
	}
	if message(Finding{Title: "T"}) != "T" {
		t.Error("message without a description")
	}
	if ruleID(Finding{AgentType: "cwe", Category: "CWE-79"}) != "cwe.CWE-79" {
		t.Error("ruleID fallback")
	}
	if artifactURI("/abs/a b.go") != "abs/a%20b.go" {
		t.Errorf("artifactURI = %q", artifactURI("/abs/a b.go"))
	}
}

func TestFromAuditJSONRelativisesPaths_cov(t *testing.T) {
	r, err := FromAuditJSON([]byte(`{"source_path":"/srv/repo","status":"completed","types":["cbom"],` +
		`"scores":{"cbom":7},"findings":[{"file_path":"/srv/repo/src/a.go","line_start":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].FilePath != "src/a.go" || !r.HasScore || r.Score != 7 || len(r.Engines) != 1 {
		t.Fatalf("report = %+v", r)
	}
}

func TestFromAuditJSONRejectsBadJSONObject_cov(t *testing.T) {
	if _, err := FromAuditJSON([]byte(`{"findings": 3}`)); err == nil {
		t.Fatal("want a decode error")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestRenderWriteErrors_cov(t *testing.T) {
	r := Report{Verdict: "pass", Findings: []Finding{{Title: "x", Severity: "low"}}}
	for _, format := range []string{"text", "sarif", "html", "md"} {
		if err := Render(failWriter{}, format, r); err == nil {
			t.Errorf("%s: want the writer's error", format)
		}
	}
	var buf bytes.Buffer
	if err := Render(&buf, "text", Report{Verdict: "pass", Engines: []Engine{{Type: "cbom", Errors: []string{"boom"}}}}); err != nil ||
		!strings.Contains(buf.String(), "error: boom") {
		t.Fatalf("engine errors not shown: %v %q", err, buf.String())
	}
}
