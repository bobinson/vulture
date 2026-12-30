package report_test

// Feature 0108 S8 (design §5.2, P11, audit #18): how FromCheckJSON finds a
// finding's engine. 1. One engine owns every finding, whatever its summary
// says. 2. The engines' summary.findings add up to the findings (a missing
// summary counts 0): the counts assign the engines in wire order. 3.
// Otherwise every Engine() is "", SARIF writes no engine tag, JUnit puts
// every finding in one suite `vulture`, and Notes holds one fixed line.
// FromAuditJSON leaves every Engine() "" and writes no note.

import (
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

const engineNote0108 = "engine of each finding unknown: engines[].summary.findings is missing or does not add up to the findings; " +
	"SARIF engine tags and JUnit engine suites are left out"

func engines0108(r report.Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Engine())
	}
	return out
}

func TestOneEngineOwnsEveryFinding_0108(t *testing.T) {
	r := mustFixture(t, "check_full.json")
	if got := engines0108(r); len(got) != 5 || slices.ContainsFunc(got, func(e string) bool { return e != "cbom" }) {
		t.Errorf("check_full.json engines = %q, want cbom for all 5", got)
	}
	if len(r.Notes) != 0 {
		t.Errorf("Notes = %q, want none", r.Notes)
	}
	line := linesStarting(render(t, "text", r), "cbom ")
	if len(line) != 1 || !strings.Contains(line[0], "complete") || strings.ContainsAny(line[0], "0123456789") || strings.Contains(line[0], "findings") {
		t.Errorf("cbom summary line without summary = %q, want type and status and no counts", line)
	}
	// One engine whose summary is wrong still owns every finding.
	doc := doc0108("full", "pass", eng0108{typ: "cwe", status: "complete", rows: []map[string]any{
		row0108("cwe.a", "low", "a.py", 1, "A"), row0108("cwe.b", "low", "b.py", 2, "B"),
	}})
	doc["engines"].([]any)[0].(map[string]any)["summary"].(map[string]any)["findings"] = 7
	if got := engines0108(report0108(t, doc)); !slices.Equal(got, []string{"cwe", "cwe"}) {
		t.Errorf("one engine with a wrong count: engines %q, want cwe, cwe", got)
	}
}

// unknownDocs0108 are two-engine documents whose counts cannot assign the
// 3 findings: no summary at all, and counts 2 + 2.
func unknownDocs0108() map[string]map[string]any {
	rows := func() []map[string]any {
		return []map[string]any{
			row0108("cwe.a", "high", "a.py", 1, "A"), row0108("cwe.b", "low", "b.py", 2, "B"),
			row0108("cbom.c", "medium", "c.py", 3, "C"),
		}
	}
	noSummary := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete", rows: rows()[:2], noSummary: true},
		eng0108{typ: "cbom", status: "complete", rows: rows()[2:], noSummary: true})
	wrong := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete", rows: rows()[:2]},
		eng0108{typ: "cbom", status: "complete", rows: rows()[2:]})
	wrong["engines"].([]any)[1].(map[string]any)["summary"].(map[string]any)["findings"] = 2
	return map[string]map[string]any{"no summary": noSummary, "2 + 2 for 3": wrong}
}

func TestUnknownEngineFallback_0108(t *testing.T) {
	for name, doc := range unknownDocs0108() {
		t.Run(name, func(t *testing.T) {
			r := report0108(t, doc)
			if got := engines0108(r); !slices.Equal(got, []string{"", "", ""}) {
				t.Errorf("engines = %q, want all \"\"", got)
			}
			if !slices.Equal(r.Notes, []string{engineNote0108}) {
				t.Errorf("Notes = %q, want exactly the §5.2 line", r.Notes)
			}
			run := sarif0108(t, r)
			for _, id := range []string{"cwe.a", "cwe.b", "cbom.c"} {
				if got := tags0108(run.rule(t, id)); !slices.Equal(got, []string{"security", "CWE-79"}) {
					t.Errorf("rule %s tags = %q, want [security CWE-79]", id, got)
				}
			}
			s, _ := junit0108(t, r)
			if len(s.Suites) != 1 || s.Suites[0].Name != "vulture" || len(s.Suites[0].Cases) != 3 {
				t.Errorf("junit suites = %+v, want one suite vulture with 3 cases", s.Suites)
			}
		})
	}
}

func TestNoNoteWithoutFindings_0108(t *testing.T) {
	doc := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete", noSummary: true},
		eng0108{typ: "cbom", status: "complete", noSummary: true})
	r := report0108(t, doc)
	if len(r.Notes) != 0 {
		t.Errorf("two engines, no summary, no findings: Notes = %q, want none", r.Notes)
	}
	if r.Kind != "check" {
		t.Errorf("Kind = %q, want check", r.Kind)
	}
}

// No findings but a non-zero count does not add up: rule 3, one note.
func TestNoteWhenNoFindingsButACount_0108(t *testing.T) {
	doc := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete"},
		eng0108{typ: "cbom", status: "complete"})
	doc["engines"].([]any)[1].(map[string]any)["summary"].(map[string]any)["findings"] = 1
	if r := report0108(t, doc); !slices.Equal(r.Notes, []string{engineNote0108}) {
		t.Errorf("no findings, counts 0 + 1: Notes = %q, want exactly the §5.2 line", r.Notes)
	}
}

func TestAuditFindingsHaveNoEngine_0108(t *testing.T) {
	r, err := report.FromAuditJSON(encodeDoc(t, map[string]any{
		"status": "completed", "types": []string{"cwe", "cbom"},
		"findings": []any{row0108("cwe.a", "high", "a.py", 1, "A"), row0108("cbom.b", "low", "b.py", 2, "B")},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := engines0108(r); !slices.Equal(got, []string{"", ""}) || len(r.Notes) != 0 || r.Kind != "audit" {
		t.Errorf("audit: engines %q Notes %q Kind %q, want \"\" \"\", none, audit", got, r.Notes, r.Kind)
	}
}

// The counts assign engines in wire order (rule 2), a missing summary
// counting 0.
func TestCountsAssignEngines_0108(t *testing.T) {
	doc := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete", rows: []map[string]any{row0108("cwe.a", "low", "a.py", 1, "A")}},
		eng0108{typ: "xss", status: "complete", noSummary: true},
		eng0108{typ: "cbom", status: "complete", rows: []map[string]any{row0108("cbom.b", "low", "b.py", 2, "B"), row0108("cbom.c", "low", "c.py", 3, "C")}})
	r := report0108(t, doc)
	if got := engines0108(r); !slices.Equal(got, []string{"cwe", "cbom", "cbom"}) || len(r.Notes) != 0 {
		t.Errorf("engines %q Notes %q, want cwe cbom cbom and no note", got, r.Notes)
	}
}
