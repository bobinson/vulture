package report_test

// Feature 0108 S8, written with the code: cases the frozen S8 tests leave
// open. A failed engine's error is never lost from JUnit, also when the
// engine of each finding is unknown or the engine has findings; a negative
// summary count cannot assign engines; the text summary names the files
// outside the file set only when there are any; an engine without summary
// gives no block count; SARIF writes no empty tag and no empty
// fullDescription.

import (
	"slices"
	"strings"
	"testing"
)

const engineNoteGreen0108 = "engine of each finding unknown: engines[].summary.findings is missing or does not add up to the findings; " +
	"SARIF engine tags and JUnit engine suites are left out"

func TestJUnitUnknownEnginesKeepTheEngineError_0108(t *testing.T) {
	doc := doc0108("full", "error",
		eng0108{typ: "cwe", status: "failed", noSummary: true, errors: []string{"cwe skill boom failed: RuntimeError"},
			rows: []map[string]any{row0108("cwe.a", "high", "a.py", 1, "A")}},
		eng0108{typ: "cbom", status: "complete", noSummary: true,
			rows: []map[string]any{row0108("cbom.b", "low", "b.py", 2, "B")}})
	s, _ := junit0108(t, report0108(t, doc))
	if len(s.Suites) != 1 || s.Suites[0].Name != "vulture" {
		t.Fatalf("suites = %v, want the one suite vulture", s.names())
	}
	su := s.Suites[0]
	c := su.testcase(t, "engine error")
	if c.Error == nil || !strings.Contains(c.Error.Text, "cwe skill boom failed") || su.Errors != 1 || su.Tests != 3 {
		t.Errorf("suite = %+v, want the two findings and one engine error", su)
	}
}

func TestJUnitFailedEngineWithFindingsHasAnErrorCase_0108(t *testing.T) {
	doc := doc0108("full", "error", eng0108{typ: "cwe", status: "failed", exitOn: "high",
		errors: []string{"cwe skill boom failed"},
		rows:   []map[string]any{row0108("cwe.a", "low", "a.py", 1, "A")}})
	s, out := junit0108(t, report0108(t, doc))
	su := s.suite(t, "vulture.cwe")
	if su.testcase(t, "engine error").Error == nil || su.Errors != 1 || su.Tests != 2 || strings.Contains(out, "no findings") {
		t.Errorf("failed engine with a finding = %+v, want its row and one engine error", su)
	}
}

func TestNegativeCountAssignsNoEngine_0108(t *testing.T) {
	doc := doc0108("full", "pass",
		eng0108{typ: "cwe", status: "complete", rows: []map[string]any{row0108("cwe.a", "low", "a.py", 1, "A")}},
		eng0108{typ: "cbom", status: "complete", rows: []map[string]any{row0108("cbom.b", "low", "b.py", 2, "B")}})
	engines := doc["engines"].([]any)
	engines[0].(map[string]any)["summary"].(map[string]any)["findings"] = -1
	engines[1].(map[string]any)["summary"].(map[string]any)["findings"] = 3
	r := report0108(t, doc)
	if got := engines0108(r); !slices.Equal(got, []string{"", ""}) || !slices.Equal(r.Notes, []string{engineNoteGreen0108}) {
		t.Errorf("counts -1 + 3 for 2 findings: engines %q Notes %q, want none and the note", got, r.Notes)
	}
}

func TestTextNamesOutsideFileSetOnlyWhenAny_0108(t *testing.T) {
	doc := twoEngines0108(t, "complete", "blocked")
	if line := linesStarting(render(t, "text", report0108(t, doc)), "cwe "); len(line) != 1 || strings.Contains(line[0], "outside") {
		t.Errorf("no file outside the set: cwe line %q names one", line)
	}
	doc["engines"].([]any)[0].(map[string]any)["summary"].(map[string]any)["outside_file_set"] = 4
	out := render(t, "text", report0108(t, doc))
	if line := linesStarting(out, "cwe "); len(line) != 1 || !strings.Contains(line[0], "4 outside file set") {
		t.Errorf("cwe line %q does not name the 4 files outside the file set", line)
	}
	if noScanWords.MatchString(out) {
		t.Errorf("text says %q:\n%s", noScanWords.FindString(out), out)
	}
}

func TestTextNoBlockCountWithoutSummary_0108(t *testing.T) {
	out := render(t, "text", mustFixture(t, "check_full.json"))
	if got := linesStarting(out, "Findings: "); len(got) != 1 || strings.Contains(got[0], "block") || !strings.HasSuffix(got[0], "(exit 0)") {
		t.Errorf("findings line without summary = %q, want no block count and the verdict's exit 0", got)
	}
}

func TestSARIFNoEmptyTagOrDescription_0108(t *testing.T) {
	row := row0108("cwe.a", "high", "a.py", 1, "A")
	row["category"], row["description"] = "", ""
	run := sarif0108(t, report0108(t, doc0108("full", "pass", eng0108{typ: "cwe", status: "complete", rows: []map[string]any{row}})))
	rule := run.rule(t, "cwe.a")
	if got := tags0108(rule); !slices.Equal(got, []string{"security", "cwe"}) || rule.FullDescription != nil {
		t.Errorf("rule tags %q fullDescription %+v, want [security cwe] and none", got, rule.FullDescription)
	}
}
