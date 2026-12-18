package report_test

// Feature 0108 S8 (design §5.4 junit row, Q4): JUnit XML. <testsuites> with
// one <testsuite name="vulture.<engine>"> per engine; one <testcase
// classname="<path>" name="<check_id>:<line>"> per finding. A row in
// blocking_rows holds <failure message="<title>" type="<severity>"> with the
// recommendation; a baseline row <skipped message="in baseline: <title>">;
// any other row <skipped message="does not block: <title>">. An engine with
// no findings has one passing case "no findings"; a failed engine with no
// findings one case "engine error" holding <error message="engine
// failed"> with its cleaned errors. Control runes are stripped.

import (
	"strings"
	"testing"
)

// junitDoc0108: cwe (gate high) with a blocking row, a row below the floor
// and a baseline row; cbom (alert only) with a high row; xss with no rows.
func junitDoc0108() map[string]any {
	cwe := eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		blocking0108(row0108("cwe.sql", "high", "svc/a.py", 12, "SQL query")),
		row0108("cwe.log", "low", "svc/b.py", 3, "Log line"),
		row0108("cwe.old", "high", "svc/c.py", 9, "Old finding"),
	}}
	cbom := eng0108{typ: "cbom", status: "complete", rows: []map[string]any{
		row0108("cbom.rsa", "high", "crypto/k.go", 5, "RSA-2048"),
	}}
	xss := eng0108{typ: "xss", status: "complete", exitOn: "high"}
	return withBaseline(doc0108("full", "blocked", cwe, cbom, xss), 2)
}

func TestJUnitOneSuitePerEngine_0108(t *testing.T) {
	s, _ := junit0108(t, report0108(t, junitDoc0108()))
	if got := strings.Join(s.names(), ","); got != "vulture.cwe,vulture.cbom,vulture.xss" {
		t.Fatalf("suites = %s, want vulture.cwe,vulture.cbom,vulture.xss", got)
	}
	cwe := s.suite(t, "vulture.cwe")
	if sql := cwe.testcase(t, "cwe.sql:12"); sql.Classname != "svc/a.py" || sql.Failure == nil ||
		sql.Failure.Message != "SQL query" || sql.Failure.Type != "high" || !strings.Contains(sql.Failure.Text, "recommendation for cwe.sql") {
		t.Errorf("blocking row = %+v, want <failure message=\"SQL query\" type=\"high\"> with the recommendation", sql)
	}
	if c := cwe.testcase(t, "cwe.log:3"); c.Failure != nil || c.Skipped == nil || c.Skipped.Message != "does not block: Log line" {
		t.Errorf("row below the floor = %+v, want <skipped message=\"does not block: Log line\">", c)
	}
	if c := cwe.testcase(t, "cwe.old:9"); c.Failure != nil || c.Skipped == nil || c.Skipped.Message != "in baseline: Old finding" {
		t.Errorf("baseline row = %+v, want <skipped message=\"in baseline: Old finding\">", c)
	}
	if c := s.suite(t, "vulture.cbom").testcase(t, "cbom.rsa:5"); c.Failure != nil || c.Skipped == nil || c.Skipped.Message != "does not block: RSA-2048" {
		t.Errorf("cbom row = %+v, want <skipped message=\"does not block: RSA-2048\">", c)
	}
	xss := s.suite(t, "vulture.xss")
	if len(xss.Cases) != 1 || xss.Cases[0].Name != "no findings" || xss.Cases[0].Failure != nil || xss.Cases[0].Skipped != nil || xss.Cases[0].Error != nil {
		t.Errorf("empty engine suite = %+v, want one passing case \"no findings\"", xss)
	}
}

func TestJUnitSuiteCounts_0108(t *testing.T) {
	s, _ := junit0108(t, report0108(t, junitDoc0108()))
	want := map[string][4]int{ // tests, failures, errors, skipped
		"vulture.cwe": {3, 1, 0, 2}, "vulture.cbom": {1, 0, 0, 1}, "vulture.xss": {1, 0, 0, 0},
	}
	for name, w := range want {
		su := s.suite(t, name)
		if got := [4]int{su.Tests, su.Failures, su.Errors, su.Skipped}; got != w {
			t.Errorf("%s tests/failures/errors/skipped = %v, want %v", name, got, w)
		}
	}
	r := report0108(t, junitDoc0108())
	for _, e := range r.Engines {
		if su := s.suite(t, "vulture."+e.Type); su.Failures != e.Summary.Blocking {
			t.Errorf("%s failures %d != summary.blocking %d", e.Type, su.Failures, e.Summary.Blocking)
		}
	}
}

// The frozen check_full.json has no blocking_rows: every row is a failure.
func TestJUnitWithoutBlockingRowsEveryRowFails_0108(t *testing.T) {
	s, _ := junit0108(t, mustFixture(t, "check_full.json"))
	su := s.suite(t, "vulture.cbom")
	if len(su.Cases) != 5 || su.Failures != 5 {
		t.Fatalf("check_full.json: %d cases, %d failures; want 5 and 5", len(su.Cases), su.Failures)
	}
	for _, c := range su.Cases {
		if c.Failure == nil || c.Skipped != nil {
			t.Errorf("case %s is not a failure", c.Name)
		}
	}
}

func TestJUnitFailedEngineHasAnErrorCase_0108(t *testing.T) {
	doc := doc0108("full", "error", eng0108{typ: "cwe", status: "failed", exitOn: "high",
		errors: []string{"cwe skill boom failed: \x1b[31mRuntimeError\u202e here"}})
	s, out := junit0108(t, report0108(t, doc))
	su := s.suite(t, "vulture.cwe")
	if len(su.Cases) != 1 || su.Errors != 1 {
		t.Fatalf("failed engine suite = %+v, want one case and errors=1", su)
	}
	c := su.testcase(t, "engine error")
	if c.Error == nil || c.Error.Message != "engine failed" || !strings.Contains(c.Error.Text, "cwe skill boom failed") || !strings.Contains(c.Error.Text, "RuntimeError here") {
		t.Errorf("engine error case = %+v, want <error message=\"engine failed\"> with the cleaned error", c)
	}
	if strings.Contains(out, "no findings") || strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("failed engine shows a pass or a control rune:\n%s", out)
	}
}

// XML metacharacters in a path, a title or a recommendation are escaped:
// the output parses and gives the text back.
func TestJUnitEscapesXML_0108(t *testing.T) {
	const title = `a < b & "c" ]]> 'd'`
	row := blocking0108(row0108("cwe.sql", "high", `svc/<x>&"y".py`, 12, title))
	row["recommendation"] = "use </failure><failure> & more"
	s, _ := junit0108(t, report0108(t, doc0108("full", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{row}})))
	c := s.suite(t, "vulture.cwe").testcase(t, "cwe.sql:12")
	if c.Classname != `svc/<x>&"y".py` || c.Failure == nil || c.Failure.Message != title || !strings.Contains(c.Failure.Text, "use </failure><failure> & more") {
		t.Errorf("escaped case = %+v, want the path, title and recommendation back", c)
	}
}

func TestJUnitStripsControlRunes_0108(t *testing.T) {
	row := blocking0108(row0108("cwe.sql", "high", hostileTitle("svc/"), 12, hostileTitle("SQL ")))
	row["recommendation"] = hostileTitle("Fix ")
	_, out := junit0108(t, report0108(t, doc0108("full", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{row}})))
	assertNoForbiddenRunes(t, "junit", out)
	if !strings.Contains(out, "SQL tail") {
		t.Errorf("the title is gone:\n%s", out)
	}
}
