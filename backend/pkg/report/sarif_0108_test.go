package report_test

// Feature 0108 S8 (design §5.4 sarif row, P13, P22): for a check report the
// driver gains semanticVersion (Report.ToolVersion, when it is semver) and
// informationUri; each rule gains name, fullDescription, help.markdown and
// properties (tags with the engine, security-severity, precision); the run
// gains automationDetails.id `vulture-check/<mode>/` (no type list); with a
// baseline block each result has baselineState; a region gains endLine.
// Still one run and no code text. An audit report gets none of it.

import (
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// sarifDoc0108 is a cwe engine and a cbom engine in mode.
func sarifDoc0108(mode string) map[string]any {
	sql := blocking0108(row0108("cwe.sql", "high", "svc/a.py", 12, "SQL query built from input"))
	sql["line_end"] = 14
	sql["code_snippet"] = "snippetMarker0108 = run(q)"
	cwe := eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		sql,
		row0108("cwe.xss", "medium", "svc/b.py", 7, "Reflected value"),
	}}
	rsa := row0108("cbom.rsa", "low", "crypto/keys.go", 3, "RSA-2048 key generation")
	rsa["category"] = "pqc.key_establishment"
	cbom := eng0108{typ: "cbom", status: "complete", rows: []map[string]any{rsa}}
	return doc0108(mode, "blocked", cwe, cbom)
}

func TestSARIFDriverVersionAndURI_0108(t *testing.T) {
	for version, want := range map[string]string{"1.4.0": "1.4.0", "0.0.0-test": "0.0.0-test", "dev": ""} {
		doc := sarifDoc0108("full")
		doc["tool_version"] = version
		run := sarif0108(t, report0108(t, doc))
		got := ""
		if v := run.Tool.Driver.SemanticVersion; v != nil {
			got = *v
		}
		if got != want {
			t.Errorf("tool_version %q: semanticVersion = %q, want %q (absent when not semver)", version, got, want)
		}
		if !strings.HasPrefix(run.Tool.Driver.InformationURI, "https://") {
			t.Errorf("informationUri = %q, want the repository URL", run.Tool.Driver.InformationURI)
		}
	}
}

func TestSARIFRuleFields_0108(t *testing.T) {
	run := sarif0108(t, report0108(t, sarifDoc0108("full")))
	sql := run.rule(t, "cwe.sql")
	if sql.Name != "cwe.sql" || sql.ShortDescription.Text != "SQL query built from input" {
		t.Errorf("rule cwe.sql name %q shortDescription %q", sql.Name, sql.ShortDescription.Text)
	}
	if sql.FullDescription == nil || sql.FullDescription.Text != "description of SQL query built from input" {
		t.Errorf("rule cwe.sql fullDescription = %+v, want the first finding's description", sql.FullDescription)
	}
	md := sql.Help.Markdown
	for _, want := range []string{"recommendation for cwe.sql", "Suppress with `# nosec`", "https://cwe.mitre.org/data/definitions/79.html"} {
		if !strings.Contains(md, want) {
			t.Errorf("rule cwe.sql help.markdown %q lacks %q", md, want)
		}
	}
	if sql.Help.Text != "recommendation for cwe.sql" {
		t.Errorf("help.text = %q, want it kept", sql.Help.Text)
	}
	if md := run.rule(t, "cbom.rsa").Help.Markdown; strings.Contains(md, "cwe.mitre.org") || !strings.Contains(md, "# nosec") {
		t.Errorf("a rule whose category is not CWE-n: help.markdown %q", md)
	}
	for id, want := range map[string][]string{
		"cwe.sql":  {"security", "CWE-79", "cwe"},
		"cwe.xss":  {"security", "CWE-79", "cwe"},
		"cbom.rsa": {"security", "pqc.key_establishment", "cbom"},
	} {
		rule := run.rule(t, id)
		if got := tags0108(rule); !slices.Equal(got, want) {
			t.Errorf("rule %s tags = %q, want %q", id, got, want)
		}
		if rule.Properties["precision"] != "medium" {
			t.Errorf("rule %s precision = %v, want medium", id, rule.Properties["precision"])
		}
	}
	want := map[string]string{"cwe.sql": "8.0", "cwe.xss": "5.5", "cbom.rsa": "2.0"}
	for id, sev := range want {
		if got := run.rule(t, id).Properties["security-severity"]; got != sev {
			t.Errorf("rule %s security-severity = %#v, want the string %q", id, got, sev)
		}
	}
}

func TestSARIFAutomationDetails_0108(t *testing.T) {
	for mode, want := range map[string]string{
		"full": "vulture-check/full/", "changed": "vulture-check/changed/",
		"base": "vulture-check/base/", "files": "vulture-check/files/",
	} {
		run := sarif0108(t, report0108(t, sarifDoc0108(mode)))
		if run.AutomationDetails == nil || run.AutomationDetails.ID != want {
			t.Errorf("mode %s: automationDetails = %+v, want id %q", mode, run.AutomationDetails, want)
		}
	}
	// --types cwe alone, full: the same id, no type list.
	doc := sarifDoc0108("full")
	doc["engines"] = doc["engines"].([]any)[:1]
	doc["findings"] = doc["findings"].([]any)[:2]
	if run := sarif0108(t, report0108(t, doc)); run.AutomationDetails == nil || run.AutomationDetails.ID != "vulture-check/full/" {
		t.Errorf("--types cwe full: automationDetails = %+v, want vulture-check/full/", run.AutomationDetails)
	}
}

func TestSARIFBaselineState_0108(t *testing.T) {
	run := sarif0108(t, report0108(t, withBaseline(sarifDoc0108("full"), 1)))
	for id, want := range map[string]string{"cwe.sql": "new", "cwe.xss": "unchanged", "cbom.rsa": "new"} {
		if got := run.result(t, id).BaselineState; got == nil || *got != want {
			t.Errorf("result %s baselineState = %v, want %q", id, got, want)
		}
	}
}

// Without a baseline block no result has baselineState. Guard, green at RED.
func TestSARIFNoBaselineStateWithoutBaseline_0108(t *testing.T) {
	for _, res := range sarif0108(t, report0108(t, sarifDoc0108("full"))).Results {
		if res.BaselineState != nil {
			t.Errorf("result %s has baselineState %q without a baseline", res.RuleID, *res.BaselineState)
		}
	}
}

func TestSARIFEndLine_0108(t *testing.T) {
	doc := sarifDoc0108("full")
	rows := doc["findings"].([]any)
	rows[1].(map[string]any)["line_end"] = 3 // below line_start 7: no endLine
	rows[2].(map[string]any)["line_start"] = 0
	rows[2].(map[string]any)["line_end"] = 0
	run := sarif0108(t, report0108(t, doc))
	if reg := run.result(t, "cwe.sql").Locations[0].PhysicalLocation.Region; reg == nil || reg.EndLine == nil || *reg.EndLine != 14 || reg.StartLine != 12 {
		t.Errorf("cwe.sql region = %+v, want startLine 12 endLine 14", reg)
	}
	if reg := run.result(t, "cwe.xss").Locations[0].PhysicalLocation.Region; reg == nil || reg.EndLine != nil {
		t.Errorf("cwe.xss region = %+v, want startLine 7 and no endLine", reg)
	}
	if reg := run.result(t, "cbom.rsa").Locations[0].PhysicalLocation.Region; reg != nil {
		t.Errorf("a finding without a line has a region: %+v", reg)
	}
}

func TestSARIFStillOneRunNoSnippet_0108(t *testing.T) {
	r := report0108(t, sarifDoc0108("full"))
	out := render(t, "sarif", r)
	if strings.Contains(out, "snippetMarker0108") || strings.Contains(out, `"snippet"`) {
		t.Errorf("SARIF carries code text:\n%s", out)
	}
	run := sarif0108(t, r)
	if len(run.Results) != 3 || run.AutomationDetails == nil {
		t.Errorf("want one run with 3 results and automationDetails, got %d results, %+v", len(run.Results), run.AutomationDetails)
	}
	sql := sarifDoc0108("full")["findings"].([]any)[0].(map[string]any)
	v2 := v2Of0108(sql)
	if fp := run.result(t, "cwe.sql").PartialFingerprints; fp["vultureFingerprint/v2"] != v2 || fp["vultureFingerprint/v2line"] != v2+":12" {
		t.Errorf("cwe.sql partialFingerprints = %v, want v2 %s and v2line %s:12 kept", fp, v2, v2)
	}
}

// A rule takes its fullDescription and security-severity from its most
// severe finding, whatever the wire order.
func TestSARIFRuleFromItsMostSevereFinding_0108(t *testing.T) {
	low := row0108("cwe.sql", "low", "svc/a.py", 3, "Low one")
	high := row0108("cwe.sql", "high", "svc/b.py", 9, "High one")
	run := sarif0108(t, report0108(t, doc0108("full", "pass", eng0108{typ: "cwe", status: "complete", rows: []map[string]any{low, high}})))
	rule := run.rule(t, "cwe.sql")
	if rule.Properties["security-severity"] != "8.0" || rule.FullDescription == nil || rule.FullDescription.Text != "description of High one" {
		t.Errorf("rule cwe.sql security-severity %#v fullDescription %+v, want 8.0 and the high finding's description",
			rule.Properties["security-severity"], rule.FullDescription)
	}
}

// An audit report (vulture scan) gets none of the check-only fields.
func TestSARIFAuditGetsNoCheckFields_0108(t *testing.T) {
	r, err := report.FromAuditJSON(encodeDoc(t, map[string]any{
		"status": "completed", "types": []string{"cwe"},
		"findings": []any{row0108("cwe.sql", "high", "a.py", 3, "SQL query")},
	}))
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, "sarif", r)
	for _, key := range []string{"automationDetails", "semanticVersion", "fullDescription", "security-severity", "baselineState", "endLine", "markdown"} {
		if strings.Contains(out, key) {
			t.Errorf("audit SARIF holds %q:\n%s", key, out)
		}
	}
	if !strings.Contains(render(t, "sarif", report0108(t, sarifDoc0108("full"))), "automationDetails") {
		t.Errorf("a check report has no automationDetails")
	}
}
