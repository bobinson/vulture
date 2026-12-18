package report_test

// Feature 0108 S8: helpers shared by the S8 report tests (the *_0108_test.go
// files of package report_test). Every report is built as vulture-check/1
// JSON and read with FromCheckJSON, as the frozen 0110 suite does, so the
// tests use only the fixed interface (plan "Interfaces fixed across slices").

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// formats0108 are every format Render owns after S8.
var formats0108 = []string{"text", "sarif", "html", "md", "github", "gitlab", "junit"}

// severities0108 are the five known severities, most severe first.
var severities0108 = []string{"critical", "high", "medium", "low", "info"}

// blockKey marks a test row as one of blocking_rows; doc0108 removes it.
const blockKey = "_blocks"

// row0108 is one finding row. Its agent_type is the check_id's first part,
// its category CWE-79 unless the caller changes it.
func row0108(checkID, severity, path string, line int, title string) map[string]any {
	agent, _, _ := strings.Cut(checkID, ".")
	return map[string]any{
		"check_id":       checkID,
		"agent_type":     agent,
		"title":          title,
		"description":    "description of " + title,
		"severity":       severity,
		"category":       "CWE-79",
		"file_path":      path,
		"line_start":     line,
		"line_end":       line,
		"code_snippet":   "",
		"recommendation": "recommendation for " + checkID,
		"references":     []string{},
	}
}

// blocking0108 marks row as a row that blocks and returns it.
func blocking0108(row map[string]any) map[string]any {
	row[blockKey] = true
	return row
}

// eng0108 is one engine block and its rows, in wire order.
type eng0108 struct {
	typ, status string
	exitOn      any // a severity name, or nil
	rows        []map[string]any
	noSummary   bool
	errors      []string
	inventory   map[string]any
}

// summary0108 is the engines[].summary the runner writes for e.
func summary0108(e eng0108) map[string]any {
	by := map[string]any{}
	for _, s := range severities0108 {
		by[s] = 0
	}
	blocking := 0
	paths := map[any]bool{}
	for _, r := range e.rows {
		if sev := strings.ToLower(fmt.Sprint(r["severity"])); by[sev] != nil {
			by[sev] = by[sev].(int) + 1
		}
		if r[blockKey] == true {
			blocking++
		}
		paths[r["file_path"]] = true
	}
	return map[string]any{
		"findings": len(e.rows), "by_severity": by, "blocking": blocking,
		"scanned": len(paths), "outside_file_set": 0,
	}
}

// doc0108 is a vulture-check/1 document: the engines in order, their rows
// in engine order as findings, blocking_rows from the marked rows, each
// engine's summary unless noSummary.
func doc0108(mode, verdict string, engines ...eng0108) map[string]any {
	findings := []any{}
	blockingRows := []any{}
	blocks := []any{}
	for _, e := range engines {
		block := map[string]any{"type": e.typ, "status": e.status, "errors": stringsAny(e.errors), "exit_on": e.exitOn}
		if !e.noSummary {
			block["summary"] = summary0108(e)
		}
		block["inventory"] = e.inventory
		if e.inventory == nil {
			block["inventory"] = map[string]any{}
		}
		blocks = append(blocks, block)
		for _, r := range e.rows {
			if r[blockKey] == true {
				blockingRows = append(blockingRows, len(findings))
			}
			row := map[string]any{}
			for k, v := range r {
				if k != blockKey {
					row[k] = v
				}
			}
			findings = append(findings, row)
		}
	}
	return map[string]any{
		"schema": "vulture-check/1", "tool_version": "1.4.0", "verdict": verdict, "exit_on": nil,
		"selection": map[string]any{"mode": mode}, "files_selected": 9, "scanned": []any{},
		"not_scanned": []any{}, "engines": blocks, "files_skipped": 0, "findings": findings,
		"blocking_rows": blockingRows,
	}
}

func stringsAny(list []string) []any {
	out := make([]any, 0, len(list))
	for _, s := range list {
		out = append(out, s)
	}
	return out
}

// report0108 encodes doc and reads it with FromCheckJSON.
func report0108(t *testing.T, doc map[string]any) report.Report {
	t.Helper()
	return mustCheck(t, encodeDoc(t, doc))
}

// withBaseline adds a baseline block to doc and marks findings[i].baseline
// true for every i in matched, false for the others.
func withBaseline(doc map[string]any, matched ...int) map[string]any {
	set := map[int]bool{}
	for _, i := range matched {
		set[i] = true
	}
	rows := doc["findings"].([]any)
	for i, r := range rows {
		r.(map[string]any)["baseline"] = set[i]
	}
	doc["baseline"] = map[string]any{"path": "baseline.json", "matched": len(set), "new": len(rows) - len(set), "stale": nil}
	return doc
}

// renderOK renders r in format with Render; the test fails on an error.
func renderOK(t *testing.T, format string, r report.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := report.Render(&buf, format, r); err != nil {
		t.Fatalf("Render(%s): %v", format, err)
	}
	return buf.String()
}

// colourText renders r as text through RenderText with colour on or off.
func colourText(t *testing.T, r report.Report, color bool) string {
	t.Helper()
	var buf bytes.Buffer
	if err := report.RenderText(&buf, r, report.TextOptions{Color: color}); err != nil {
		t.Fatalf("RenderText(Color %v): %v", color, err)
	}
	return buf.String()
}

// lines0108 splits out into its lines, without the empty last one.
func lines0108(out string) []string {
	return strings.Split(strings.TrimRight(out, "\n"), "\n")
}

// lineWith is the one line of out that holds needle; the test fails when
// none or more than one does.
func lineWith(t *testing.T, out, needle string) string {
	t.Helper()
	var found []string
	for _, l := range lines0108(out) {
		if strings.Contains(l, needle) {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one line holding %q, got %d in:\n%s", needle, len(found), out)
	}
	return found[0]
}

// linesStarting are the lines of out that start with prefix.
func linesStarting(out, prefix string) []string {
	var found []string
	for _, l := range lines0108(out) {
		if strings.HasPrefix(l, prefix) {
			found = append(found, l)
		}
	}
	return found
}

// noScanWords matches the two phrases a per-engine summary never says
// (frozen partly_scanned_0110_test.go:46-47).
var noScanWords = regexp.MustCompile(`(?i)not scanned|partly scanned`)

// decodeJSON decodes out into v; the test fails when it is not JSON.
func decodeJSON(t *testing.T, label, out string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("%s is not the JSON it should be: %v\n%s", label, err, out)
	}
}

// --- rendered formats, decoded --------------------------------------------------

type text0108 struct {
	Text string `json:"text"`
}

type sarifRule0108 struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	ShortDescription text0108  `json:"shortDescription"`
	FullDescription  *text0108 `json:"fullDescription"`
	Help             struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown"`
	} `json:"help"`
	Properties map[string]any `json:"properties"`
}

type sarifRegion0108 struct {
	StartLine int  `json:"startLine"`
	EndLine   *int `json:"endLine"`
}

type sarifResult0108 struct {
	RuleID        string   `json:"ruleId"`
	Level         string   `json:"level"`
	Message       text0108 `json:"message"`
	BaselineState *string  `json:"baselineState"`
	Locations     []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region *sarifRegion0108 `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

type sarifRun0108 struct {
	Tool struct {
		Driver struct {
			Name            string          `json:"name"`
			SemanticVersion *string         `json:"semanticVersion"`
			InformationURI  string          `json:"informationUri"`
			Rules           []sarifRule0108 `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	AutomationDetails *struct {
		ID string `json:"id"`
	} `json:"automationDetails"`
	Results []sarifResult0108 `json:"results"`
}

// sarif0108 renders r as SARIF and returns its one run.
func sarif0108(t *testing.T, r report.Report) sarifRun0108 {
	t.Helper()
	var log struct {
		Runs []sarifRun0108 `json:"runs"`
	}
	decodeJSON(t, "sarif", renderOK(t, "sarif", r), &log)
	if len(log.Runs) != 1 {
		t.Fatalf("SARIF has %d runs, want 1", len(log.Runs))
	}
	return log.Runs[0]
}

// rule is the run's rule with id; the test fails when there is none.
func (run sarifRun0108) rule(t *testing.T, id string) sarifRule0108 {
	t.Helper()
	for _, r := range run.Tool.Driver.Rules {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("SARIF has no rule %q", id)
	return sarifRule0108{}
}

// result is the run's one result of rule id; the test fails otherwise.
func (run sarifRun0108) result(t *testing.T, id string) sarifResult0108 {
	t.Helper()
	var found []sarifResult0108
	for _, r := range run.Results {
		if r.RuleID == id {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("SARIF has %d results of rule %q, want 1", len(found), id)
	}
	return found[0]
}

// tags0108 is the rule's properties.tags as strings, nil without any.
func tags0108(rule sarifRule0108) []string {
	list, _ := rule.Properties["tags"].([]any)
	var out []string
	for _, v := range list {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

type junitMsg0108 struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

type junitCase0108 struct {
	Classname string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitMsg0108 `xml:"failure"`
	Skipped   *junitMsg0108 `xml:"skipped"`
	Error     *junitMsg0108 `xml:"error"`
}

type junitSuite0108 struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Errors   int             `xml:"errors,attr"`
	Skipped  int             `xml:"skipped,attr"`
	Cases    []junitCase0108 `xml:"testcase"`
}

type junitSuites0108 struct {
	XMLName xml.Name         `xml:"testsuites"`
	Suites  []junitSuite0108 `xml:"testsuite"`
}

// junit0108 renders r as JUnit XML and decodes it.
func junit0108(t *testing.T, r report.Report) (junitSuites0108, string) {
	t.Helper()
	out := renderOK(t, "junit", r)
	var s junitSuites0108
	if err := xml.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("junit output does not parse as <testsuites>: %v\n%s", err, out)
	}
	return s, out
}

// suite is the suite named name; the test fails when there is none.
func (s junitSuites0108) suite(t *testing.T, name string) junitSuite0108 {
	t.Helper()
	for _, su := range s.Suites {
		if su.Name == name {
			return su
		}
	}
	t.Fatalf("junit has no suite %q (suites %v)", name, s.names())
	return junitSuite0108{}
}

func (s junitSuites0108) names() []string {
	var out []string
	for _, su := range s.Suites {
		out = append(out, su.Name)
	}
	return out
}

// testcase is the case named name in suite; the test fails otherwise.
func (su junitSuite0108) testcase(t *testing.T, name string) junitCase0108 {
	t.Helper()
	for _, c := range su.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("suite %q has no testcase %q", su.Name, name)
	return junitCase0108{}
}

type gitlab0108 struct {
	Description string `json:"description"`
	CheckName   string `json:"check_name"`
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	Location    struct {
		Path  string `json:"path"`
		Lines struct {
			Begin int `json:"begin"`
		} `json:"lines"`
	} `json:"location"`
}

// gitlabRows renders r as GitLab Code Quality JSON and decodes the array.
func gitlabRows(t *testing.T, r report.Report) []gitlab0108 {
	t.Helper()
	var rows []gitlab0108
	decodeJSON(t, "gitlab", renderOK(t, "gitlab", r), &rows)
	return rows
}

// gitlabRow is the one row whose description is desc.
func gitlabRow(t *testing.T, rows []gitlab0108, desc string) gitlab0108 {
	t.Helper()
	var found []gitlab0108
	for _, r := range rows {
		if r.Description == desc {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one gitlab row %q, got %d in %+v", desc, len(found), rows)
	}
	return found[0]
}

// ghLine0108 is one GitHub workflow command line: ::cmd props::data.
type ghLine0108 struct {
	cmd, props, data string
}

// githubLines parses every line of out as a workflow command; the test
// fails on a line that is not one.
func githubLines(t *testing.T, out string) []ghLine0108 {
	t.Helper()
	var cmds []ghLine0108
	for _, l := range lines0108(out) {
		if l == "" && out == "" {
			continue
		}
		rest, ok := strings.CutPrefix(l, "::")
		head, data, found := strings.Cut(rest, "::")
		if !ok || !found {
			t.Fatalf("github line is not a workflow command: %q", l)
		}
		cmd, props, _ := strings.Cut(head, " ")
		cmds = append(cmds, ghLine0108{cmd: cmd, props: props, data: data})
	}
	return cmds
}

// prop is the value of the property name; "" when absent.
func (g ghLine0108) prop(name string) string {
	for _, kv := range strings.Split(g.props, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// githubOf renders r as github and parses it.
func githubOf(t *testing.T, r report.Report) []ghLine0108 {
	t.Helper()
	return githubLines(t, renderOK(t, "github", r))
}

// countCmd counts the lines with command cmd and properties (an
// annotation, not the overflow line).
func countCmd(lines []ghLine0108, cmd string) int {
	n := 0
	for _, l := range lines {
		if l.cmd == cmd && l.props != "" {
			n++
		}
	}
	return n
}

// overflow0108 are the ::notice:: lines with no properties.
func overflow0108(lines []ghLine0108) []ghLine0108 {
	var out []ghLine0108
	for _, l := range lines {
		if l.cmd == "notice" && l.props == "" {
			out = append(out, l)
		}
	}
	return out
}
