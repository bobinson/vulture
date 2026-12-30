package report_test

// Feature 0108 S13 (design §5.6, Q1): every format shows a site that cwe and
// cbom both report once, on the shown row, and names both engines.
//   - text: the line under the row is
//     `found by: cwe (<check_id>, <SEVERITY>), cbom (<check_id>, <SEVERITY>)`;
//     the findings line adds `N site(s) reported by more than one engine`.
//   - md: one table row for the site, holding the same list; the findings
//     line adds the same count.
//   - html: one finding block for the site; its text holds the same list.
//   - sarif: one result; properties.vultureEngines are the engine names and
//     properties.vultureFoldedResults each folded row's ruleId, level and
//     vultureFingerprint/v2, the shown row first; partialFingerprints are
//     the shown row's.
//   - github, gitlab: the message ends `(also reported by cbom: <check_id>)`;
//     gitlab's fingerprint is the shown row's.
//   - junit: the testcase is in the shown row's engine suite and its
//     <properties> name every engine and check.
// A report with nothing to fold renders as before (guard).

import (
	"encoding/json"
	"encoding/xml"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// foldedDoc0108 is the folded pair (cwe gated at high, its row blocking;
// cbom alert-only) plus one cwe row alone at its site.
func foldedDoc0108() map[string]any {
	other := foldRow0108("cwe.crypto.weak_hash", "medium", "app/hash.py", 3, "Weak hash", "CWE-328")
	return pairDoc0108("high", []map[string]any{blocking0108(foldCWE0108("high")), other}, []map[string]any{foldCBOM0108("high")})
}

// foundBy0108 is the list text, md and html show for the folded pair.
const foundBy0108 = "found by: cwe (" + foldCWEID0108 + ", HIGH), cbom (" + foldCBOMID0108 + ", HIGH)"

// alsoReported0108 ends the github and gitlab message of the shown row.
const alsoReported0108 = "(also reported by cbom: " + foldCBOMID0108 + ")"

// sitesNote0108 matches the count the text and md findings line adds.
var sitesNote0108 = regexp.MustCompile(`\b1 sites? reported by more than one engine\b`)

func TestFoldText_0108(t *testing.T) {
	out := render(t, "text", report0108(t, foldedDoc0108()))
	rows := rowsOf0108(t, out, foldPath0108)
	if len(rows) != 1 {
		t.Fatalf("file %s has %d rows, want the one shown row:\n%s", foldPath0108, len(rows), out)
	}
	if _, sev, id, _ := rowFields0108(rows[0]); id != foldCWEID0108 || sev != "HIGH" {
		t.Errorf("shown row = %q, want the cwe row %s HIGH", rows[0], foldCWEID0108)
	}
	if got := nextLine0108(t, out, rows[0]); got != foundBy0108 {
		t.Errorf("line under the shown row = %q, want %q", got, foundBy0108)
	}
	if n := strings.Count(out, "found by: "); n != 1 {
		t.Errorf("text has %d found-by lines, want 1:\n%s", n, out)
	}
	if line := lineWith(t, out, "Findings: "); !sitesNote0108.MatchString(line) {
		t.Errorf("findings line = %q, want it to add %q", line, "1 site(s) reported by more than one engine")
	}
}

func TestFoldMD_0108(t *testing.T) {
	out := render(t, "md", report0108(t, foldedDoc0108()))
	var siteRows []string
	for _, l := range lines0108(out) {
		if strings.HasPrefix(l, "| ") && strings.Contains(l, foldPath0108+":12") {
			siteRows = append(siteRows, l)
		}
	}
	if len(siteRows) != 1 {
		t.Fatalf("md has %d table rows at %s:12, want 1:\n%s", len(siteRows), foldPath0108, out)
	}
	row := siteRows[0]
	for _, want := range []string{"found by:", "cwe (", "cbom (", foldCWEID0108, foldCBOMID0108, "HIGH"} {
		if !strings.Contains(row, want) {
			t.Errorf("the site's md row lacks %q: %q", want, row)
		}
	}
	if strings.Index(row, foldCWEID0108) > strings.Index(row, "cbom (") {
		t.Errorf("the md row names cbom before the shown cwe row: %q", row)
	}
	if n := strings.Count(out, "found by:"); n != 1 {
		t.Errorf("md says found by %d times, want 1:\n%s", n, out)
	}
	if line := lineWith(t, out, "Findings: "); !sitesNote0108.MatchString(line) {
		t.Errorf("md findings line = %q, want it to add the sites count", line)
	}
}

func TestFoldHTML_0108(t *testing.T) {
	out := render(t, "html", report0108(t, foldedDoc0108()))
	if n := strings.Count(out, `<div class="f">`); n != 2 {
		t.Errorf("html has %d finding blocks, want 2 (the shown row and the other row):\n%s", n, out)
	}
	text := visibleText(out)
	if strings.Count(text, foundBy0108) != 1 {
		t.Errorf("html text does not hold %q once:\n%s", foundBy0108, text)
	}
	// The list sits in the shown row's block, after its title.
	_, block, _ := strings.Cut(text, "Inadequate encryption key strength")
	if !strings.Contains(block, foundBy0108) {
		t.Errorf("the found-by list is not in the shown row's block:\n%s", text)
	}
}

// sarifFold0108 is a SARIF result with the properties the fold adds.
type sarifFold0108 struct {
	sarifResult0108
	Properties struct {
		Engines []string            `json:"vultureEngines"`
		Folded  []map[string]string `json:"vultureFoldedResults"`
	} `json:"properties"`
}

func sarifFoldResults0108(t *testing.T, r report.Report) []sarifFold0108 {
	t.Helper()
	var log struct {
		Runs []struct {
			Results []sarifFold0108 `json:"results"`
		} `json:"runs"`
	}
	decodeJSON(t, "sarif", render(t, "sarif", r), &log)
	if len(log.Runs) != 1 {
		t.Fatalf("SARIF has %d runs, want 1", len(log.Runs))
	}
	return log.Runs[0].Results
}

func TestFoldSARIF_0108(t *testing.T) {
	doc := foldedDoc0108()
	cwe, cbom := foldCWE0108("high"), foldCBOM0108("high")
	results := sarifFoldResults0108(t, report0108(t, doc))
	if len(results) != 2 {
		t.Fatalf("SARIF has %d results, want 2 (one for the folded site)", len(results))
	}
	var site *sarifFold0108
	for i, res := range results {
		switch res.RuleID {
		case foldCBOMID0108:
			t.Errorf("SARIF has a result of the folded cbom row")
		case foldCWEID0108:
			site = &results[i]
		default:
			if len(res.Properties.Engines) != 0 || len(res.Properties.Folded) != 0 {
				t.Errorf("result %s, alone at its site, has fold properties %+v", res.RuleID, res.Properties)
			}
		}
	}
	if site == nil {
		t.Fatalf("SARIF has no result of the shown cwe row")
	}
	if !slices.Equal(site.Properties.Engines, []string{"cwe", "cbom"}) {
		t.Errorf("vultureEngines = %q, want [cwe cbom]", site.Properties.Engines)
	}
	want := []map[string]string{
		{"ruleId": foldCWEID0108, "level": "error", "vultureFingerprint/v2": v2Of0108(cwe)},
		{"ruleId": foldCBOMID0108, "level": "error", "vultureFingerprint/v2": v2Of0108(cbom)},
	}
	if !slices.EqualFunc(site.Properties.Folded, want, maps.Equal) {
		t.Errorf("vultureFoldedResults = %v, want %v", site.Properties.Folded, want)
	}
	if got := site.PartialFingerprints["vultureFingerprint/v2"]; got != v2Of0108(cwe) {
		t.Errorf("partialFingerprints v2 = %q, want the shown cwe row's %q", got, v2Of0108(cwe))
	}
}

func TestFoldGitHub_0108(t *testing.T) {
	lines := githubOf(t, report0108(t, foldedDoc0108()))
	var site []ghLine0108
	for _, l := range lines {
		if l.prop("title") == foldCBOMID0108 {
			t.Errorf("github has an annotation of the folded cbom row: %+v", l)
		}
		if l.prop("title") == foldCWEID0108 {
			site = append(site, l)
		}
	}
	if len(site) != 1 {
		t.Fatalf("github has %d annotations of the shown cwe row, want 1: %+v", len(site), lines)
	}
	if !strings.HasSuffix(site[0].data, " "+alsoReported0108) {
		t.Errorf("github message = %q, want it to end %q", site[0].data, alsoReported0108)
	}
}

func TestFoldGitLab_0108(t *testing.T) {
	rows := gitlabRows(t, report0108(t, foldedDoc0108()))
	if len(rows) != 2 {
		t.Fatalf("gitlab has %d issues, want 2", len(rows))
	}
	var site []gitlab0108
	for _, row := range rows {
		if row.CheckName == foldCBOMID0108 {
			t.Errorf("gitlab has an issue of the folded cbom row: %+v", row)
		}
		if row.CheckName == foldCWEID0108 {
			site = append(site, row)
		}
	}
	if len(site) != 1 {
		t.Fatalf("gitlab has %d issues of the shown cwe row, want 1", len(site))
	}
	if !strings.HasSuffix(site[0].Description, " "+alsoReported0108) {
		t.Errorf("gitlab description = %q, want it to end %q", site[0].Description, alsoReported0108)
	}
	if want := v2Of0108(foldCWE0108("high")) + ":0"; site[0].Fingerprint != want {
		t.Errorf("gitlab fingerprint = %q, want the shown cwe row's %q", site[0].Fingerprint, want)
	}
}

// junitProps0108 decodes a testcase with its properties.
type junitProps0108 struct {
	Name       string `xml:"name,attr"`
	Properties []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"properties>property"`
	Failure *struct{} `xml:"failure"`
}

type junitPropSuites0108 struct {
	Suites []struct {
		Name  string           `xml:"name,attr"`
		Cases []junitProps0108 `xml:"testcase"`
	} `xml:"testsuite"`
}

func TestFoldJUnit_0108(t *testing.T) {
	out := render(t, "junit", report0108(t, foldedDoc0108()))
	var s junitPropSuites0108
	if err := xml.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("junit does not parse: %v\n%s", err, out)
	}
	caseName := foldCWEID0108 + ":12"
	var found []junitProps0108
	for _, su := range s.Suites {
		for _, c := range su.Cases {
			if c.Name == foldCBOMID0108+":12" {
				t.Errorf("suite %s has a testcase of the folded cbom row", su.Name)
			}
			if c.Name != caseName {
				continue
			}
			if su.Name != "vulture.cwe" {
				t.Errorf("the shown row's testcase is in suite %s, want vulture.cwe", su.Name)
			}
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("junit has %d testcases %q, want 1:\n%s", len(found), caseName, out)
	}
	var props []string
	for _, p := range found[0].Properties {
		props = append(props, p.Name+"="+p.Value)
	}
	joined := strings.Join(props, " ")
	for _, want := range []string{"cwe", "cbom", foldCWEID0108, foldCBOMID0108} {
		if !strings.Contains(joined, want) {
			t.Errorf("testcase properties %q do not name %q", props, want)
		}
	}
	if found[0].Failure == nil {
		t.Errorf("the shown row blocks, but its testcase is not a failure")
	}
}

// Hostile text in a folded row's check_id or title never reaches an output
// raw: Prepare cleans the folded rows' identities too.
func TestFoldedIdentityIsSanitized_0108(t *testing.T) {
	cbom := foldCBOM0108("high")
	cbom["check_id"] = "cbom.rsa\x1b[2J\u202e\nevil"
	cbom["title"] = "RSA\x1b[31m\u202e\nkey"
	r := report0108(t, pairDoc0108("high", []map[string]any{blocking0108(foldCWE0108("high"))}, []map[string]any{cbom}))
	if text := render(t, "text", r); !strings.Contains(text, "found by: cwe (") {
		t.Fatalf("no fold to check:\n%s", text)
	}
	for _, format := range formats0108 {
		out := render(t, format, r)
		if strings.ContainsAny(out, "\x1b\u202e") {
			t.Errorf("%s output holds an escape or bidi rune:\n%q", format, out)
		}
		if strings.Contains(out, "\nevil") {
			t.Errorf("%s output holds the check_id's raw line break:\n%q", format, out)
		}
	}
}

// green at RED (guard): a fold never hides a new row. Both gates apply
// (--exit-on high), cwe's row is in the baseline and cbom's row is new and
// blocks. Registry order would show the cwe row, which the human and
// annotation formats leave out as a baseline row: the new cbom row must
// still be seen there, as its own row or named on the shown row.
func TestFoldNeverHidesANewRow_0108(t *testing.T) {
	doc := withBaseline(doc0108("full", "blocked",
		eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{foldCWE0108("high")}},
		eng0108{typ: "cbom", status: "complete", exitOn: "high", rows: []map[string]any{blocking0108(foldCBOM0108("high"))}}), 0)
	r := report0108(t, doc)
	for _, format := range []string{"text", "md", "html", "github", "gitlab"} {
		if out := render(t, format, r); !strings.Contains(out, foldCBOMID0108) {
			t.Errorf("%s output does not show the new cbom row %s:\n%s", format, foldCBOMID0108, out)
		}
	}
}

// green at RED (guard): a check report with nothing to fold renders no fold
// text in any format.
func TestNoFoldNoFoldText_0108(t *testing.T) {
	r := report0108(t, pairDoc0108("high",
		[]map[string]any{foldCWE0108("high")},
		[]map[string]any{foldRow0108(foldCBOMID0108, "high", "app/other.py", 4, "RSA-1024 key", "CWE-326")}))
	for _, format := range formats0108 {
		out := render(t, format, r)
		for _, word := range []string{"found by", "more than one engine", "also reported by", "vultureEngines", "vultureFoldedResults"} {
			if strings.Contains(out, word) {
				t.Errorf("%s output of a report with nothing to fold holds %q", format, word)
			}
		}
	}
}

// green at RED (guard): Engines never reaches the wire.
func TestEnginesNotOnTheWire_0108(t *testing.T) {
	f := report.Finding{CheckID: "cwe.a", Engines: []report.EngineHit{{Engine: "cwe", CheckID: "cwe.a"}}}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "Engines") || strings.Contains(string(b), "engines") {
		t.Errorf("a Finding's JSON holds its Engines: %s", b)
	}
}
