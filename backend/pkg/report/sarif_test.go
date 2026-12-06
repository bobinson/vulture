package report_test

// Feature 0110 RED suite: SARIF 2.1.0 renderer, design §5.13 ("sarif" row and
// the cut rules) and §10.5. Schema validation against the vendored
// sarif-2.1.0.schema.json happens in agents/cbom/tests/e2e/test_schemas.py
// (§10.5, no Go JSON-Schema dependency); here the structure is asserted.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/findingid"
	"github.com/vulture/backend/pkg/report"
)

// GitHub code scanning's per-run result limit (§5.13 [E]).
const sarifMaxResults = 25000

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name  string      `json:"name"`
			Rules []sarifRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifRule struct {
	ID   string `json:"id"`
	Help struct {
		Text string `json:"text"`
	} `json:"help"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI       string `json:"uri"`
				URIBaseID string `json:"uriBaseId"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

func renderSARIF(t *testing.T, r report.Report) (sarifLog, string) {
	t.Helper()
	out := render(t, "sarif", r)
	var log sarifLog
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("sarif output is not JSON: %v", err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("len(runs) = %d, want 1", len(log.Runs))
	}
	return log, out
}

// fixtureFindings is the fixture's findings array, decoded.
func fixtureFindings(t *testing.T, name string) []map[string]any {
	t.Helper()
	raw := fixtureDoc(t, name)["findings"].([]any)
	rows := make([]map[string]any, len(raw))
	for i, f := range raw {
		rows[i] = f.(map[string]any)
	}
	return rows
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func TestSARIFEnvelope(t *testing.T) {
	log, _ := renderSARIF(t, mustFixture(t, "check_changed.json"))
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if !strings.Contains(log.Schema, "sarif") || !strings.Contains(log.Schema, "2.1.0") {
		t.Errorf("$schema = %q, want a SARIF 2.1.0 schema URI", log.Schema)
	}
	if log.Runs[0].Tool.Driver.Name == "" {
		t.Error("runs[0].tool.driver.name is empty")
	}
}

// One rule per check_id; help = recommendation; every result points at one.
func TestSARIFOneRulePerCheckID(t *testing.T) {
	rows := fixtureFindings(t, "check_changed.json")
	log, _ := renderSARIF(t, mustFixture(t, "check_changed.json"))
	run := log.Runs[0]

	wantIDs := map[string]map[string]any{}
	for _, f := range rows {
		wantIDs[str(f, "check_id")] = f
	}
	gotIDs := map[string]sarifRule{}
	for _, rule := range run.Tool.Driver.Rules {
		if _, dup := gotIDs[rule.ID]; dup {
			t.Errorf("rule %q listed twice", rule.ID)
		}
		gotIDs[rule.ID] = rule
	}
	if len(gotIDs) != len(wantIDs) {
		t.Errorf("rules = %d, want %d (one per check_id)", len(gotIDs), len(wantIDs))
	}
	for id, f := range wantIDs {
		rule, ok := gotIDs[id]
		if !ok {
			t.Errorf("no rule for check_id %q", id)
			continue
		}
		rec := str(f, "recommendation")
		if !strings.Contains(rec, "ghp_") && !strings.Contains(rule.Help.Text, rec) {
			t.Errorf("rule %q help = %q, want the recommendation %q", id, rule.Help.Text, rec)
		}
	}
	for _, res := range run.Results {
		if _, ok := gotIDs[res.RuleID]; !ok {
			t.Errorf("result ruleId %q has no rule", res.RuleID)
		}
		if strings.TrimSpace(res.Message.Text) == "" {
			t.Errorf("result %q has an empty message", res.RuleID)
		}
	}
	if len(run.Results) != len(rows) {
		t.Errorf("results = %d, want %d", len(run.Results), len(rows))
	}
}

func TestSARIFLevelMapping(t *testing.T) {
	want := map[string]string{
		"critical": "error",
		"high":     "error",
		"medium":   "warning",
		"low":      "note",
		"info":     "note",
	}
	var rows []map[string]any
	for sev := range want {
		rows = append(rows, finding("cbom.signature."+sev, sev, "lv/"+sev+".go", 7, "Level "+sev))
	}
	log, _ := renderSARIF(t, mustCheck(t, docWithFindings(t, rows)))
	seen := map[string]bool{}
	for _, res := range log.Runs[0].Results {
		sev := strings.TrimPrefix(res.RuleID, "cbom.signature.")
		seen[sev] = true
		if res.Level != want[sev] {
			t.Errorf("severity %s: level = %q, want %q", sev, res.Level, want[sev])
		}
	}
	if len(seen) != len(want) {
		t.Errorf("results cover %d severities, want %d", len(seen), len(want))
	}
}

// Repo-relative URI with uriBaseId %SRCROOT%, startLine, and the
// vultureFingerprint/v2 partial fingerprint from findingid.V2.
func TestSARIFLocationsAndFingerprints(t *testing.T) {
	rows := fixtureFindings(t, "check_changed.json")
	log, _ := renderSARIF(t, mustFixture(t, "check_changed.json"))
	results := log.Runs[0].Results
	if len(results) != len(rows) {
		t.Fatalf("results = %d, want %d", len(results), len(rows))
	}
	byKey := map[string]sarifResult{}
	for _, res := range results {
		if len(res.Locations) != 1 {
			t.Fatalf("result %q has %d locations, want 1", res.RuleID, len(res.Locations))
		}
		loc := res.Locations[0].PhysicalLocation
		uri, err := url.PathUnescape(loc.ArtifactLocation.URI)
		if err != nil {
			t.Fatalf("uri %q: %v", loc.ArtifactLocation.URI, err)
		}
		byKey[fmt.Sprintf("%s|%s|%d", res.RuleID, uri, loc.Region.StartLine)] = res
	}
	for _, f := range rows {
		line := int(f["line_start"].(float64))
		key := fmt.Sprintf("%s|%s|%d", str(f, "check_id"), str(f, "file_path"), line)
		t.Run(key, func(t *testing.T) {
			res, ok := byKey[key]
			if !ok {
				t.Fatalf("no result at %s", key)
			}
			al := res.Locations[0].PhysicalLocation.ArtifactLocation
			if al.URIBaseID != "%SRCROOT%" {
				t.Errorf("uriBaseId = %q, want %%SRCROOT%%", al.URIBaseID)
			}
			if strings.HasPrefix(al.URI, "/") || strings.Contains(al.URI, "://") {
				t.Errorf("uri %q is not repo-relative", al.URI)
			}
			want := findingid.V2(str(f, "check_id"), str(f, "title"), str(f, "file_path"), "",
				str(f, "category"), str(f, "agent_type"), false)
			if got := res.PartialFingerprints["vultureFingerprint/v2"]; got != want {
				t.Errorf("vultureFingerprint/v2 = %q, want findingid.V2 = %q", got, want)
			}
		})
	}
}

// §5.13: "No region.snippet (code text is not uploaded to GitHub; 0108 O7)."
func TestSARIFCarriesNoCode(t *testing.T) {
	_, out := renderSARIF(t, mustFixture(t, "check_changed.json"))
	var tree any
	if err := json.Unmarshal([]byte(out), &tree); err != nil {
		t.Fatal(err)
	}
	if path := findKey(tree, "snippet", "$"); path != "" {
		t.Errorf("sarif carries a snippet at %s", path)
	}
	// Each marker survives textutil masking, so its absence means the
	// snippet was left out, not masked.
	for _, code := range []string{"snippetMarkerXYZ", "-----BEGIN RSA PRIVATE KEY-----", "MinVersion", "onerror"} {
		if strings.Contains(out, code) {
			t.Errorf("sarif carries code text %q", code)
		}
	}
}

func findKey(node any, key, at string) string {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if k == key {
				return at + "." + k
			}
			if p := findKey(child, key, at+"."+k); p != "" {
				return p
			}
		}
	case []any:
		for i, child := range v {
			if p := findKey(child, key, at+"["+strconv.Itoa(i)+"]"); p != "" {
				return p
			}
		}
	}
	return ""
}

// stringsIn collects every string value in a decoded JSON tree.
func stringsIn(node any, out *[]string) {
	switch v := node.(type) {
	case string:
		*out = append(*out, v)
	case map[string]any:
		for _, child := range v {
			stringsIn(child, out)
		}
	case []any:
		for _, child := range v {
			stringsIn(child, out)
		}
	}
}

// §5.13 cut rules: an oversized SARIF is cut to GitHub's 25,000 results per
// run. Cut order: severity (critical first), then file, then line; the tail
// is cut, so the most severe are kept. A visible note gives the number cut and
// points to the json output; the Report the exit code is computed from still
// holds every finding. The rows arrive in reverse order, so only a renderer
// that sorts keeps the right ones.
func TestSARIFCutKeepsMostSevereWithNote(t *testing.T) {
	const total = sarifMaxResults + 123
	const lows = total - 31
	rows := make([]map[string]any, 0, total)
	// Two low rows per file (lines 2 then 1), files in descending order.
	for i := lows - 1; i >= 0; i-- {
		rows = append(rows, finding("cbom.signature.low", "low", fmt.Sprintf("bulk/%05d.go", i/2), 1+i%2, "Bulk"))
	}
	for i := 0; i < 30; i++ {
		rows = append(rows, finding("cbom.signature.high", "high", fmt.Sprintf("zz/high%02d.go", i), 9, "High"))
	}
	rows = append(rows, finding("cbom.key_establishment.critical", "critical", "zz/last.go", 99, "Critical"))

	r := mustCheck(t, docWithFindings(t, rows))
	log, out := renderSARIF(t, r)
	results := log.Runs[0].Results
	if len(results) > sarifMaxResults {
		t.Fatalf("results = %d, over GitHub's %d per run", len(results), sarifMaxResults)
	}
	count := map[string]int{}
	var keptLows []string
	for _, res := range results {
		count[res.RuleID]++
		if res.RuleID == "cbom.signature.low" && len(res.Locations) == 1 {
			loc := res.Locations[0].PhysicalLocation
			keptLows = append(keptLows, fmt.Sprintf("%s:%d", loc.ArtifactLocation.URI, loc.Region.StartLine))
		}
	}
	if count["cbom.key_establishment.critical"] != 1 || count["cbom.signature.high"] != 30 {
		t.Errorf("the cut dropped severe findings: critical=%d high=%d",
			count["cbom.key_establishment.critical"], count["cbom.signature.high"])
	}
	// Within one severity the kept rows are the first by file, then line.
	sort.Strings(keptLows)
	for i, got := range keptLows {
		if want := fmt.Sprintf("bulk/%05d.go:%d", i/2, 1+i%2); got != want {
			t.Fatalf("kept low finding %d is %s, want %s (cut by severity, then file, then line)", i, got, want)
		}
	}
	cut := total - len(results)
	if cut < 123 {
		t.Fatalf("cut = %d, want at least 123", cut)
	}
	var tree any
	if err := json.Unmarshal([]byte(out), &tree); err != nil {
		t.Fatal(err)
	}
	var all []string
	stringsIn(tree, &all)
	if !hasCutNote(all, cut) {
		t.Errorf("no note in the SARIF gives the %d cut findings and points to the json output", cut)
	}
	if len(r.Findings) != total {
		t.Errorf("Report holds %d findings after rendering, want all %d", len(r.Findings), total)
	}
}

// numberForms is n as a reader may see it: 25123 or 25,123.
func numberForms(n int) []string {
	plain := strconv.Itoa(n)
	if n < 1000 {
		return []string{plain}
	}
	var b strings.Builder
	for i, c := range plain {
		if i > 0 && (len(plain)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return []string{plain, b.String()}
}

// cutNoteIn reports whether s gives the number cut (as a whole number) and
// names json. A bare URI (the $schema, an informationUri) is never the note.
func cutNoteIn(s string, cut int) bool {
	bareURI := strings.Contains(s, "://") && !strings.ContainsAny(strings.TrimSpace(s), " \t")
	if bareURI || !strings.Contains(strings.ToLower(s), "json") {
		return false
	}
	for _, form := range numberForms(cut) {
		if regexp.MustCompile(`(^|[^0-9,])` + regexp.QuoteMeta(form) + `($|[^0-9,])`).MatchString(s) {
			return true
		}
	}
	return false
}

func hasCutNote(values []string, cut int) bool {
	for _, s := range values {
		if cutNoteIn(s, cut) {
			return true
		}
	}
	return false
}

// Below the limit nothing is cut.
func TestSARIFNoCutBelowLimit(t *testing.T) {
	log, _ := renderSARIF(t, mustFixture(t, "check_changed.json"))
	if got := len(log.Runs[0].Results); got != 5 {
		t.Errorf("results = %d, want 5", got)
	}
}
