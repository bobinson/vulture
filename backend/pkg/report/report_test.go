package report_test

// Feature 0110 RED suite, design §5.13 (renderer rules) and §10.5 (one test
// per command × format cell). These tests drive backend/pkg/report through
// its fixed interface only (plan "Interfaces"): FromCheckJSON, FromAuditJSON,
// Render and the Report fields. The Finding, Engine and NotScanned element
// types are never built by hand, because the plan does not fix their fields:
// every report comes from vulture-check/1 JSON (§5.14).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// The four formats Render owns (json is the raw vulture-check/1 bytes).
var renderFormats = []string{"text", "sarif", "html", "md"}

// Strings from the fixtures that must never reach any rendered output
// (§5.13 "Masking", §10.5 "a fake AWS key and a PEM body ... masked in every format").
var fixtureSecrets = []string{
	"AKIAIOSFODNN7EXAMPLE",
	"MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
	"ghp_abcdefghijklmnopqrstuvwxyz0123",
}

// The sentence §5.10 fixes for a run with no in-scope item.
const noInScopeSentence = "No key-establishment, signature, certificate or TLS use found"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// fixtureDoc decodes a fixture so a test can change it before rendering.
func fixtureDoc(t *testing.T, name string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(readFixture(t, name), &doc); err != nil {
		t.Fatalf("decode fixture %s: %v", name, err)
	}
	return doc
}

func encodeDoc(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode doc: %v", err)
	}
	return b
}

func mustCheck(t *testing.T, b []byte) report.Report {
	t.Helper()
	r, err := report.FromCheckJSON(b)
	if err != nil {
		t.Fatalf("FromCheckJSON: %v", err)
	}
	return r
}

func mustFixture(t *testing.T, name string) report.Report {
	t.Helper()
	return mustCheck(t, readFixture(t, name))
}

func render(t *testing.T, format string, r report.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := report.Render(&buf, format, r); err != nil {
		t.Fatalf("Render(%s): %v", format, err)
	}
	return buf.String()
}

// finding builds one vulture-check/1 finding row.
func finding(checkID, severity, file string, line int, title string) map[string]any {
	return map[string]any{
		"check_id":       checkID,
		"agent_type":     "cbom",
		"title":          title,
		"description":    "description of " + title,
		"severity":       severity,
		"category":       "pqc.signature",
		"file_path":      file,
		"line_start":     line,
		"line_end":       line,
		"code_snippet":   "",
		"recommendation": "recommendation for " + checkID,
		"references":     []string{"cbom:ref-" + checkID},
	}
}

// docWithFindings is the change-set fixture with its findings replaced.
func docWithFindings(t *testing.T, rows []map[string]any) []byte {
	t.Helper()
	doc := fixtureDoc(t, "check_changed.json")
	list := make([]any, len(rows))
	for i, f := range rows {
		list[i] = f
	}
	doc["findings"] = list
	return encodeDoc(t, doc)
}

var tagPattern = regexp.MustCompile(`(?s)<[^>]*>`)
var spacePattern = regexp.MustCompile(`\s+`)

// headPattern drops the <head> (page title, CSS) so wording and ordering
// checks look only at what the page body shows.
var headPattern = regexp.MustCompile(`(?is)<head\b.*?</head>`)

// visibleText is the HTML body with tags dropped, entities decoded and white
// space collapsed, so wording checks do not depend on markup.
func visibleText(page string) string {
	s := headPattern.ReplaceAllString(page, " ")
	s = tagPattern.ReplaceAllString(s, " ")
	return strings.TrimSpace(spacePattern.ReplaceAllString(html.UnescapeString(s), " "))
}

// readable is the output as a reader sees it, for wording checks in any of
// text, md and html.
func readable(format, out string) string {
	if format == "html" {
		return visibleText(out)
	}
	return spacePattern.ReplaceAllString(strings.ReplaceAll(out, "`", ""), " ")
}

func TestFromCheckJSONReadsVultureCheck1(t *testing.T) {
	cases := []struct {
		fixture        string
		verdict, scope string
		findings       int
		notScanned     int
	}{
		{"check_changed.json", "pass", "changed-files", 5, 2},
		{"check_full.json", "pass", "full", 5, 2},
		{"check_full_empty.json", "pass", "full", 0, 2},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			r := mustFixture(t, tc.fixture)
			if r.Verdict != tc.verdict {
				t.Errorf("Verdict = %q, want %q", r.Verdict, tc.verdict)
			}
			if r.Scope != tc.scope {
				t.Errorf("Scope = %q, want %q", r.Scope, tc.scope)
			}
			if len(r.Findings) != tc.findings {
				t.Errorf("len(Findings) = %d, want %d", len(r.Findings), tc.findings)
			}
			if len(r.NotScanned) != tc.notScanned {
				t.Errorf("len(NotScanned) = %d, want %d", len(r.NotScanned), tc.notScanned)
			}
			if len(r.Engines) != 1 {
				t.Errorf("len(Engines) = %d, want 1", len(r.Engines))
			}
			if got := r.Readiness["scope"]; got != tc.scope {
				t.Errorf("Readiness[scope] = %v, want %q", got, tc.scope)
			}
			if got := r.Readiness["status"]; got != "complete" {
				t.Errorf("Readiness[status] = %v, want complete", got)
			}
			if r.Truncated != 0 {
				t.Errorf("Truncated = %d before any rendering, want 0", r.Truncated)
			}
		})
	}
}

func TestFromCheckJSONVerdicts(t *testing.T) {
	for _, verdict := range []string{"pass", "blocked", "no_files", "error"} {
		t.Run(verdict, func(t *testing.T) {
			doc := fixtureDoc(t, "check_changed.json")
			doc["verdict"] = verdict
			if got := mustCheck(t, encodeDoc(t, doc)).Verdict; got != verdict {
				t.Errorf("Verdict = %q, want %q", got, verdict)
			}
		})
	}
}

func TestFromCheckJSONRejectsAnythingButVultureCheck1(t *testing.T) {
	withSchema := func(v any) []byte {
		doc := fixtureDoc(t, "check_changed.json")
		doc["schema"] = v
		return encodeDoc(t, doc)
	}
	noSchema := fixtureDoc(t, "check_changed.json")
	delete(noSchema, "schema")
	// The 0098 CWE offline report (agents/cwe/cwe_agent/offline.py
	// _report_json, JSON_SCHEMA = 1) is a different document.
	cwe0098 := encodeDoc(t, map[string]any{
		"schema": 1, "root": "/repo", "severity": "high", "findings": []any{},
		"blocking": []any{}, "errors": []any{}, "scanned": []any{}, "not_scanned": []any{},
		"outside_root": []any{},
	})
	cases := map[string][]byte{
		"later schema":      withSchema("vulture-check/2"),
		"bare name":         withSchema("vulture-check"),
		"cwe 0098 report":   cwe0098,
		"schema as number":  withSchema(1),
		"schema as string":  withSchema("1"),
		"schema upper case": withSchema("VULTURE-CHECK/1"),
		"schema empty":      withSchema(""),
		"schema missing":    encodeDoc(t, noSchema),
		"not json":          []byte("Traceback (most recent call last):"),
		"empty input":       {},
		"json null":         []byte("null"),
		"json array":        []byte(`[{"schema":"vulture-check/1"}]`),
		"truncated json":    readFixture(t, "check_changed.json")[:200],
		"schema with space": withSchema(" vulture-check/1"),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := report.FromCheckJSON(b); err == nil {
				t.Fatalf("FromCheckJSON accepted %s", name)
			}
		})
	}
}

func TestFromAuditJSON(t *testing.T) {
	audit := map[string]any{
		"id":             "11111111-2222-3333-4444-555555555555",
		"status":         "completed",
		"types":          []string{"cbom"},
		"findings_count": 2,
		"scores":         map[string]int{"cbom": 50},
		"pqc_readiness": map[string]any{
			"status": "complete", "scope": "full", "in_scope_total": 2, "ready": 1, "not_ready": 1,
		},
		"findings": []any{
			finding("cbom.key_establishment.rsa", "high", "a/b.go", 3, "RSA-2048 key generation"),
			finding("cbom.signature.ecdsa", "medium", "a/c.go", 9, "ECDSA-P256 signature"),
		},
	}
	b, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	r, err := report.FromAuditJSON(b)
	if err != nil {
		t.Fatalf("FromAuditJSON: %v", err)
	}
	if len(r.Findings) != 2 {
		t.Errorf("len(Findings) = %d, want 2", len(r.Findings))
	}
	if got := r.Readiness["status"]; got != "complete" {
		t.Errorf("Readiness[status] = %v, want complete", got)
	}
	for _, format := range renderFormats {
		if out := render(t, format, r); !strings.Contains(readable(format, out), "RSA-2048 key generation") {
			t.Errorf("%s render of an audit lacks its finding title", format)
		}
	}
}

func TestFromAuditJSONRejectsBadInput(t *testing.T) {
	for name, b := range map[string][]byte{
		"not json":   []byte("<html>502 Bad Gateway</html>"),
		"empty":      {},
		"json array": []byte("[]"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := report.FromAuditJSON(b); err == nil {
				t.Fatalf("FromAuditJSON accepted %s", name)
			}
		})
	}
}

func TestRenderRejectsUnknownFormat(t *testing.T) {
	r := mustFixture(t, "check_changed.json")
	for _, format := range []string{"", "pdf", "xml", "sarif2", "text "} {
		t.Run(fmt.Sprintf("%q", format), func(t *testing.T) {
			var buf bytes.Buffer
			if err := report.Render(&buf, format, r); err == nil {
				t.Fatalf("Render accepted format %q", format)
			}
		})
	}
}

// Every format renders every fixture without error and writes something.
func TestRenderEveryCell(t *testing.T) {
	for _, fixture := range []string{"check_changed.json", "check_full.json", "check_full_empty.json"} {
		for _, format := range renderFormats {
			t.Run(fixture+"/"+format, func(t *testing.T) {
				if out := render(t, format, mustFixture(t, fixture)); strings.TrimSpace(out) == "" {
					t.Fatal("empty output")
				}
			})
		}
	}
}

// A run that ends in an engine error or selects no files is still a valid
// vulture-check/1 document (§5.14 verdict error|no_files), and every format
// renders it: the error case carries a bare failed readiness, the no-files
// case no engine at all.
func TestRenderErrorAndNoFilesDocuments(t *testing.T) {
	errDoc := fixtureDoc(t, "check_full.json")
	errDoc["verdict"] = "error"
	errDoc["findings"] = []any{}
	// Shape as in agents/shared/tests/unit/offline/test_check_cli.py
	// (test_engine_error_exits_2): string errors, a failed readiness, score 0.
	errDoc["engines"] = []any{map[string]any{
		"type": "cbom", "status": "failed", "errors": []any{"cbom inventory failed: RuntimeError"},
		"inventory": map[string]any{"pqc_readiness": map[string]any{"status": "failed"}, "score": 0},
	}}
	noFiles := fixtureDoc(t, "check_changed.json")
	noFiles["verdict"] = "no_files"
	noFiles["files_selected"] = 0
	noFiles["scanned"] = []any{}
	noFiles["not_scanned"] = []any{}
	noFiles["findings"] = []any{}
	noFiles["engines"] = []any{}
	docs := map[string]map[string]any{"error": errDoc, "no_files": noFiles}
	for name, doc := range docs {
		r := mustCheck(t, encodeDoc(t, doc))
		if r.Verdict != name {
			t.Errorf("Verdict = %q, want %q", r.Verdict, name)
		}
		for _, format := range renderFormats {
			t.Run(name+"/"+format, func(t *testing.T) {
				if out := render(t, format, r); strings.TrimSpace(out) == "" {
					t.Fatal("empty output")
				}
			})
		}
	}
}

// §5.13: "The exit code is computed from the full finding list before any
// rendering. Only the rendered copy is cut". Rendering (sorting, cutting,
// masking) must never change the caller's Report, whose findings the exit
// code is computed from.
func TestRenderDoesNotMutateReport(t *testing.T) {
	rows := make([]map[string]any, 0, 30)
	sev := []string{"info", "low", "medium", "high", "critical"}
	for i := 0; i < 30; i++ {
		rows = append(rows, finding(fmt.Sprintf("cbom.signature.f%d", i%7), sev[i%5],
			fmt.Sprintf("z/%02d.go", 30-i), 100-i, fmt.Sprintf("Finding %d AKIAIOSFODNN7EXAMPLE", i)))
	}
	b := docWithFindings(t, rows)
	for _, format := range renderFormats {
		t.Run(format, func(t *testing.T) {
			r := mustCheck(t, b)
			want := mustCheck(t, b)
			render(t, format, r)
			if !reflect.DeepEqual(r, want) {
				t.Fatalf("Render(%s) changed its Report argument", format)
			}
		})
	}
}

func TestRenderMasksSecretsInEveryFormat(t *testing.T) {
	r := mustFixture(t, "check_changed.json")
	for _, format := range renderFormats {
		t.Run(format, func(t *testing.T) {
			out := render(t, format, r)
			for _, secret := range fixtureSecrets {
				if strings.Contains(out, secret) {
					t.Errorf("%s output carries the secret %q", format, secret)
				}
			}
		})
	}
}

// §5.14: "in change-set mode text, html and md say "PQC readiness of the N
// changed files", never a repository score."
func TestChangeSetReadinessWording(t *testing.T) {
	const want = "PQC readiness of the 3 changed files"
	changed := mustFixture(t, "check_changed.json")
	full := mustFixture(t, "check_full.json")
	for _, format := range []string{"text", "html", "md"} {
		t.Run(format, func(t *testing.T) {
			if got := readable(format, render(t, format, changed)); !strings.Contains(got, want) {
				t.Errorf("change-set %s output lacks %q:\n%s", format, want, got)
			}
			if got := readable(format, render(t, format, full)); strings.Contains(got, "changed files") {
				t.Errorf("whole-repository %s output speaks of changed files:\n%s", format, got)
			}
		})
	}
}

// §5.10: with in_scope_total == 0 the renderers say the fixed sentence,
// never a bare 100.
func TestNoInScopeItemsSentence(t *testing.T) {
	r := mustFixture(t, "check_full_empty.json")
	for _, format := range []string{"text", "html", "md"} {
		t.Run(format, func(t *testing.T) {
			if got := readable(format, render(t, format, r)); !strings.Contains(got, noInScopeSentence) {
				t.Errorf("%s output lacks %q:\n%s", format, noInScopeSentence, got)
			}
		})
	}
}

// The readiness score (engines[].inventory.score, §5.10 "one home for the
// score") appears in the human formats.
func TestScoreShownInHumanFormats(t *testing.T) {
	r := mustFixture(t, "check_full.json")
	for _, format := range []string{"text", "html", "md"} {
		t.Run(format, func(t *testing.T) {
			if got := readable(format, render(t, format, r)); !regexp.MustCompile(`\b43\b`).MatchString(got) {
				t.Errorf("%s output does not show the score 43:\n%s", format, got)
			}
		})
	}
}
