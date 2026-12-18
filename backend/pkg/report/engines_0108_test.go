package report_test

// Feature 0108 S8 (design §5.2, §5.3, §5.4 md and html rows, §6): the
// per-engine summary. FromCheckJSON reads engines[].summary and
// engines[].exit_on; text prints one summary line per engine, starting with
// its type; md a table `Engine | Status | Findings | Blocking | Gate` before
// "Findings:"; html one block per engine before the first finding. The gate
// reads `gate <sev>: <n> block` or `alert only`. A partial engine says
// `partial`, and no summary says "not scanned" or "partly scanned".

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// twoEngines0108 is a cwe engine (gate high, 3 rows, 1 blocking) and a cbom
// engine (alert only, 2 rows) with the given statuses and verdict. The cbom
// engine carries the readiness of the frozen check_full.json.
func twoEngines0108(t *testing.T, cweStatus, verdict string) map[string]any {
	t.Helper()
	inv := fixtureDoc(t, "check_full.json")["engines"].([]any)[0].(map[string]any)["inventory"].(map[string]any)
	cwe := eng0108{typ: "cwe", status: cweStatus, exitOn: "high", rows: []map[string]any{
		blocking0108(row0108("cwe.sql", "high", "svc/a.py", 12, "SQL query built from input")),
		row0108("cwe.xss", "medium", "svc/a.py", 48, "Reflected value in HTML response"),
		row0108("cwe.log", "low", "svc/b.py", 7, "Log line holds input"),
	}}
	cbom := eng0108{typ: "cbom", status: "complete", inventory: inv, rows: []map[string]any{
		row0108("cbom.rsa", "high", "crypto/keys.go", 3, "RSA-2048 key generation"),
		row0108("cbom.tls", "info", "crypto/tls.go", 5, "TLS 1.3 in use"),
	}}
	return doc0108("full", verdict, cwe, cbom)
}

func TestEngineSummaryParsed_0108(t *testing.T) {
	r := report0108(t, twoEngines0108(t, "complete", "blocked"))
	if len(r.Engines) != 2 {
		t.Fatalf("len(Engines) = %d, want 2", len(r.Engines))
	}
	want := report.EngineSummary{
		Findings: 3, BySeverity: map[string]int{"critical": 0, "high": 1, "medium": 1, "low": 1, "info": 0},
		Blocking: 1, Scanned: 2, OutsideFileSet: 0,
	}
	cwe := r.Engines[0]
	if !cwe.HasSummary || !reflect.DeepEqual(cwe.Summary, want) || cwe.ExitOn != "high" {
		t.Errorf("cwe engine: HasSummary %v Summary %+v ExitOn %q, want true %+v high", cwe.HasSummary, cwe.Summary, cwe.ExitOn, want)
	}
	if cbom := r.Engines[1]; !cbom.HasSummary || cbom.Summary.Findings != 2 || cbom.ExitOn != "" {
		t.Errorf("cbom engine: HasSummary %v Findings %d ExitOn %q, want true 2 \"\"", cbom.HasSummary, cbom.Summary.Findings, cbom.ExitOn)
	}
	doc := twoEngines0108(t, "complete", "blocked")
	block := doc["engines"].([]any)[0].(map[string]any)
	delete(block, "summary")
	block["summary"] = map[string]any{"findings": 3, "outside_file_set": 4, "scanned": 9, "blocking": 1, "by_severity": map[string]any{"high": 1}}
	if s := report0108(t, doc).Engines[0].Summary; s.OutsideFileSet != 4 || s.Scanned != 9 {
		t.Errorf("summary scanned/outside_file_set = %d/%d, want 9/4", s.Scanned, s.OutsideFileSet)
	}
	delete(block, "summary")
	if e := report0108(t, doc).Engines[0]; e.HasSummary {
		t.Errorf("an engine block without summary has HasSummary true: %+v", e)
	}
}

func TestTextHasOneSummaryLinePerEngine_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, twoEngines0108(t, "complete", "blocked")))
	cwe := linesStarting(out, "cwe ")
	cbom := linesStarting(out, "cbom ")
	if len(cwe) != 1 || len(cbom) != 1 {
		t.Fatalf("want one summary line starting with each type, got cwe %q cbom %q in:\n%s", cwe, cbom, out)
	}
	for _, part := range []string{"complete", "3 findings", "(critical 0, high 1, medium 1, low 1, info 0)", "gate high: 1 block"} {
		if !strings.Contains(cwe[0], part) {
			t.Errorf("cwe summary line %q lacks %q", cwe[0], part)
		}
	}
	for _, part := range []string{"complete", "2 findings", "alert only"} {
		if !strings.Contains(cbom[0], part) {
			t.Errorf("cbom summary line %q lacks %q", cbom[0], part)
		}
	}
	if !strings.Contains(out, "PQC readiness: 43/100 (status complete)") {
		t.Errorf("the CBOM readiness wording changed:\n%s", out)
	}
}

// mdCells0108 are the cells of an md table row, code spans unwrapped.
func mdCells0108(row string) []string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(row), "|"), "|")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(strings.Trim(strings.TrimSpace(p), "`"))
	}
	return parts
}

func TestMDHasTheEngineTableBeforeFindings_0108(t *testing.T) {
	out := renderOK(t, "md", report0108(t, twoEngines0108(t, "complete", "blocked")))
	header := lineWith(t, out, "| Engine |")
	if cells := mdCells0108(header); !reflect.DeepEqual(cells, []string{"Engine", "Status", "Findings", "Blocking", "Gate"}) {
		t.Fatalf("md engine table header = %q", cells)
	}
	if strings.Index(out, header) > strings.Index(out, "Findings:") {
		t.Errorf("the engine table comes after \"Findings:\":\n%s", out)
	}
	want := map[string][]string{"cwe": {"cwe", "complete", "3", "1", "high"}, "cbom": {"cbom", "complete", "2", "0", "alert only"}}
	for typ, cells := range want {
		var got []string
		for _, l := range linesStarting(out, "|") {
			if c := mdCells0108(l); len(c) == 5 && c[0] == typ {
				got = c
			}
		}
		if len(got) != 5 || !reflect.DeepEqual(got[:4], cells[:4]) || !strings.Contains(got[4], cells[4]) {
			t.Errorf("md row of %s = %q, want %q (gate cell holding %q)", typ, got, cells, cells[4])
		}
	}
	if !strings.Contains(strings.ReplaceAll(readable("md", out), "**", ""), "PQC readiness: 43/100 (status complete)") {
		t.Errorf("the CBOM readiness wording changed:\n%s", out)
	}
}

func TestHTMLHasOneBlockPerEngineBeforeTheFirstFinding_0108(t *testing.T) {
	out := visibleText(renderOK(t, "html", report0108(t, twoEngines0108(t, "complete", "blocked"))))
	first := strings.Index(out, "SQL query built from input")
	for _, want := range []string{"3 findings", "gate high: 1 block", "2 findings", "alert only", "PQC readiness: 43/100 (status complete)"} {
		at := strings.Index(out, want)
		if at < 0 || at > first {
			t.Errorf("html: %q is missing or after the first finding:\n%s", want, out)
		}
	}
}

func TestPartialEngineShownAsPartial_0108(t *testing.T) {
	for verdict, exit := range map[string]string{"pass": "(exit 0)", "blocked": "(exit 1)"} {
		r := report0108(t, twoEngines0108(t, "partial", verdict))
		text := renderOK(t, "text", r)
		if cwe := linesStarting(text, "cwe "); len(cwe) != 1 || !strings.Contains(cwe[0], "partial") {
			t.Errorf("text: the cwe summary line %q does not say partial", cwe)
		}
		if f := linesStarting(text, "Findings: "); len(f) != 1 || !strings.Contains(f[0], exit) {
			t.Errorf("verdict %s: the findings line %q does not end with %s", verdict, f, exit)
		}
		for _, format := range []string{"md", "html"} {
			if out := readable(format, renderOK(t, format, r)); !strings.Contains(out, "partial") {
				t.Errorf("%s does not say partial:\n%s", format, out)
			}
		}
	}
}

// No summary says "not scanned" or "partly scanned", in any case, also for
// a partial engine with no partial not_scanned entry (frozen
// partly_scanned_0110_test.go:214-227).
func TestNoSummarySaysNotScanned_0108(t *testing.T) {
	r := report0108(t, twoEngines0108(t, "partial", "pass"))
	for _, format := range []string{"text", "md", "html"} {
		out := readable(format, renderOK(t, format, r))
		if noScanWords.MatchString(out) {
			t.Errorf("%s says %q with no not_scanned entry:\n%s", format, noScanWords.FindString(out), out)
		}
	}
	if line := linesStarting(renderOK(t, "text", r), "cwe "); len(line) != 1 {
		t.Errorf("no cwe summary line to check: %q", line)
	}
}

var failedLine0108 = regexp.MustCompile(`^cwe\s+failed\b`)

// A failed engine still shows its findings and its errors.
func TestFailedEngineStillShowsItsFindings_0108(t *testing.T) {
	doc := twoEngines0108(t, "failed", "error")
	doc["engines"].([]any)[0].(map[string]any)["errors"] = []any{"cwe skill boom failed: RuntimeError"}
	r := report0108(t, doc)
	text := renderOK(t, "text", r)
	if cwe := linesStarting(text, "cwe "); len(cwe) != 1 || !failedLine0108.MatchString(cwe[0]) {
		t.Errorf("text: the cwe summary line %q does not say failed", cwe)
	}
	for _, format := range []string{"text", "md", "html"} {
		out := readable(format, renderOK(t, format, r))
		for _, want := range []string{"SQL query built from input", "Log line holds input"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s lacks %q:\n%s", format, want, out)
			}
		}
		if format != "md" && !strings.Contains(out, "cwe skill boom failed") {
			t.Errorf("%s lacks the engine error:\n%s", format, out)
		}
	}
}
