package main

// Feature 0108 final review (coverage-2, coverage-3, coverage-4): paths of the
// report package that only unit tests reached, now run through the real
// main() in a child process.
//
//   - `vulture scan --wait --output sarif|md|html` renders the audit JSON:
//     audit-kind SARIF (no automationDetails, no check-only fields), the
//     "Engine <type>: <status>" rows of html, and md without the check's
//     engine table.
//   - A check report whose engines' summary.findings do not add up (one
//     count larger than the rows left) leaves each finding's engine unknown:
//     the note on stderr, one JUnit suite "vulture" holding every row and
//     the failed engine's errors, and a row whose line_end comes before its
//     line_start gets no SARIF endLine.
//
// Unit-only, unreachable through main (recorded, not tested here): the JUnit
// header and encode write errors (the CLI renders into a buffer first),
// report.unknownFormat and RenderPrepared's unknown format (the CLI checks
// every format before the engine runs), rawOf on an unsanitized row (every
// renderer gets a prepared report), colorText on a stdout that is not a file
// and orJoin of fewer than two items (no product list is that short), and
// agentregistry.DefaultGate for a type that is not offline (requireTypes
// refuses it first), and the text renderer of an audit (renderText and the
// audit tail of verdictTail: `scan` writes its text with the older printer).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/pkg/agentregistry"
)

func TestE2E_0108ScanReportFormatsThroughMain(t *testing.T) {
	scanType := agentregistry.ScanAgentTypes()[0]
	srv := scan0110Server(t, []string{scanType}, nil)
	engineRow := "Engine " + scanType + ": completed"
	for format, want := range map[string]string{"sarif": `"vultureFingerprint/v2"`, "md": "| Severity | Finding |", "html": engineRow} {
		t.Run(format, func(t *testing.T) {
			r := scan0110Run(t, scan0110Args(srv, scanType, "--output", format)...)
			if r.code != 0 {
				t.Fatalf("exit = %d (stderr %q)", r.code, r.stderr)
			}
			if !strings.Contains(r.stdout, want) || !strings.Contains(r.stdout, "src/sign.py") {
				t.Fatalf("%s output lacks %q or the finding's file:\n%s", format, want, r.stdout)
			}
			for _, never := range []string{"automationDetails", "vulture-check/", "alert only", "gate ", "| Engine |"} {
				if strings.Contains(r.stdout, never) {
					t.Errorf("%s output of an audit holds the check-only %q:\n%s", format, never, r.stdout)
				}
			}
		})
	}
}

// unknownEnginesReport0108 is a check report of two engines whose
// summary.findings (3 and 0) do not add up to its one row; the second engine
// failed. The row's line_end comes before its line_start.
func unknownEnginesReport0108(t *testing.T, types []string) []byte {
	t.Helper()
	engine := func(typ, status string, findings int, errs []string) map[string]any {
		return map[string]any{"type": typ, "status": status, "errors": errs, "exit_on": nil, "inventory": map[string]any{},
			"summary": map[string]any{"findings": findings, "by_severity": map[string]int{}, "blocking": 0, "scanned": 1, "outside_file_set": 0}}
	}
	rep := map[string]any{
		"schema": "vulture-check/1", "tool_version": "dev", "verdict": "error", "exit_on": nil,
		"selection": map[string]any{"mode": "full"}, "files_selected": 1, "files_skipped": 0, "not_scanned": []any{},
		"engines": []any{engine(types[0], "complete", 3, []string{}), engine(types[1], "failed", 0, []string{"skill boom failed"})},
		"findings": []any{map[string]any{
			"check_id": "x.one", "agent_type": types[0], "title": "One", "description": "d", "severity": "high",
			"category": "CWE-79", "file_path": "src/a.py", "line_start": 9, "line_end": 4, "recommendation": "r",
		}},
		"blocking_rows": []int{},
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestE2E_0108UnknownEnginesThroughMain(t *testing.T) {
	types := []string{"cwe", "cbom"}
	for _, typ := range types {
		if !strings.Contains(","+strings.Join(offline0108(t), ",")+",", ","+typ+",") {
			t.Fatalf("offline types %q lack %s", offline0108(t), typ)
		}
	}
	bin, dir := e2eOutputs0108(t, unknownEnginesReport0108(t, types), "2")
	junit, sarif := filepath.Join(dir, "out.junit"), filepath.Join(dir, "out.sarif")
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", strings.Join(types, ","),
		"--output", "junit="+junit, "--output", "sarif="+sarif)
	if r.code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "vulture check: note: engine of each finding unknown") {
		t.Errorf("stderr = %q, want the engine note", r.stderr)
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("output %s not written: %v", p, err)
		}
		return string(b)
	}
	out := read(junit)
	if strings.Count(out, "<testsuite ") != 1 || !strings.Contains(out, `<testsuite name="vulture"`) ||
		!strings.Contains(out, `name="engine error"`) || !strings.Contains(out, "skill boom failed") || !strings.Contains(out, `name="x.one:9"`) {
		t.Errorf("junit: want the one suite vulture with the row and the engine error:\n%s", out)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						Region map[string]any `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(read(sarif)), &doc); err != nil || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("sarif: %v, %+v", err, doc)
	}
	region := doc.Runs[0].Results[0].Locations[0].PhysicalLocation.Region
	if _, has := region["endLine"]; has || region["startLine"] != float64(9) {
		t.Errorf("sarif region = %v, want startLine 9 and no endLine for line_end 4", region)
	}
}
