package report_test

// Feature 0108 S8 (design §5.4 gitlab row, audit #27, Q4): GitLab Code
// Quality JSON. A JSON array; description "check_id: title", check_name
// check_id, severity from the severity table, location.path relative
// without "./", location.lines.begin the line (1 when 0). fingerprint is v2
// (findingid.V2 over the raw fields, as SARIF) + ":" + the row's 0-based
// position in its v2 group: every row with that v2, baseline-matched rows
// included, ordered by line_start, ties in wire order. Positions are set at
// parse time, so a baseline never renumbers. Baseline-matched rows are left
// out.

import (
	"testing"

	"github.com/vulture/backend/pkg/findingid"
)

// glDoc0108 is one cwe engine with the given rows.
func glDoc0108(rows ...map[string]any) map[string]any {
	return doc0108("full", "pass", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: rows})
}

// v2Of0108 is the v2 fingerprint of a row, from its raw fields.
func v2Of0108(row map[string]any) string {
	s := func(k string) string { v, _ := row[k].(string); return v }
	return findingid.V2(s("check_id"), s("title"), s("file_path"), "", s("category"), s("agent_type"), false)
}

func TestGitLabFieldsAndSeverity_0108(t *testing.T) {
	sql := row0108("cwe.sql", "critical", "./svc/a.py", 12, "SQL query")
	rows := gitlabRows(t, report0108(t, glDoc0108(
		sql,
		row0108("cwe.b", "high", "b.py", 0, "High one"),
		row0108("cwe.c", "medium", "c.py", 2, "Medium one"),
		row0108("cwe.d", "low", "d.py", 3, "Low one"),
		row0108("cwe.e", "info", "e.py", 4, "Info one"),
		row0108("cwe.f", "urgent", "f.py", 5, "Unknown one"),
	)))
	if len(rows) != 6 {
		t.Fatalf("gitlab has %d rows, want 6", len(rows))
	}
	got := gitlabRow(t, rows, "cwe.sql: SQL query")
	if got.CheckName != "cwe.sql" || got.Location.Path != "svc/a.py" || got.Location.Lines.Begin != 12 || got.Fingerprint != v2Of0108(sql)+":0" {
		t.Errorf("gitlab row = %+v, want check_name cwe.sql, path svc/a.py, begin 12, fingerprint %s:0", got, v2Of0108(sql))
	}
	want := map[string]string{
		"cwe.sql: SQL query": "blocker", "cwe.b: High one": "critical", "cwe.c: Medium one": "major",
		"cwe.d: Low one": "minor", "cwe.e: Info one": "info", "cwe.f: Unknown one": "info",
	}
	for desc, sev := range want {
		if g := gitlabRow(t, rows, desc); g.Severity != sev {
			t.Errorf("%s: severity %q, want %q", desc, g.Severity, sev)
		}
	}
	if g := gitlabRow(t, rows, "cwe.b: High one"); g.Location.Lines.Begin != 1 {
		t.Errorf("line 0: begin = %d, want 1", g.Location.Lines.Begin)
	}
}

// fpOf0108 is the fingerprint of the row whose description is desc.
func fpOf0108(t *testing.T, rows []gitlab0108, desc string) string {
	t.Helper()
	return gitlabRow(t, rows, desc).Fingerprint
}

func TestGitLabFingerprintPositions_0108(t *testing.T) {
	pair := func(a, b int) []map[string]any {
		return []map[string]any{
			row0108("cwe.sql", "high", "svc/a.py", b, "second"),
			row0108("cwe.sql", "high", "svc/a.py", a, "first"),
		}
	}
	for _, lines := range [][2]int{{12, 90}, {40, 118}} {
		rs := pair(lines[0], lines[1])
		v2 := v2Of0108(rs[0])
		rows := gitlabRows(t, report0108(t, glDoc0108(rs...)))
		if f, s := fpOf0108(t, rows, "cwe.sql: first"), fpOf0108(t, rows, "cwe.sql: second"); f != v2+":0" || s != v2+":1" {
			t.Errorf("lines %v: fingerprints %s / %s, want %s:0 / %s:1", lines, f, s, v2, v2)
		}
	}
}

func TestGitLabSameLineTiesInWireOrder_0108(t *testing.T) {
	a := row0108("cwe.sql", "high", "svc/a.py", 5, "wire first")
	b := row0108("cwe.sql", "low", "svc/a.py", 5, "wire second")
	v2 := v2Of0108(a)
	rows := gitlabRows(t, report0108(t, glDoc0108(a, b)))
	if f, s := fpOf0108(t, rows, "cwe.sql: wire first"), fpOf0108(t, rows, "cwe.sql: wire second"); f != v2+":0" || s != v2+":1" {
		t.Errorf("same line: %s / %s, want %s:0 / %s:1 in wire order", f, s, v2, v2)
	}
}

func TestGitLabBaselineNeverRenumbers_0108(t *testing.T) {
	early := row0108("cwe.sql", "high", "svc/a.py", 12, "early")
	late := row0108("cwe.sql", "high", "svc/a.py", 90, "late")
	rows := gitlabRows(t, report0108(t, withBaseline(glDoc0108(late, early), 1)))
	if len(rows) != 1 {
		t.Fatalf("gitlab has %d rows, want 1 (the baseline row left out): %+v", len(rows), rows)
	}
	if got := fpOf0108(t, rows, "cwe.sql: late"); got != v2Of0108(late)+":1" {
		t.Errorf("the row at 90 = %s, want %s:1", got, v2Of0108(late))
	}
}

func TestGitLabFingerprintsUnique_0108(t *testing.T) {
	var in []map[string]any
	for i := range 30 {
		in = append(in, row0108([]string{"cwe.a", "cwe.b", "cwe.c"}[i%3], "medium", []string{"x.py", "y.py"}[i%2], i%4, "row"))
	}
	rows := gitlabRows(t, report0108(t, glDoc0108(in...)))
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Fingerprint] || r.Fingerprint == "" {
			t.Errorf("fingerprint %q empty or seen twice", r.Fingerprint)
		}
		seen[r.Fingerprint] = true
	}
	if len(rows) != 30 {
		t.Errorf("gitlab has %d rows, want 30", len(rows))
	}
}
