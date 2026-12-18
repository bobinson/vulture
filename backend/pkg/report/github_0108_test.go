package report_test

// Feature 0108 S8 (design §5.4 github row, §10, Q4): GitHub workflow
// commands. One `::error|warning|notice file=…,line=…,title=<check_id>::`
// line per finding, the command from the severity table; data and
// properties escaped per actions/toolkit (`%`, CR, LF; in properties also
// `:` and `,`). Rows are written most severe first, then by path and line;
// at most 10 ::error, 10 ::warning and 9 ::notice lines, then one
// `::notice::N more findings; …` when the cap dropped any (N counts only the
// dropped rows; it names no SARIF). Baseline-matched rows are left out
// before the cap. A row that does not block keeps its severity's command.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// ghDoc0108 is one cwe engine with the given rows.
func ghDoc0108(rows ...map[string]any) map[string]any {
	return doc0108("changed", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: rows})
}

// ghRows0108 are n rows of severity, paths prefix-00.py, prefix-01.py, …
func ghRows0108(n int, severity, prefix string) []map[string]any {
	var rows []map[string]any
	for i := range n {
		rows = append(rows, row0108("cwe."+severity, severity, fmt.Sprintf("%s-%02d.py", prefix, i), i+1, severity+" finding"))
	}
	return rows
}

func ghReport0108(t *testing.T, groups ...[]map[string]any) report.Report {
	t.Helper()
	var rows []map[string]any
	for _, g := range groups {
		rows = append(rows, g...)
	}
	return report0108(t, ghDoc0108(rows...))
}

func TestGitHubEscaping_0108(t *testing.T) {
	row := row0108("cwe.a:b,c", "high", "dir/a%b:c,d.py", 4, "50% of input, here: ok")
	row["line_end"] = 6
	out := renderOK(t, "github", report0108(t, ghDoc0108(row)))
	lines := githubLines(t, out)
	if len(lines) != 1 {
		t.Fatalf("want one line, got:\n%s", out)
	}
	g := lines[0]
	if g.cmd != "error" || g.prop("file") != "dir/a%25b%3Ac%2Cd.py" || g.prop("title") != "cwe.a%3Ab%2Cc" {
		t.Errorf("properties not escaped: %q", out)
	}
	if g.prop("line") != "4" || g.prop("endLine") != "6" {
		t.Errorf("line/endLine = %q/%q, want 4/6", g.prop("line"), g.prop("endLine"))
	}
	if !strings.Contains(g.data, "50%25 of input, here: ok") {
		t.Errorf("data not escaped (%% only): %q", g.data)
	}
	if !strings.HasPrefix(out, "::error file=") || strings.ContainsAny(out, "\r") {
		t.Errorf("line does not start with ::error file= or holds CR: %q", out)
	}
}

func TestGitHubTitleCannotForgeACommand_0108(t *testing.T) {
	out := renderOK(t, "github", report0108(t, ghDoc0108(
		row0108("cwe.x", "high", "a.py", 1, "ok\n::error::x"),
		row0108("cwe.y", "low", "b.py", 2, "ok\r\n::warning file=z::y"),
	)))
	if n := len(lines0108(out)); n != 2 {
		t.Fatalf("two findings gave %d lines:\n%s", n, out)
	}
	for _, l := range lines0108(out) {
		if !strings.HasPrefix(l, "::error file=") && !strings.HasPrefix(l, "::notice file=") {
			t.Errorf("forged or unexpected line %q", l)
		}
	}
}

func TestGitHubCapErrors_0108(t *testing.T) {
	lines := githubOf(t, ghReport0108(t, ghRows0108(25, "high", "h")))
	over := overflow0108(lines)
	if countCmd(lines, "error") != 10 || len(over) != 1 || len(lines) != 11 {
		t.Fatalf("25 high rows: %d ::error, %d overflow, %d lines; want 10, 1, 11", countCmd(lines, "error"), len(over), len(lines))
	}
	if !strings.Contains(over[0].data, "15 more findings") || strings.Contains(strings.ToLower(over[0].data), "sarif") {
		t.Errorf("overflow line %q: want \"15 more findings\" and no SARIF", over[0].data)
	}
	if lines[len(lines)-1].props != "" {
		t.Errorf("the overflow line is not last")
	}
}

func TestGitHubCapWarnings_0108(t *testing.T) {
	lines := githubOf(t, ghReport0108(t, ghRows0108(12, "medium", "m")))
	if over := overflow0108(lines); countCmd(lines, "warning") != 10 || len(over) != 1 || !strings.Contains(over[0].data, "2 more findings") {
		t.Errorf("12 medium rows: %d ::warning, overflow %+v; want 10 and \"2 more findings\"", countCmd(lines, "warning"), over)
	}
}

func TestGitHubCapNotices_0108(t *testing.T) {
	lines := githubOf(t, ghReport0108(t, ghRows0108(10, "high", "h"), ghRows0108(12, "low", "l")))
	over := overflow0108(lines)
	if countCmd(lines, "error") != 10 || countCmd(lines, "notice") != 9 || len(over) != 1 || !strings.Contains(over[0].data, "3 more findings") {
		t.Errorf("10 high + 12 low: %d ::error, %d ::notice, overflow %+v; want 10, 9, \"3 more findings\"",
			countCmd(lines, "error"), countCmd(lines, "notice"), over)
	}
}

func TestGitHubCriticalNeverDroppedForHigh_0108(t *testing.T) {
	lines := githubOf(t, ghReport0108(t, ghRows0108(25, "high", "a"), ghRows0108(3, "critical", "z")))
	crit := 0
	for _, l := range lines {
		if l.cmd == "error" && strings.HasPrefix(l.prop("file"), "z-") {
			crit++
		}
	}
	if crit != 3 || countCmd(lines, "error") != 10 {
		t.Errorf("%d of 3 critical rows among %d ::error lines; want all 3 among 10", crit, countCmd(lines, "error"))
	}
	if over := overflow0108(lines); len(over) != 1 || !strings.Contains(over[0].data, "18 more findings") {
		t.Errorf("overflow %+v, want \"18 more findings\"", over)
	}
}

func TestGitHubLowNeverDroppedForInfo_0108(t *testing.T) {
	lines := githubOf(t, ghReport0108(t, ghRows0108(12, "info", "a"), ghRows0108(1, "low", "z")))
	found := false
	for _, l := range lines {
		found = found || l.cmd == "notice" && l.prop("file") == "z-00.py"
	}
	if !found || countCmd(lines, "notice") != 9 {
		t.Errorf("the low row is not among the %d ::notice lines", countCmd(lines, "notice"))
	}
}

func TestGitHubLeavesBaselineRowsOut_0108(t *testing.T) {
	rows := append(ghRows0108(2, "high", "new"), ghRows0108(20, "high", "old")...)
	matched := make([]int, 0, 20)
	for i := 2; i < 22; i++ {
		matched = append(matched, i)
	}
	lines := githubOf(t, report0108(t, withBaseline(ghDoc0108(rows...), matched...)))
	if countCmd(lines, "error") != 2 || len(overflow0108(lines)) != 0 || len(lines) != 2 {
		t.Errorf("2 new + 20 baseline rows: %d ::error, %d overflow, %d lines; want 2, 0, 2", countCmd(lines, "error"), len(overflow0108(lines)), len(lines))
	}
	for _, l := range lines {
		if strings.HasPrefix(l.prop("file"), "old-") {
			t.Errorf("a baseline row is written: %+v", l)
		}
	}
}

// A cbom high row does not block (cbom has no floor) and is still ::error.
func TestGitHubNonBlockingRowKeepsItsCommand_0108(t *testing.T) {
	doc := doc0108("full", "pass", eng0108{typ: "cbom", status: "complete", rows: []map[string]any{
		row0108("cbom.rsa", "high", "k.go", 3, "RSA-2048 key generation"),
	}})
	r := report0108(t, doc)
	if r.Findings[0].Blocks() {
		t.Fatalf("the cbom row blocks; the test needs one that does not")
	}
	if lines := githubOf(t, r); len(lines) != 1 || lines[0].cmd != "error" {
		t.Errorf("cbom high row: %+v, want one ::error line", lines)
	}
}
