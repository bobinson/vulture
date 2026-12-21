package report

import (
	"strconv"
	"strings"
)

// Shared by text, md and html (feature 0108 §5.2-5.4): the per-engine
// summary, the baseline-matched rows they leave out, and the skipped line.
// No summary says "not scanned" or "partly scanned": those words head the
// lists of unread files only (frozen partly_scanned_0110_test.go).

// isCheck reports whether r is a `vulture check` report: every 0108 block
// and field is written only for one, so `vulture scan` output is unchanged.
func (r Report) isCheck() bool {
	return r.Kind == "check"
}

// matched reports whether f is a row the --baseline file matched.
func (r Report) matched(f Finding) bool {
	return r.Baseline != nil && isMatched(f)
}

// shownFindings are the rows text, md, html, github and gitlab show: every
// row but the baseline-matched ones, which it counts.
func shownFindings(r Report) (shown []Finding, inBaseline int) {
	if r.Baseline == nil {
		return r.Findings, 0
	}
	shown = make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if r.matched(f) {
			continue
		}
		shown = append(shown, f)
	}
	return shown, len(r.Findings) - len(shown)
}

// baselineNote follows the findings count when r has a baseline block.
func baselineNote(r Report, inBaseline int) string {
	if r.Baseline == nil {
		return ""
	}
	return " (" + strconv.Itoa(inBaseline) + " in baseline, not shown)"
}

// skippedLine is the tail line for the selected files no engine read, or ""
// when there are none (feature 0108 §5.2).
func skippedLine(r Report) string {
	if r.FilesSkipped <= 0 {
		return ""
	}
	return "Skipped: " + strconv.Itoa(r.FilesSkipped) + " selected files no engine read"
}

// engineSummary is a check engine's summary after its type: its status, its
// counts when the engine sent them, and its gate.
func engineSummary(e Engine) string {
	return e.Status + engineCounts(e) + "  " + gateWords(e)
}

// engineCounts are the engine's counts, by severity in rank order (no key
// from the wire is printed), and the files outside the file set when any.
func engineCounts(e Engine) string {
	if !e.HasSummary {
		return ""
	}
	s := e.Summary
	parts := make([]string, 0, len(severityNames))
	for _, name := range severityNames {
		parts = append(parts, name+" "+strconv.Itoa(s.BySeverity[name]))
	}
	return "  " + strconv.Itoa(s.Findings) + findingsWord[s.Findings == 1] + " (" + strings.Join(parts, ", ") + ")" + outsideFileSet(s)
}

// findingsWord follows a count of findings: singular for one.
var findingsWord = map[bool]string{true: " finding", false: " findings"}

func outsideFileSet(s EngineSummary) string {
	if s.OutsideFileSet <= 0 {
		return ""
	}
	return ", " + strconv.Itoa(s.OutsideFileSet) + " outside file set"
}

// gateWords are the engine's gate: its floor and how many rows block, or
// "alert only" when no floor applied.
func gateWords(e Engine) string {
	if e.ExitOn == "" {
		return gateCell(e)
	}
	return "gate " + e.ExitOn + ": " + strconv.Itoa(e.Summary.Blocking) + " block"
}

// gateCell is the md table's Gate cell: the floor, or "alert only".
func gateCell(e Engine) string {
	if e.ExitOn == "" {
		return "alert only"
	}
	return e.ExitOn
}

// engineRow is one engine's summary line and its errors, as text and html
// print them.
type engineRow struct {
	Line   string
	Errors []string
}

// engineRows are one row per engine, in order: for a check, its type padded
// to the widest type, then its summary; for an audit, today's
// "Engine <type>: <status>".
func engineRows(r Report) []engineRow {
	if !r.isCheck() {
		return auditEngineRows(r.Engines)
	}
	width := 0
	for _, e := range r.Engines {
		width = max(width, len(e.Type))
	}
	out := make([]engineRow, 0, len(r.Engines))
	for _, e := range r.Engines {
		out = append(out, engineRow{e.Type + strings.Repeat(" ", width-len(e.Type)+1) + engineSummary(e), e.Errors})
	}
	return out
}

func auditEngineRows(es []Engine) []engineRow {
	out := make([]engineRow, 0, len(es))
	for _, e := range es {
		out = append(out, engineRow{"Engine " + e.Type + ": " + e.Status, e.Errors})
	}
	return out
}

// blockingCount adds up the engines' summary.blocking; false when an engine
// sent no summary (an older runtime), whose rows' gate is not known.
func blockingCount(es []Engine) (int, bool) {
	n := 0
	for _, e := range es {
		if !e.HasSummary {
			return 0, false
		}
		n += e.Summary.Blocking
	}
	return n, len(es) > 0
}

// blockedCount is how many rows block a check: the engines' summary.blocking
// total when every engine sent one, else the shown rows that block.
func blockedCount(r Report, shown []Finding) int {
	if n, ok := blockingCount(r.Engines); ok {
		return n
	}
	n := 0
	for _, f := range shown {
		n += boolRank(f.Blocks())
	}
	return n
}

// verdictExits is the exit code of each verdict of a check report; any
// other verdict is exit 2.
var verdictExits = map[string]int{"pass": 0, "no_files": 0, "blocked": 1}

// VerdictExit is the exit code of a check report's verdict and whether the
// verdict is one a run can pass or block with; an unknown verdict is 2.
func VerdictExit(verdict string) (int, bool) {
	code, ok := verdictExits[verdict]
	if !ok {
		return 2, false
	}
	return code, true
}
