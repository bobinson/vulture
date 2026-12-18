package report

import (
	"bufio"
	"cmp"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The text layout (feature 0108 §5.3): the verdict, one summary line per
// engine, the readiness, then the findings grouped by file under a
// `file: <path>` header, a findings count, the skipped count and the
// unread files. No line starts with a value taken from the repository (a
// GitHub log line that starts with `::` after its white space is a workflow
// command): every line starts with tool-written text, a line number or `-`.

// sevWidth is the width the severity column is padded to.
const sevWidth = 8

// renderText writes the plain-text report, without colour.
func renderText(w io.Writer, r Report) error {
	return writeText(w, r, TextOptions{})
}

// writeText writes the text of a prepared report: every dynamic string is
// sanitized, so it holds no control or bidi character and no newline.
func writeText(w io.Writer, r Report, o TextOptions) error {
	bw := bufio.NewWriter(w)
	t := textWriter{w: bw, color: o.Color}
	t.line(t.paint(sgrBold, r.Tool+": verdict "+strings.ToUpper(r.Verdict)))
	t.engines(r)
	if line := readinessLine(r); line != "" {
		t.line(line)
	}
	shown, inBaseline := shownFindings(r)
	files := t.findings(textOrder(shown))
	t.line("")
	t.line("Findings: " + strconv.Itoa(len(shown)) + " in " + strconv.Itoa(files) + " files" + verdictTail(r) + baselineNote(r, inBaseline) + sitesNote(shown))
	t.optional(skippedLine(r))
	t.notScanned(r.NotScanned)
	return bw.Flush()
}

// textWriter writes lines; bufio.Writer keeps the first write error, which
// Flush returns.
type textWriter struct {
	w     *bufio.Writer
	color bool
}

func (t textWriter) line(s string) {
	_, _ = t.w.WriteString(s)
	_ = t.w.WriteByte('\n')
}

func (t textWriter) optional(s string) {
	if s != "" {
		t.line(s)
	}
}

// paint wraps s in the SGR sequence sgr when colour is on.
func (t textWriter) paint(sgr, s string) string {
	if !t.color || sgr == "" {
		return s
	}
	return sgr + s + sgrReset
}

func (t textWriter) engines(r Report) {
	for _, row := range engineRows(r) {
		t.line(row.Line)
		for _, msg := range row.Errors {
			t.line("  error: " + msg)
		}
	}
}

// verdictTail follows the findings count of a check: the rows that block,
// when the engines sent their summary, and the exit code of the verdict.
func verdictTail(r Report) string {
	if !r.isCheck() {
		return ""
	}
	exit, _ := VerdictExit(r.Verdict)
	tail := " (exit " + strconv.Itoa(exit) + ")"
	if n, ok := blockingCount(r.Engines); ok {
		return "; " + strconv.Itoa(n) + " block" + tail
	}
	return tail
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

// textOrder is fs sorted by path, then line, then severity rank, then
// check_id.
func textOrder(fs []Finding) []Finding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, compareText)
	return out
}

func compareText(a, b Finding) int {
	return cmp.Or(
		strings.Compare(a.FilePath, b.FilePath),
		cmp.Compare(a.LineStart, b.LineStart),
		cmp.Compare(rank(a.Severity), rank(b.Severity)),
		strings.Compare(a.CheckID, b.CheckID),
	)
}

// findings writes fs, in text order, one group per file, and returns the
// number of files. A check_id prints its fix once, at its first row.
func (t textWriter) findings(fs []Finding) int {
	fixed := map[string]bool{}
	files := 0
	for start := 0; start < len(fs); files++ {
		end := start + 1
		for end < len(fs) && fs[end].FilePath == fs[start].FilePath {
			end++
		}
		t.file(fs[start:end], fixed)
		start = end
	}
	return files
}

// lineText is the line column of f: its line, or "-" without one.
func lineText(f Finding) string {
	if f.LineStart > 0 {
		return strconv.Itoa(f.LineStart)
	}
	return "-"
}

// file writes one file group: the header, then each row with its notes.
// The line column is right-aligned to the widest in the file.
func (t textWriter) file(fs []Finding, fixed map[string]bool) {
	width := 0
	for _, f := range fs {
		width = max(width, len(lineText(f)))
	}
	indent := strings.Repeat(" ", width+4+sevWidth+1)
	t.line("")
	t.line("file: " + fs[0].FilePath)
	for _, f := range fs {
		t.row(f, width)
		t.notes(f, indent, fixed)
	}
}

// notes are the lines under a row: the engines of a folded row, its fix
// and its owners.
func (t textWriter) notes(f Finding, indent string, fixed map[string]bool) {
	t.optional(prefixed(indent, foundBy(f)))
	t.line(indent + fixLine(f, fixed))
	t.optional(prefixed(indent+"owner: ", owners(f)))
}

// prefixed is lead + s, or "" when s is "".
func prefixed(lead, s string) string {
	if s == "" {
		return ""
	}
	return lead + s
}

// row is `  <line>  <SEVERITY> <check_id>  <title>`; only the severity
// word is coloured, so the columns line up with colour on or off.
func (t textWriter) row(f Finding, width int) {
	num, sev := lineText(f), strings.ToUpper(f.Severity)
	pad := strings.Repeat(" ", max(1, sevWidth+1-len(sev)))
	t.line("  " + strings.Repeat(" ", width-len(num)) + num + "  " + t.paint(severityOf(f.Severity).colour, sev) + pad + f.CheckID + "  " + f.Title)
}

// fixLine is the row's fix, or a pointer to the first row of its check_id.
func fixLine(f Finding, fixed map[string]bool) string {
	if fixed[f.CheckID] {
		return "fix: see " + f.CheckID + " above"
	}
	fixed[f.CheckID] = true
	return "fix: " + f.Recommendation
}

// notScanned lists the partly scanned files, then the files not scanned,
// each under its own heading with its own count.
func (t textWriter) notScanned(ns []NotScanned) {
	partly, rest := splitPartly(ns)
	t.listed("Partly scanned: ", partly)
	t.listed("Not scanned: ", rest)
}

// listed writes a heading and one `  -  <path>  (<note>)` entry per file:
// the lead keeps the path from starting the line.
func (t textWriter) listed(heading string, ns []NotScanned) {
	if len(ns) == 0 {
		return
	}
	t.line("")
	t.line(heading + strconv.Itoa(len(ns)))
	for _, n := range ns {
		t.line("  -  " + n.Path + "  (" + n.note() + ")")
	}
}
