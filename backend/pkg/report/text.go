package report

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// renderText writes the plain-text report. Render has sanitized every
// dynamic string, so it holds no control or bidi character and no newline.
func renderText(w io.Writer, r Report) error {
	bw := bufio.NewWriter(w)
	tw := textWriter{bw}
	tw.line(r.Tool + ": verdict " + strings.ToUpper(r.Verdict))
	if line := readinessLine(r); line != "" {
		tw.line(line)
	}
	tw.engines(r.Engines)
	tw.findings(sortedFindings(r.Findings))
	tw.notScanned(r.NotScanned)
	return bw.Flush()
}

// textWriter writes lines; bufio.Writer keeps the first write error, which
// Flush returns.
type textWriter struct{ w *bufio.Writer }

func (t textWriter) line(s string) {
	_, _ = t.w.WriteString(s)
	_ = t.w.WriteByte('\n')
}

func (t textWriter) engines(es []Engine) {
	for _, e := range es {
		t.line("Engine " + e.Type + ": " + e.Status)
		for _, msg := range e.Errors {
			t.line("  error: " + msg)
		}
	}
}

func (t textWriter) findings(fs []Finding) {
	t.line("")
	t.line("Findings: " + strconv.Itoa(len(fs)))
	for _, f := range fs {
		t.line("  [" + strings.ToUpper(f.Severity) + "] " + f.Title)
		t.line("      " + location(f) + "  " + f.CheckID + "  " + f.Category)
		t.optional("      ", f.Description)
		t.optional("      fix: ", f.Recommendation)
		t.optional("      owner: ", owners(f))
	}
}

func (t textWriter) optional(prefix, s string) {
	if s != "" {
		t.line(prefix + s)
	}
}

// notScanned lists the partly scanned files, then the files not scanned,
// each under its own heading with its own count.
func (t textWriter) notScanned(ns []NotScanned) {
	partly, rest := splitPartly(ns)
	t.listed("Partly scanned: ", partly)
	t.listed("Not scanned: ", rest)
}

func (t textWriter) listed(heading string, ns []NotScanned) {
	if len(ns) == 0 {
		return
	}
	t.line("")
	t.line(heading + strconv.Itoa(len(ns)))
	for _, n := range ns {
		t.line("  " + n.Path + "  (" + n.note() + ")")
	}
}
