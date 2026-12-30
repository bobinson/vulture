package report

import (
	"io"
	"strconv"
	"strings"
)

// StepSummaryMax is GitHub's job step-summary limit (1 MiB).
const StepSummaryMax = 1 << 20

// mdReserve keeps room under the limit for the cut note and the footer.
const mdReserve = 1024

// mdLimit names the step-summary limit in a cut note.
const mdLimit = "the 1 MiB step summary"

// renderMD writes Markdown for a GitHub step summary or a PR comment:
// verdict, readiness, the engine table of a check, then the findings table
// (prepared order: most severe first), then the partly scanned files, all
// cut to fit StepSummaryMax with a note. The files not scanned are left to
// the other formats; baseline-matched rows are counted, not shown.
func renderMD(w io.Writer, r Report) error {
	var b strings.Builder
	b.WriteString("## Vulture: verdict " + mdCode(r.Verdict, false) + "\n\n")
	if r.Readiness != nil {
		b.WriteString("**" + readinessLabel(r) + ":** " + mdCode(readinessValue(r), false) + "\n\n")
	}
	writeMDEngines(&b, r)
	fs, inBaseline := shownFindings(r)
	b.WriteString("Findings: " + strconv.Itoa(len(fs)) + baselineNote(r, inBaseline) + sitesNote(fs) + "\n\n")
	kept := writeMDTable(&b, fs, StepSummaryMax-mdReserve)
	if cut := r.Truncated + len(fs) - kept; cut > 0 {
		b.WriteString("\n_" + cutNote(cut, "findings", mdLimit) + "_\n")
	}
	if line := skippedLine(r); line != "" {
		b.WriteString("\n" + line + "\n")
	}
	partly, _ := splitPartly(r.NotScanned)
	writeMDPartly(&b, partly, StepSummaryMax-mdReserve)
	_, err := io.WriteString(w, b.String())
	return err
}

// writeMDEngines writes a check's per-engine table (feature 0108 §5.4).
func writeMDEngines(b *strings.Builder, r Report) {
	if !r.isCheck() || len(r.Engines) == 0 {
		return
	}
	b.WriteString("| Engine | Status | Findings | Blocking | Gate |\n|---|---|---|---|---|\n")
	for _, e := range r.Engines {
		b.WriteString("| " + mdCode(e.Type, true) + " | " + mdCode(e.Status, true) + " | " + mdCounts(e) + " | " +
			mdCode(gateCell(e), true) + " |\n")
	}
	b.WriteString("\n")
}

// mdCounts are the Findings and Blocking cells: empty when the engine sent
// no summary.
func mdCounts(e Engine) string {
	if !e.HasSummary {
		return " | "
	}
	return strconv.Itoa(e.Summary.Findings) + " | " + strconv.Itoa(e.Summary.Blocking)
}

// writeMDTable writes the findings table while it fits in budget bytes and
// returns how many rows it wrote.
func writeMDTable(b *strings.Builder, fs []Finding, budget int) int {
	if len(fs) == 0 {
		return 0
	}
	b.WriteString("| Severity | Finding | Location | Check |\n|---|---|---|---|\n")
	return writeWithin(b, len(fs), budget, func(i int) string { return mdRow(fs[i]) })
}

// writeMDPartly lists the partly scanned files while they fit in budget
// bytes, with a note for any left out.
func writeMDPartly(b *strings.Builder, ns []NotScanned, budget int) {
	if len(ns) == 0 {
		return
	}
	b.WriteString("\nPartly scanned: " + strconv.Itoa(len(ns)) + "\n\n")
	kept := writeWithin(b, len(ns), budget, func(i int) string {
		return "- " + mdCode(ns[i].Path, false) + " (" + ns[i].note() + ")\n"
	})
	if cut := len(ns) - kept; cut > 0 {
		b.WriteString("\n_" + cutNote(cut, "partly scanned files", mdLimit) + "_\n")
	}
}

// writeWithin writes row(i) for i from 0 while b stays within budget bytes
// and returns how many rows it wrote.
func writeWithin(b *strings.Builder, n, budget int, row func(int) string) int {
	for i := range n {
		s := row(i)
		if b.Len()+len(s) > budget {
			return i
		}
		b.WriteString(s)
	}
	return n
}

func mdRow(f Finding) string {
	return "| " + mdCode(f.Severity, true) + " | " + mdCode(f.Title, true) + mdFoundBy(f) + " | " +
		mdCode(location(f), true) + " | " + mdCode(f.CheckID, true) + " |\n"
}

// mdFoundBy is the engines of a folded row, in the row's Finding cell.
func mdFoundBy(f Finding) string {
	if len(f.Engines) == 0 {
		return ""
	}
	return " " + mdCode(foundBy(f), true)
}

// mdCode renders a dynamic string, already sanitized to one line, as a
// CommonMark code span: wrapped
// in a backtick run one longer than any inside it, padded with a space when
// it starts or ends with a backtick or a space. In a table cell | is escaped.
func mdCode(s string, inTable bool) string {
	if inTable {
		s = strings.ReplaceAll(s, "|", `\|`)
	}
	fence := strings.Repeat("`", longestRun(s, '`')+1)
	if needsPadding(s) {
		s = " " + s + " "
	}
	return fence + s + fence
}

func needsPadding(s string) bool {
	return s == "" || strings.ContainsAny(s[:1], "` ") || strings.ContainsAny(s[len(s)-1:], "` ")
}

// longestRun is the length of the longest run of c in s.
func longestRun(s string, c byte) int {
	longest, run := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] != c {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest
}
