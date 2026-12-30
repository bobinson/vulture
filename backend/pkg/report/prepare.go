package report

import (
	"io"
	"slices"
)

// Prepared is a Report sanitized and sorted once, so N outputs of one run
// prepare once (feature 0108 §5.2, G7).
type Prepared struct {
	r Report
}

// TextOptions are the options of the text renderer; Color is set only by the
// CLI, for its stdout text (feature 0108 §5.3).
type TextOptions struct {
	Color bool
}

// Prepare sanitizes a copy of r, folds the findings of a check report
// (Fold, feature 0108 §5.6) and sorts them (compareFindings), once (feature
// 0108 §5.2). r itself is never changed.
func Prepare(r Report) Prepared {
	s := sanitize(r) // a new findings slice, so it sorts in place
	if s.isCheck() {
		s.Findings = Fold(s.Findings, gatedOf(s.Engines))
	}
	slices.SortStableFunc(s.Findings, compareFindings)
	return Prepared{r: s}
}

// RenderPrepared writes p in format to w (feature 0108 §5.2).
func RenderPrepared(w io.Writer, format string, p Prepared) error {
	fn, ok := renderers[format]
	if !ok {
		return unknownFormat(format)
	}
	return fn(w, p.r)
}

// RenderPreparedText writes p as text to w with o (feature 0108 §5.3).
func RenderPreparedText(w io.Writer, p Prepared, o TextOptions) error {
	return writeText(w, p.r, o)
}

// RenderText writes r as text to w with o (feature 0108 §5.3). The CLI calls
// RenderPreparedText; RenderText is the one-call form the tests use.
func RenderText(w io.Writer, r Report, o TextOptions) error {
	return RenderPreparedText(w, Prepare(r), o)
}
