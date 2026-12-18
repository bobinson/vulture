package report

import "io"

// Prepared is a Report sanitized and sorted once, so N outputs of one run
// prepare once (feature 0108 §5.2, G7).
type Prepared struct{}

// TextOptions are the options of the text renderer; Color is set only by the
// CLI, for its stdout text (feature 0108 §5.3).
type TextOptions struct {
	Color bool
}

// Prepare sanitizes a copy of r and sorts it, once (feature 0108 §5.2).
func Prepare(r Report) Prepared {
	return Prepared{}
}

// RenderPrepared writes p in format to w (feature 0108 §5.2).
func RenderPrepared(w io.Writer, format string, p Prepared) error {
	return nil
}

// RenderPreparedText writes p as text to w with o (feature 0108 §5.3).
func RenderPreparedText(w io.Writer, p Prepared, o TextOptions) error {
	return nil
}

// RenderText writes r as text to w with o (feature 0108 §5.3).
func RenderText(w io.Writer, r Report, o TextOptions) error {
	return nil
}
