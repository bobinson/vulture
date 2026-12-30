package report_test

// Feature 0108 S8 (design §5.2, audit #1): files_skipped above 0 gives one
// tail line `Skipped: <n> selected files no engine read` in text, md and
// html; 0 gives none; the line never says "not scanned" or "partly scanned".

import (
	"strings"
	"testing"
)

const skippedLine0108 = "Skipped: 4 selected files no engine read"

func skippedDoc0108(t *testing.T, n int) []byte {
	t.Helper()
	doc := fixtureDoc(t, "check_full.json")
	doc["files_skipped"] = n
	return encodeDoc(t, doc)
}

func TestSkippedLineInTextMdHTML_0108(t *testing.T) {
	r := mustCheck(t, skippedDoc0108(t, 4))
	if r.FilesSkipped != 4 {
		t.Errorf("FilesSkipped = %d, want 4", r.FilesSkipped)
	}
	text := render(t, "text", r)
	if got := linesStarting(text, "Skipped:"); len(got) != 1 || got[0] != skippedLine0108 {
		t.Errorf("text: want the one line %q, got %q in:\n%s", skippedLine0108, got, text)
	}
	for _, format := range []string{"md", "html"} {
		out := readable(format, render(t, format, r))
		if n := strings.Count(out, skippedLine0108); n != 1 {
			t.Errorf("%s: %q appears %d times, want once:\n%s", format, skippedLine0108, n, out)
		}
	}
}

func TestSkippedLineNeverSaysNotScanned_0108(t *testing.T) {
	r := mustCheck(t, skippedDoc0108(t, 4))
	for _, format := range []string{"text", "md", "html"} {
		out := readable(format, render(t, format, r))
		_, after, ok := strings.Cut(out, "Skipped:")
		if !ok {
			t.Errorf("%s: no Skipped line:\n%s", format, out)
			continue
		}
		if line, _, _ := strings.Cut(after, "selected files no engine read"); noScanWords.MatchString(line) {
			t.Errorf("%s: the Skipped line says %q", format, line)
		}
	}
}

// files_skipped 0 (every frozen fixture) prints no Skipped line. Guard,
// green at RED: no renderer prints one today.
func TestNoSkippedLineAtZero_0108(t *testing.T) {
	r := mustCheck(t, skippedDoc0108(t, 0))
	for _, format := range []string{"text", "md", "html"} {
		if out := readable(format, render(t, format, r)); strings.Contains(out, "Skipped:") {
			t.Errorf("%s prints a Skipped line for files_skipped 0:\n%s", format, out)
		}
	}
}
