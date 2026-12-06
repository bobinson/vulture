package report_test

// Feature 0110 round 3, R6 (D35), GREEN additions to the frozen
// partly_scanned_0110_test.go:
//
// - md keeps its 1 MiB step-summary promise when the partly scanned list is
//   long: the rows that do not fit are left out with a note giving their
//   number, like the findings table;
// - an entry marked partial without a count (no "lines_skipped", or 0) is
//   shown as before, under "Not scanned" with its reason: "partial" and
//   "lines_skipped" come together, as the runner writes them.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

var ps0110CutNote = regexp.MustCompile(`(\d+) partly scanned files were left out to fit .*--output json`)

// ps0110ManyPartial is n partly scanned entries with long paths.
func ps0110ManyPartial(n int) []map[string]any {
	long := strings.Repeat("d/", 100)
	entries := make([]map[string]any, 0, n)
	for i := range n {
		entries = append(entries, ps0110Partial(fmt.Sprintf("%s%05d.py", long, i)))
	}
	return entries
}

// ps0110NoteCount is the number of files the md cut note gives, -1 without one.
func ps0110NoteCount(out string) int {
	m := ps0110CutNote.FindStringSubmatch(out)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func TestMDCutsALongPartlyScannedList_0110(t *testing.T) {
	const n = 6000
	out := render(t, "md", mustCheck(t, ps0110Doc(t, ps0110ManyPartial(n)...)))
	if len(out) > report.StepSummaryMax {
		t.Fatalf("md output is %d bytes, over the %d step-summary limit", len(out), report.StepSummaryMax)
	}
	kept := strings.Count(out, ps0110Count)
	if kept == 0 {
		t.Fatalf("kept none of %d partly scanned rows", n)
	}
	// A list kept whole has no note (-1), so this also fails when nothing was cut.
	if cut := ps0110NoteCount(out); cut != n-kept {
		t.Errorf("the cut note gives %d files left out, want %d", cut, n-kept)
	}
}

func TestPartialWithoutACountIsNotScanned_0110(t *testing.T) {
	for name, entry := range map[string]map[string]any{
		"no count": {"path": ps0110Wide, "reason": "long_lines_skipped", "partial": true},
		"zero":     {"path": ps0110Wide, "reason": "long_lines_skipped", "partial": true, "lines_skipped": 0},
	} {
		t.Run(name, func(t *testing.T) {
			doc := ps0110Doc(t, entry)
			for _, format := range ps0110HumanFormats {
				out := ps0110Readable(t, format, doc)
				if ps0110PartlyHead.MatchString(out) {
					t.Errorf("%s calls an entry without a count partly scanned:\n%s", format, out)
				}
			}
			ps0110Has(t, "text", render(t, "text", mustCheck(t, doc)), "  "+ps0110Wide+"  (long_lines_skipped)\n")
		})
	}
}

func TestOneSkippedLineReadsSingular_0110(t *testing.T) {
	entry := map[string]any{"path": ps0110Wide, "reason": "long_lines_skipped", "partial": true, "lines_skipped": 1}
	doc := ps0110Doc(t, entry)
	for _, format := range ps0110HumanFormats {
		out := ps0110Readable(t, format, doc)
		if !strings.Contains(out, "1 long line skipped") || strings.Contains(out, "1 long lines skipped") {
			t.Errorf("%s: want \"1 long line skipped\":\n%s", format, out)
		}
	}
}
