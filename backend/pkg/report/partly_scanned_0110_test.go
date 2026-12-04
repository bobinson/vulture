package report_test

// Feature 0110 round 3, R6 (D35): a file with lines over the 400-character
// cap is PARTLY scanned (its other lines were matched). The vulture-check/1
// not_scanned entry stays (frozen F10 E2E) with "partial": true and
// "lines_skipped": n added; report.NotScanned gains Partial and
// LinesSkipped (JSON partial, lines_skipped).
//
// - text, html and md list a partial entry under "Partly scanned" with
//   "<n> long lines skipped", never under "Not scanned"; text and html keep
//   "Not scanned" for every other entry (md has never listed them, and D35
//   does not add that);
// - sanitize keeps cleaning the entry's strings and keeps the two new fields;
// - SARIF has never read not_scanned and still does not: its output is the
//   same with or without partial entries.
//
// [V] not stated by D35: the text heading "Not scanned: N" counts only the
// entries it lists (a partial one is not among them); a run whose only
// entries are partial says "not scanned" nowhere; md lists only the partial
// entries. Headings match case-insensitively; section order is not assumed.
// Open, not pinned: how a long_lines_skipped entry without "partial" renders.
//
// The new fields are read by reflection, so a missing field fails its own
// test at run time instead of stopping the package from compiling.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

const (
	ps0110Wide  = "app/wide.py"
	ps0110Other = "vendor/big.jar"
	ps0110Count = "7 long lines skipped"
)

var ps0110HumanFormats = []string{"text", "html", "md"}

var (
	ps0110PartlyHead = regexp.MustCompile(`(?i)partly scanned`)
	ps0110NotHead    = regexp.MustCompile(`(?i)not scanned`)
)

func ps0110Partial(path string) map[string]any {
	return map[string]any{"path": path, "reason": "long_lines_skipped", "partial": true, "lines_skipped": 7}
}

func ps0110OtherEntry() map[string]any {
	return map[string]any{"path": ps0110Other, "reason": "too_large"}
}

// ps0110Doc is the change-set fixture with its not_scanned replaced.
func ps0110Doc(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	doc := fixtureDoc(t, "check_changed.json")
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	doc["not_scanned"] = list
	return encodeDoc(t, doc)
}

// ps0110Readable renders doc in format as a reader sees it (frozen helper
// readable: html body text, backticks dropped, white space collapsed).
func ps0110Readable(t *testing.T, format string, doc []byte) string {
	t.Helper()
	return readable(format, render(t, format, mustCheck(t, doc)))
}

// ps0110Section is out from the first match of head up to the first match of
// stop after it (or the end); "" when head does not occur. Section order is
// not assumed.
func ps0110Section(out string, head, stop *regexp.Regexp) string {
	loc := head.FindStringIndex(out)
	if loc == nil {
		return ""
	}
	rest := out[loc[0]:]
	if end := stop.FindStringIndex(rest); end != nil {
		return rest[:end[0]]
	}
	return rest
}

func ps0110Has(t *testing.T, label, hay, needle string) {
	t.Helper()
	if !strings.Contains(hay, needle) {
		t.Errorf("%s lacks %q in:\n%s", label, needle, hay)
	}
}

func ps0110Lacks(t *testing.T, label, hay, needle string) {
	t.Helper()
	if strings.Contains(hay, needle) {
		t.Errorf("%s has %q in:\n%s", label, needle, hay)
	}
}

// ps0110Field is the named field of n; a missing field fails the test.
func ps0110Field(t *testing.T, n report.NotScanned, name string) reflect.Value {
	t.Helper()
	f := reflect.ValueOf(n).FieldByName(name)
	if !f.IsValid() {
		t.Fatalf("report.NotScanned has no field %s (D35: Partial bool, LinesSkipped int)", name)
	}
	return f
}

func ps0110Partly(t *testing.T, n report.NotScanned) bool {
	t.Helper()
	f := ps0110Field(t, n, "Partial")
	if f.Kind() != reflect.Bool {
		t.Fatalf("NotScanned.Partial is %s, want bool", f.Kind())
	}
	return f.Bool()
}

func ps0110Lines(t *testing.T, n report.NotScanned) int64 {
	t.Helper()
	f := ps0110Field(t, n, "LinesSkipped")
	if !f.CanInt() {
		t.Fatalf("NotScanned.LinesSkipped is %s, want an integer", f.Kind())
	}
	return f.Int()
}

// --- decoding --------------------------------------------------------------------

func TestNotScannedDecodesPartlyScanned_0110(t *testing.T) {
	r := mustCheck(t, ps0110Doc(t, ps0110Partial(ps0110Wide), ps0110OtherEntry()))
	if len(r.NotScanned) != 2 {
		t.Fatalf("len(NotScanned) = %d, want 2", len(r.NotScanned))
	}
	ps0110WantEntry(t, r.NotScanned[0], ps0110Wide+"|long_lines_skipped|true|7")
	ps0110WantEntry(t, r.NotScanned[1], ps0110Other+"|too_large|false|0")
}

// ps0110WantEntry compares n as "path|reason|partial|lines_skipped".
func ps0110WantEntry(t *testing.T, n report.NotScanned, want string) {
	t.Helper()
	got := fmt.Sprintf("%s|%s|%t|%d", n.Path, n.Reason, ps0110Partly(t, n), ps0110Lines(t, n))
	if got != want {
		t.Errorf("NotScanned entry = %s, want %s", got, want)
	}
}

func TestNotScannedJSONNamesArePartialAndLinesSkipped_0110(t *testing.T) {
	r := mustCheck(t, ps0110Doc(t, ps0110Partial(ps0110Wide)))
	b, err := json.Marshal(r.NotScanned)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ps0110Has(t, "NotScanned JSON", string(b), `"partial":true`)
	ps0110Has(t, "NotScanned JSON", string(b), `"lines_skipped":7`)
}

// --- human formats ---------------------------------------------------------------

func TestHumanFormatsListPartlyScannedApart_0110(t *testing.T) {
	doc := ps0110Doc(t, ps0110Partial(ps0110Wide), ps0110OtherEntry())
	for _, format := range ps0110HumanFormats {
		t.Run(format, func(t *testing.T) {
			out := ps0110Readable(t, format, doc)
			partly := ps0110Section(out, ps0110PartlyHead, ps0110NotHead)
			ps0110Has(t, format+` "Partly scanned"`, partly, ps0110Wide)
			ps0110Has(t, format+` "Partly scanned"`, partly, ps0110Count)
			ps0110Lacks(t, format+` "Partly scanned"`, partly, ps0110Other)
			ps0110Lacks(t, format+` "Not scanned"`, ps0110Section(out, ps0110NotHead, ps0110PartlyHead), ps0110Wide)
		})
	}
}

// text and html keep listing every other entry under "Not scanned".
func TestTextAndHTMLKeepNotScannedForOthers_0110(t *testing.T) {
	doc := ps0110Doc(t, ps0110Partial(ps0110Wide), ps0110OtherEntry())
	for _, format := range []string{"text", "html"} {
		t.Run(format, func(t *testing.T) {
			out := ps0110Readable(t, format, doc)
			ps0110Has(t, format+` "Not scanned"`, ps0110Section(out, ps0110NotHead, ps0110PartlyHead), ps0110Other)
		})
	}
}

// The text heading counts the entries it lists: the partial one is not among them.
func TestTextNotScannedCountsOnlyTheOthers_0110(t *testing.T) {
	out := render(t, "text", mustCheck(t, ps0110Doc(t, ps0110Partial(ps0110Wide), ps0110OtherEntry())))
	ps0110Has(t, "text", out, "Not scanned: 1\n")
	ps0110Lacks(t, "text", out, "Not scanned: 2")
}

// A run whose only entry is partial calls nothing "not scanned".
func TestOnlyPartlyScannedSaysNothingNotScanned_0110(t *testing.T) {
	doc := ps0110Doc(t, ps0110Partial(ps0110Wide))
	for _, format := range ps0110HumanFormats {
		t.Run(format, func(t *testing.T) {
			out := ps0110Readable(t, format, doc)
			if ps0110NotHead.MatchString(out) {
				t.Errorf("%s says \"not scanned\" for a partly scanned file:\n%s", format, out)
			}
			ps0110Has(t, format, ps0110Section(out, ps0110PartlyHead, ps0110NotHead), ps0110Count)
		})
	}
}

// Guard: without a partial entry nothing is called partly scanned, and text
// and html list the entries as before.
func TestNoPartialEntryNoPartlyScanned_0110(t *testing.T) {
	doc := ps0110Doc(t, ps0110OtherEntry())
	for _, format := range ps0110HumanFormats {
		t.Run(format, func(t *testing.T) {
			out := ps0110Readable(t, format, doc)
			if ps0110PartlyHead.MatchString(out) {
				t.Errorf("%s says \"partly scanned\" with no partial entry:\n%s", format, out)
			}
		})
	}
	for _, format := range []string{"text", "html"} {
		ps0110Has(t, format, ps0110Readable(t, format, doc), ps0110Other)
	}
}

// --- sanitize --------------------------------------------------------------------

// sanitize still cleans a partial entry's path and keeps its two new fields:
// the cleaned entry is still listed as partly scanned, with its count.
func TestPartlyScannedEntryIsCleanedAndKept_0110(t *testing.T) {
	doc := ps0110Doc(t, ps0110Partial(hostileTitle("app/")))
	for _, format := range ps0110HumanFormats {
		t.Run(format, func(t *testing.T) {
			raw := render(t, format, mustCheck(t, doc))
			assertNoForbiddenRunes(t, format, raw)
			partly := ps0110Section(readable(format, raw), ps0110PartlyHead, ps0110NotHead)
			ps0110Has(t, format+` "Partly scanned"`, partly, "tail")
			ps0110Has(t, format+` "Partly scanned"`, partly, ps0110Count)
		})
	}
}

// --- SARIF -----------------------------------------------------------------------

// SARIF never read not_scanned (sarif.go); a partial entry changes nothing.
func TestSARIFUnchangedByPartlyScanned_0110(t *testing.T) {
	want := render(t, "sarif", mustCheck(t, ps0110Doc(t, ps0110OtherEntry())))
	got := render(t, "sarif", mustCheck(t, ps0110Doc(t, ps0110Partial(ps0110Wide), ps0110OtherEntry())))
	if got != want {
		t.Errorf("a partial not_scanned entry changed the SARIF output:\n%s\nwant:\n%s", got, want)
	}
	none := render(t, "sarif", mustCheck(t, ps0110Doc(t)))
	if none != want {
		t.Errorf("not_scanned entries changed the SARIF output")
	}
}
