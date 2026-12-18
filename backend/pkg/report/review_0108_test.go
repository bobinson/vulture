package report_test

// Feature 0108 final review (completeness-8, dogfood issue 3): an engine's
// summary line says "1 finding" for one finding and "N findings" for any
// other count, in text and html.

import (
	"strings"
	"testing"
)

func TestEngineSummaryCountsOneFinding_0108(t *testing.T) {
	one := doc0108("full", "pass", eng0108{typ: "cwe", status: "complete",
		rows: []map[string]any{row0108("cwe.a", "low", "a.py", 1, "A")}})
	two := doc0108("full", "pass", eng0108{typ: "cwe", status: "complete",
		rows: []map[string]any{row0108("cwe.a", "low", "a.py", 1, "A"), row0108("cwe.b", "low", "b.py", 2, "B")}})
	none := doc0108("full", "pass", eng0108{typ: "cwe", status: "complete"})
	for _, format := range []string{"text", "html"} {
		cases := map[string]struct {
			doc         map[string]any
			want, never string
		}{
			"one":  {one, "1 finding (", "1 findings"},
			"two":  {two, "2 findings (", "2 finding ("},
			"none": {none, "0 findings (", "0 finding ("},
		}
		for name, tc := range cases {
			t.Run(format+" "+name, func(t *testing.T) {
				out := render(t, format, report0108(t, tc.doc))
				if !strings.Contains(out, tc.want) || strings.Contains(out, tc.never) {
					t.Errorf("%s summary lacks %q or holds %q:\n%s", format, tc.want, tc.never, out)
				}
			})
		}
	}
}
