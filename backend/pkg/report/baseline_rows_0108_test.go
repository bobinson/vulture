package report_test

// Feature 0108 S8 (design §5.3, §5.4 "Baseline-matched and non-blocking
// rows"): with a baseline block, text, md and html leave the matched rows
// out and print `(N in baseline, not shown)`; github and gitlab leave them
// out; sarif and junit keep them (baselineState "unchanged", <skipped>).

import (
	"strings"
	"testing"
)

// baselineDoc0108 has two matched rows (Old one, Old two) and one new row.
func baselineDoc0108() map[string]any {
	doc := doc0108("full", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		row0108("cwe.a", "high", "svc/a.py", 3, "Old one"),
		blocking0108(row0108("cwe.b", "high", "svc/b.py", 4, "New one")),
		row0108("cwe.c", "medium", "svc/c.py", 5, "Old two"),
	}})
	return withBaseline(doc, 0, 2)
}

func TestHumanFormatsLeaveBaselineRowsOut_0108(t *testing.T) {
	r := report0108(t, baselineDoc0108())
	for _, format := range []string{"text", "md", "html"} {
		out := readable(format, renderOK(t, format, r))
		if strings.Contains(out, "Old one") || strings.Contains(out, "Old two") || !strings.Contains(out, "New one") {
			t.Errorf("%s: want only the new row shown:\n%s", format, out)
		}
		if !strings.Contains(out, "(2 in baseline, not shown)") {
			t.Errorf("%s lacks \"(2 in baseline, not shown)\":\n%s", format, out)
		}
	}
	if f := linesStarting(renderOK(t, "text", r), "Findings: "); len(f) != 1 || !strings.Contains(f[0], "(2 in baseline, not shown)") {
		t.Errorf("text: the count is not on the findings line: %q", f)
	}
}

func TestGitHubAndGitLabLeaveBaselineRowsOut_0108(t *testing.T) {
	r := report0108(t, baselineDoc0108())
	for _, format := range []string{"github", "gitlab"} {
		out := renderOK(t, format, r)
		if strings.Contains(out, "Old one") || strings.Contains(out, "Old two") || !strings.Contains(out, "New one") {
			t.Errorf("%s: want only the new row:\n%s", format, out)
		}
	}
}

func TestSARIFAndJUnitKeepBaselineRows_0108(t *testing.T) {
	r := report0108(t, baselineDoc0108())
	run := sarif0108(t, r)
	for id, want := range map[string]string{"cwe.a": "unchanged", "cwe.b": "new", "cwe.c": "unchanged"} {
		if got := run.result(t, id).BaselineState; got == nil || *got != want {
			t.Errorf("sarif %s baselineState = %v, want %s", id, got, want)
		}
	}
	s, _ := junit0108(t, r)
	su := s.suite(t, "vulture.cwe")
	for name, msg := range map[string]string{"cwe.a:3": "in baseline: Old one", "cwe.c:5": "in baseline: Old two"} {
		if c := su.testcase(t, name); c.Skipped == nil || c.Skipped.Message != msg {
			t.Errorf("junit %s = %+v, want <skipped message=%q>", name, c, msg)
		}
	}
	if c := su.testcase(t, "cwe.b:4"); c.Failure == nil {
		t.Errorf("junit cwe.b:4 = %+v, want <failure>", c)
	}
}
