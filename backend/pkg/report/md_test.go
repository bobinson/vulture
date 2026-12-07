package report_test

// Feature 0110 RED suite: Markdown renderer, design §5.13 ("md" row and the
// cut rules) and §10.5 ("MD escapes |, backticks, control and bidi
// characters"). The mdCode helper is checked through the rendered output:
// every dynamic string is a code span whose backtick run is one longer than
// any run inside it, with control/bidi characters removed and | escaped in
// table rows.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// GitHub's step-summary limit (§5.13 [E]).
const stepSummaryMax = 1 << 20

// Characters that must never reach md or text output (§5.13: control and
// bidi characters).
var forbiddenRunes = []rune{
	0x00, 0x07, 0x08, 0x0b, 0x0c, 0x1b, 0x7f, 0x85, 0x9b,
	0x061c, 0x200e, 0x200f,
	0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
	0x2066, 0x2067, 0x2068, 0x2069,
}

// hostileTitle mixes every control and bidi character with readable text.
func hostileTitle(prefix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, r := range forbiddenRunes {
		b.WriteRune(r)
	}
	b.WriteString("tail")
	return b.String()
}

func assertNoForbiddenRunes(t *testing.T, format, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Errorf("%s output is not valid UTF-8", format)
	}
	for _, r := range forbiddenRunes {
		if strings.ContainsRune(out, r) {
			t.Errorf("%s output carries U+%04X", format, r)
		}
	}
}

// codeSpanRun reports the backtick run that wraps inner in out as a code
// span (CommonMark: an equal run on each side, one optional padding space),
// or 0 when inner is not inside one.
func codeSpanRun(out, inner string) int {
	for from := 0; ; {
		i := strings.Index(out[from:], inner)
		if i < 0 {
			return 0
		}
		start, end := from+i, from+i+len(inner)
		if n := spanAround(out, start, end); n > 0 {
			return n
		}
		from = start + 1
	}
}

func spanAround(out string, start, end int) int {
	left, right := out[:start], out[end:]
	left = strings.TrimSuffix(left, " ")
	right = strings.TrimPrefix(right, " ")
	l := len(left) - len(strings.TrimRight(left, "`"))
	r := len(right) - len(strings.TrimLeft(right, "`"))
	if l == 0 || l != r {
		return 0
	}
	return l
}

// codeSpans lists the contents of the CommonMark code spans in out: a run of
// n backticks up to the next run of exactly n, one padding space trimmed
// from each side when both are present.
func codeSpans(out string) []string {
	var spans []string
	for i := 0; i < len(out); {
		n := tickRun(out, i)
		if n == 0 {
			i++
			continue
		}
		end := closingRun(out, i+n, n)
		if end < 0 {
			i += n
			continue
		}
		body := out[i+n : end]
		if len(body) >= 2 && body[0] == ' ' && body[len(body)-1] == ' ' {
			body = body[1 : len(body)-1]
		}
		spans = append(spans, body)
		i = end + n
	}
	return spans
}

func tickRun(s string, i int) int {
	n := 0
	for i+n < len(s) && s[i+n] == '`' {
		n++
	}
	return n
}

func closingRun(s string, from, n int) int {
	for j := from; j < len(s); {
		m := tickRun(s, j)
		if m == n {
			return j
		}
		j += max(m, 1)
	}
	return -1
}

// pathInCodeSpan reports whether path is shown inside a code span, alone or
// followed by its line (svc/a.py, svc/a.py:4, svc/a.py#L4, ...).
func pathInCodeSpan(out, path string) bool {
	for _, span := range codeSpans(out) {
		if span == path || strings.HasPrefix(span, path+":") || strings.HasPrefix(span, path+"#") {
			return true
		}
	}
	return false
}

func longestBacktickRun(s string) int {
	longest, run := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			longest = max(longest, run)
			continue
		}
		run = 0
	}
	return longest
}

func TestMDCodeSpans(t *testing.T) {
	cases := []struct {
		name, title string
	}{
		{"plain", "Plain title"},
		{"one backtick", "uses `tick` here"},
		{"double backticks", "uses ``double`` ticks"},
		{"triple run", "fence ```go inside"},
		{"leading backtick", "`starts with tick"},
		{"trailing backtick", "ends with tick`"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := []map[string]any{
				finding("cbom.signature.ecdsa", "high", "svc/a.py", 4, tc.title),
			}
			out := render(t, "md", mustCheck(t, docWithFindings(t, rows)))
			run := codeSpanRun(out, tc.title)
			if want := longestBacktickRun(tc.title) + 1; run != want {
				t.Errorf("title %q wrapped in a run of %d backticks, want %d:\n%s", tc.title, run, want, out)
			}
			if !pathInCodeSpan(out, "svc/a.py") {
				t.Errorf("file path is not a code span:\n%s", out)
			}
		})
	}
}

// A | inside a table row is escaped, so it cannot add a column.
func TestMDEscapesPipesInTables(t *testing.T) {
	const title = "a|b pipe title"
	rows := []map[string]any{finding("cbom.signature.ecdsa", "high", "dir|x/a.py", 4, title)}
	out := render(t, "md", mustCheck(t, docWithFindings(t, rows)))
	shown := false
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "pipe title") {
			continue
		}
		shown = true
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		if strings.Contains(line, "a|b") || strings.Contains(line, "dir|x") {
			t.Errorf("table row carries an unescaped |: %q", line)
		}
		if !strings.Contains(line, `a\|b pipe title`) {
			t.Errorf("table row lacks the escaped title: %q", line)
		}
	}
	if !shown {
		t.Errorf("finding title not shown:\n%s", out)
	}
}

func TestMDStripsControlAndBidi(t *testing.T) {
	rows := []map[string]any{finding("cbom.signature.ecdsa", "high", "svc/\u202ea.py", 4, hostileTitle("Bidi "))}
	rows[0]["recommendation"] = hostileTitle("Rec ")
	out := render(t, "md", mustCheck(t, docWithFindings(t, rows)))
	assertNoForbiddenRunes(t, "md", out)
	if !strings.Contains(spacePattern.ReplaceAllString(out, " "), "Bidi tail") {
		t.Errorf("the readable part of the title is lost:\n%s", out)
	}
}

// A newline in a dynamic string cannot start a forged line (a table row,
// a block quote, a list item). The forged texts survive textutil masking
// (a "# ..." heading would not: masking redacts it as a comment), and the
// line count must equal that of the same rows with spaces for the newlines.
func TestMDNewlinesCannotForgeLines(t *testing.T) {
	hostile := []map[string]any{
		finding("cbom.signature.a", "high", "svc/a.py", 4, "ok\n| forged | row |"),
		finding("cbom.signature.b", "high", "svc/b.py", 5, "ok\r\n> Forged quote"),
		finding("cbom.signature.c", "high", "svc/c.py\n- forged item", 6, "ok"),
	}
	flat := []map[string]any{
		finding("cbom.signature.a", "high", "svc/a.py", 4, "ok | forged | row |"),
		finding("cbom.signature.b", "high", "svc/b.py", 5, "ok  > Forged quote"),
		finding("cbom.signature.c", "high", "svc/c.py - forged item", 6, "ok"),
	}
	out := render(t, "md", mustCheck(t, docWithFindings(t, hostile)))
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, forged := range []string{"| forged", "> Forged", "- forged"} {
			if strings.HasPrefix(trimmed, forged) {
				t.Errorf("a dynamic newline forged the line %q", line)
			}
		}
	}
	want := strings.Count(render(t, "md", mustCheck(t, docWithFindings(t, flat))), "\n")
	if got := strings.Count(out, "\n"); got != want {
		t.Errorf("dynamic newlines changed the line count: %d, want %d", got, want)
	}
}

// §5.13: md carries the verdict and the readiness.
func TestMDVerdictAndReadiness(t *testing.T) {
	for _, verdict := range []string{"pass", "blocked"} {
		t.Run(verdict, func(t *testing.T) {
			doc := fixtureDoc(t, "check_full.json")
			doc["verdict"] = verdict
			got := strings.ToLower(readable("md", render(t, "md", mustCheck(t, encodeDoc(t, doc)))))
			if !strings.Contains(got, verdict) {
				t.Errorf("md output lacks the verdict %q", verdict)
			}
			if !strings.Contains(got, "43") {
				t.Error("md output lacks the readiness score")
			}
		})
	}
}

// §5.13 cut rules for the step summary (1 MiB): findings sorted by severity,
// then file; the tail is cut, so the most severe are kept; a note gives the
// number cut and points to the json output. The rows arrive in reverse
// order, so only a renderer that sorts keeps the right ones.
func TestMDFitsStepSummaryKeepingMostSevere(t *testing.T) {
	const n = 6000
	long := strings.Repeat("word ", 60)
	rows := make([]map[string]any, 0, n+1)
	for i := n - 1; i >= 0; i-- {
		rows = append(rows, finding("cbom.signature.low", "low", fmt.Sprintf("bulk/%05d.go", i), 1,
			fmt.Sprintf("Bulk %05d %s", i, long)))
	}
	rows = append(rows, finding("cbom.key_establishment.dh", "critical", "zz/last.go", 99, "Critical DH-1024 key exchange"))
	r := mustCheck(t, docWithFindings(t, rows))
	out := render(t, "md", r)
	if len(out) > stepSummaryMax {
		t.Fatalf("md output is %d bytes, over the %d step-summary limit", len(out), stepSummaryMax)
	}
	if !strings.Contains(out, "Critical DH-1024 key exchange") {
		t.Error("the critical finding was cut")
	}
	shown := map[int]bool{}
	for _, m := range regexp.MustCompile(`Bulk (\d{5})`).FindAllStringSubmatch(out, -1) {
		i, _ := strconv.Atoi(m[1])
		shown[i] = true
	}
	for i := range len(shown) {
		if !shown[i] {
			t.Fatalf("kept %d bulk findings but not bulk/%05d.go: the cut is not by file order", len(shown), i)
		}
	}
	cut := n - len(shown)
	if cut == 0 {
		t.Fatal("nothing was cut from an output far over the limit")
	}
	if !hasCutNote(strings.Split(out, "\n"), cut) {
		t.Errorf("no line gives the %d findings left out and points to the json output", cut)
	}
	if len(r.Findings) != n+1 {
		t.Errorf("Report holds %d findings after rendering, want %d", len(r.Findings), n+1)
	}
}
