package report_test

// Feature 0110 RED suite: text renderer, design §5.13 ("text" row: control
// and bidi characters stripped from every dynamic string) and §10.5.

import (
	"strings"
	"testing"
)

func TestTextStripsControlAndBidiFromEveryDynamicString(t *testing.T) {
	cases := []struct {
		name  string
		field string
	}{
		{"title", "title"},
		{"file path", "file_path"},
		{"description", "description"},
		{"recommendation", "recommendation"},
		{"check id", "check_id"},
		{"category", "category"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := finding("cbom.signature.ecdsa", "high", "svc/a.py", 4, "Plain title")
			row[tc.field] = hostileTitle("Dyn ")
			out := render(t, "text", mustCheck(t, docWithFindings(t, []map[string]any{row})))
			assertNoForbiddenRunes(t, "text", out)
		})
	}
}

func TestTextStripsControlAndBidiFromReportFields(t *testing.T) {
	doc := fixtureDoc(t, "check_changed.json")
	doc["not_scanned"] = []any{map[string]any{"path": hostileTitle("ns/"), "reason": hostileTitle("why ")}}
	out := render(t, "text", mustCheck(t, encodeDoc(t, doc)))
	assertNoForbiddenRunes(t, "text", out)
}

// A newline in a dynamic string cannot forge a line of the report. The
// forged texts survive textutil masking ("PASS: x" would not: masking
// redacts the value after a "key:"), and the line count must equal that of
// the same rows with spaces for the newlines.
func TestTextNewlinesCannotForgeLines(t *testing.T) {
	hostile := []map[string]any{
		finding("cbom.signature.a", "high", "svc/a.py", 4, "ok\nPASS forged verdict line"),
		finding("cbom.signature.b", "high", "svc/b.py\r\nFORGED path line", 5, "ok"),
	}
	flat := []map[string]any{
		finding("cbom.signature.a", "high", "svc/a.py", 4, "ok PASS forged verdict line"),
		finding("cbom.signature.b", "high", "svc/b.py  FORGED path line", 5, "ok"),
	}
	out := render(t, "text", mustCheck(t, docWithFindings(t, hostile)))
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PASS forged") || strings.HasPrefix(trimmed, "FORGED path") {
			t.Errorf("a dynamic newline forged the line %q", line)
		}
	}
	if strings.Contains(out, "\r") {
		t.Error("text output carries a carriage return")
	}
	want := strings.Count(render(t, "text", mustCheck(t, docWithFindings(t, flat))), "\n")
	if got := strings.Count(out, "\n"); got != want {
		t.Errorf("dynamic newlines changed the line count: %d, want %d", got, want)
	}
}

func TestTextShowsEveryFinding(t *testing.T) {
	out := render(t, "text", mustFixture(t, "check_full.json"))
	for _, title := range []string{
		"RSA-2048 key generation", "ECDSA-P256 signature", "ECDSA-P384 signature", "TLS 1.0 enabled",
	} {
		if !strings.Contains(out, title) {
			t.Errorf("text output lacks finding %q", title)
		}
	}
	for _, path := range []string{"crypto/keys.go", "svc/sign.py", "crypto/tls.go"} {
		if !strings.Contains(out, path) {
			t.Errorf("text output lacks file %q", path)
		}
	}
}

// Readable text around a stripped character survives.
func TestTextKeepsReadableText(t *testing.T) {
	row := finding("cbom.signature.ecdsa", "high", "svc/a.py", 4, "Safe‮ title")
	out := render(t, "text", mustCheck(t, docWithFindings(t, []map[string]any{row})))
	if !strings.Contains(out, "Safe title") {
		t.Errorf("stripping lost the readable text:\n%s", out)
	}
}
