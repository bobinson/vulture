package report_test

// Feature 0110 RED suite: HTML renderer, design §5.13 ("html" row) and §10.5
// ("HTML has no <script, no src=/href= to http(s), no @import, and
// entity-escapes a hostile snippet").

import (
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const wantCSP = "default-src 'none'; style-src 'unsafe-inline'"

var (
	metaTag        = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	httpEquivCSP   = regexp.MustCompile(`(?i)http-equiv\s*=\s*["']?content-security-policy`)
	contentAttr    = regexp.MustCompile(`(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	externalURLRef = regexp.MustCompile(`(?i)\b(src|href|action|srcset|poster|data)\s*=\s*["']?\s*(https?:)?//`)
	cssExternalURL = regexp.MustCompile(`(?i)url\(\s*["']?\s*(https?:)?//`)
)

func TestHTMLIsOneSelfContainedPage(t *testing.T) {
	out := render(t, "html", mustFixture(t, "check_changed.json"))
	lower := strings.ToLower(out)
	if !strings.HasPrefix(strings.TrimSpace(lower), "<!doctype html>") {
		t.Error("html output does not start with <!DOCTYPE html>")
	}
	if strings.Count(lower, "<html") != 1 || strings.Count(lower, "</html>") != 1 {
		t.Error("html output is not exactly one page")
	}
	forbidden := []struct {
		what string
		hit  bool
	}{
		{"<script", strings.Contains(lower, "<script")},
		{"@import", strings.Contains(lower, "@import")},
		{"<link", strings.Contains(lower, "<link")},
		{"<iframe", strings.Contains(lower, "<iframe")},
		{"external src/href", externalURLRef.MatchString(out)},
		{"css url() to http(s)", cssExternalURL.MatchString(out)},
		{"javascript: URL", strings.Contains(lower, "javascript:")},
		{"event handler attribute", regexp.MustCompile(`(?i)<[^>]+\son[a-z]+\s*=`).MatchString(out)},
	}
	for _, f := range forbidden {
		if f.hit {
			t.Errorf("html output carries %s", f.what)
		}
	}
}

func TestHTMLContentSecurityPolicyMeta(t *testing.T) {
	out := render(t, "html", mustFixture(t, "check_changed.json"))
	var policies []string
	for _, tag := range metaTag.FindAllString(out, -1) {
		if !httpEquivCSP.MatchString(tag) {
			continue
		}
		if m := contentAttr.FindStringSubmatch(tag); m != nil {
			policies = append(policies, html.UnescapeString(m[1]+m[2]))
		}
	}
	if len(policies) != 1 {
		t.Fatalf("found %d CSP meta tags, want 1", len(policies))
	}
	if strings.TrimSpace(policies[0]) != wantCSP {
		t.Errorf("CSP = %q, want %q", policies[0], wantCSP)
	}
	head := strings.ToLower(out)
	if i, j := strings.Index(head, "content-security-policy"), strings.Index(head, "</head>"); j < 0 || i > j {
		t.Error("the CSP meta is not inside <head>")
	}
}

// A hostile title, description, path or snippet is entity-escaped, never
// markup.
func TestHTMLEscapesHostileStrings(t *testing.T) {
	out := render(t, "html", mustFixture(t, "check_changed.json"))
	lower := strings.ToLower(out)
	for _, raw := range []string{"<script>", "<img", "<b>bold</b>", "<evil>"} {
		if strings.Contains(lower, raw) {
			t.Errorf("hostile string %q reached the page as markup", raw)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt; Certificate") {
		t.Error("the hostile title is not shown entity-escaped")
	}
	if !strings.Contains(visibleText(out), "<script>alert(1)</script> Certificate") {
		t.Error("the escaped title does not read back as the original text")
	}
}

// §5.13: "Score and status words at top".
func TestHTMLScoreAndStatusAtTop(t *testing.T) {
	cases := []struct {
		name, status string
		score        int
	}{
		{"complete", "complete", 43},
		{"failed", "failed", 0},
		{"partial", "partial", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := fixtureDoc(t, "check_full.json")
			inv := doc["engines"].([]any)[0].(map[string]any)["inventory"].(map[string]any)
			inv["score"] = tc.score
			inv["pqc_readiness"].(map[string]any)["status"] = tc.status
			text := visibleText(render(t, "html", mustCheck(t, encodeDoc(t, doc))))
			first := firstIndex(text, "RSA-2048 key generation", "ECDSA-P256 signature", "TLS 1.0 enabled")
			if first < 0 {
				t.Fatal("no finding title on the page")
			}
			top := text[:first]
			if !regexp.MustCompile(`\b` + strconv.Itoa(tc.score) + `\b`).MatchString(top) {
				t.Errorf("score %d is not shown before the findings", tc.score)
			}
			if !strings.Contains(strings.ToLower(top), tc.status) {
				t.Errorf("status word %q is not shown before the findings", tc.status)
			}
		})
	}
}

func firstIndex(s string, subs ...string) int {
	first := -1
	for _, sub := range subs {
		if i := strings.Index(s, sub); i >= 0 && (first < 0 || i < first) {
			first = i
		}
	}
	return first
}

// §5.13: "findings grouped by owner, then file". The fixture has two owners:
// @crypto-team (crypto/keys.go, crypto/tls.go) and @platform (svc/sign.py,
// two findings). Each owner's findings form one contiguous run. ECDSA-P256
// is raised to critical, so a plain severity sort would interleave the owners
// (@platform critical, @crypto-team high, high, @platform low).
func TestHTMLGroupsFindingsByOwnerThenFile(t *testing.T) {
	doc := fixtureDoc(t, "check_full.json")
	for _, f := range doc["findings"].([]any) {
		if row := f.(map[string]any); row["title"] == "ECDSA-P256 signature" {
			row["severity"] = "critical"
		}
	}
	text := visibleText(render(t, "html", mustCheck(t, encodeDoc(t, doc))))
	groups := map[string][]string{
		"@crypto-team": {"RSA-2048 key generation", "TLS 1.0 enabled"},
		"@platform":    {"ECDSA-P256 signature", "ECDSA-P384 signature"},
	}
	span := map[string][2]int{}
	for owner, titles := range groups {
		if !strings.Contains(text, owner) {
			t.Errorf("owner %s is not shown", owner)
		}
		lo, hi := len(text), -1
		for _, title := range titles {
			i := strings.Index(text, title)
			if i < 0 {
				t.Fatalf("finding %q is not shown", title)
			}
			lo, hi = min(lo, i), max(hi, i)
		}
		span[owner] = [2]int{lo, hi}
	}
	a, b := span["@crypto-team"], span["@platform"]
	if !(a[1] < b[0] || b[1] < a[0]) {
		t.Errorf("owners' findings interleave: @crypto-team %v, @platform %v", a, b)
	}
}

// §5.13 "grouped by owner, then file": within one owner, each file's
// findings form one contiguous run, even when severity order would
// interleave them (a.go high, b.go medium, a.go low).
func TestHTMLGroupsByFileWithinOwner(t *testing.T) {
	rows := []map[string]any{
		finding("cbom.signature.ecdsa", "high", "own/a.go", 1, "Alpha first"),
		finding("cbom.signature.ecdsa", "medium", "own/b.go", 2, "Bravo only"),
		finding("cbom.signature.ecdsa", "low", "own/a.go", 9, "Alpha second"),
	}
	for _, row := range rows {
		row["references"] = []string{"owner:@grp"}
	}
	text := visibleText(render(t, "html", mustCheck(t, docWithFindings(t, rows))))
	idx := map[string]int{}
	for _, title := range []string{"Alpha first", "Bravo only", "Alpha second"} {
		if idx[title] = strings.Index(text, title); idx[title] < 0 {
			t.Fatalf("finding %q is not shown", title)
		}
	}
	lo, hi := min(idx["Alpha first"], idx["Alpha second"]), max(idx["Alpha first"], idx["Alpha second"])
	if b := idx["Bravo only"]; lo < b && b < hi {
		t.Errorf("own/b.go's finding sits between own/a.go's findings: %v", idx)
	}
}

// §5.13: "Go html/template only (no text/template, no template.HTML)". A
// static check over the package's non-test sources: no text/template import,
// and no conversion to an html/template trusted-content type, whatever name
// the html/template import is given. Comments are not code, so a comment that
// quotes the rule does not trip it.
func TestHTMLRendererUsesHTMLTemplateOnly(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	bypass := map[string]bool{"HTML": true, "HTMLAttr": true, "JS": true, "JSStr": true,
		"CSS": true, "URL": true, "Srcset": true}
	usesHTMLTemplate := false
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		local := ""
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			switch path {
			case "text/template":
				t.Errorf("%s imports text/template", name)
			case "html/template":
				usesHTMLTemplate = true
				local = "template"
				if imp.Name != nil {
					local = imp.Name.Name
				}
			}
		}
		if local == "" {
			continue
		}
		if local == "." {
			t.Errorf("%s dot-imports html/template, which hides its trusted-content types", name)
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == local && bypass[sel.Sel.Name] {
				t.Errorf("%s uses %s.%s, which bypasses html/template escaping", name, local, sel.Sel.Name)
			}
			return true
		})
	}
	if !usesHTMLTemplate {
		t.Error("no source file of the package imports html/template")
	}
}
