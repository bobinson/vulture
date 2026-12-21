package main

// Feature 0113 business-logic E2E (plan §4): `vulture check --types
// cwe,cbom --output html=FILE` on a fixture repository writes a page whose
// Summary counts equal the severities of the json report's rows, with the
// cryptography inventory line. The real cwe and cbom engines run in the
// bundled Python, through the real main(), as TestE2E_0108FoldRealEngines
// runs them.
//
// The fixture has two cwe findings (shell command, eval) in app/run.py and
// one cbom finding (ECDH P-256 key) in crypto/sign.py: no site is reported
// by both engines, so the page folds nothing and shows every json row.

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// inventoryLine0113 is the line the page shows when a cbom engine ran.
const inventoryLine0113 = "The full cryptography inventory is in the cyclonedx and csv outputs."

// severities0113 are the five severities, most severe first.
var severities0113 = []string{"critical", "high", "medium", "low", "info"}

var (
	liRE0113         = regexp.MustCompile(`(?is)<li\b[^>]*>(.*?)</li>`)
	countItemRE0113  = regexp.MustCompile(`(?i)^(\d+) (critical|high|medium|low|info)$`)
	tagRE0113        = regexp.MustCompile(`(?s)<[^>]*>`)
	headRE0113       = regexp.MustCompile(`(?is)<head\b.*?</head>`)
	spaceRE0113      = regexp.MustCompile(`\s+`)
	h2RE0113         = regexp.MustCompile(`(?is)<h2\b([^>]*)>(.*?)</h2>`)
	sectionTagRE0113 = regexp.MustCompile(`(?i)<section\b([^>]*)>|</section\s*>`)
	idRE0113         = regexp.MustCompile(`(?i)(?:^|\s)id\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	labelledbyRE0113 = regexp.MustCompile(`(?i)(?:^|\s)aria-labelledby\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

// text0113 is s with tags dropped, entities decoded and white space
// collapsed. It mirrors visibleText in backend/pkg/report/report_test.go,
// which this package cannot import.
func text0113(s string) string {
	s = tagRE0113.ReplaceAllString(headRE0113.ReplaceAllString(s, " "), " ")
	return strings.TrimSpace(spaceRE0113.ReplaceAllString(html.UnescapeString(s), " "))
}

// attr0113 is the value re (an attribute pattern of the vars above) finds
// in the attribute text attrs, "" when absent.
func attr0113(re *regexp.Regexp, attrs string) string {
	m := re.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// summary0113 is the page's Summary as the unit tests define it
// (backend/pkg/report/html_0113_test.go summary0113): the whole
// <section aria-labelledby=ID> whose <h2 id=ID> reads "Summary"; "" when
// the page has none.
func summary0113(page string) string {
	id := ""
	for _, h := range h2RE0113.FindAllStringSubmatch(page, -1) {
		if text0113(h[2]) == "Summary" {
			id = attr0113(idRE0113, h[1])
			break
		}
	}
	if id == "" {
		return ""
	}
	start, depth := -1, 0
	for _, m := range sectionTagRE0113.FindAllStringSubmatchIndex(page, -1) {
		opening := m[2] >= 0
		switch {
		case start < 0 && opening && attr0113(labelledbyRE0113, page[m[2]:m[3]]) == id:
			start, depth = m[0], 1
		case start < 0:
		case opening:
			depth++
		default:
			depth--
			if depth == 0 {
				return page[start:m[1]]
			}
		}
	}
	return ""
}

// mixedFixture0113 is a repository with two cwe findings and one cbom
// finding, at different sites.
func mixedFixture0113(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"app", "crypto"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile0108(t, filepath.Join(dir, "app"), "run.py", []byte(
		"import subprocess\n\n\n"+
			"def run(cmd):\n"+
			"    return subprocess.call(cmd, shell=True)\n\n\n"+
			"def calc(expr):\n"+
			"    return eval(expr)\n"))
	writeFile0108(t, filepath.Join(dir, "crypto"), "sign.py", []byte(
		"from cryptography.hazmat.primitives.asymmetric import ec\n\n\n"+
			"def make_key():\n"+
			"    return ec.generate_private_key(ec.SECP256R1())\n"))
	return dir
}

// pageCounts0113 are the severity count items of the page's Summary, as
// "N severity".
func pageCounts0113(page string) []string {
	var out []string
	for _, li := range liRE0113.FindAllStringSubmatch(summary0113(page), -1) {
		if text := text0113(li[1]); countItemRE0113.MatchString(text) {
			out = append(out, strings.ToLower(text))
		}
	}
	return out
}

func TestCheckHTMLSummaryMatchesJSON_0113(t *testing.T) {
	root := repoRoot0108(t)
	requiresEngines0108(t, root, "cwe", "cbom")
	bin := realCheckout0108(t, root)
	fixture := mixedFixture0113(t)
	out := t.TempDir()
	jsonPath, htmlPath := filepath.Join(out, "out.json"), filepath.Join(out, "out.html")
	r := e2e0108Run(t, bin, 300*time.Second, nil, "check", "--types", "cwe,cbom", "--exit-on", "none",
		"--root", fixture, "--output", "json="+jsonPath, "--output", "html="+htmlPath)
	if r.code != 0 {
		t.Fatalf("exit = %d, want 0 under --exit-on none (stderr %q)", r.code, r.stderr)
	}

	b, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("json not written: %v", err)
	}
	var doc struct {
		Findings []wireRow0108 `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("json output: %v", err)
	}
	byEngine := map[string]int{}
	sites := map[string]bool{}
	want := map[string]int{}
	for _, f := range doc.Findings {
		engine, _, _ := strings.Cut(f.CheckID, ".")
		byEngine[engine]++
		site := f.FilePath + ":" + strconv.Itoa(f.LineStart)
		if sites[site] {
			t.Fatalf("the fixture has two rows at %s: the page would fold them", site)
		}
		sites[site] = true
		want[strings.ToLower(f.Severity)]++
	}
	if byEngine["cwe"] == 0 || byEngine["cbom"] == 0 {
		t.Fatalf("the fixture needs a cwe and a cbom finding, json rows by engine: %v", byEngine)
	}
	wantItems := make([]string, 0, len(severities0113))
	for _, s := range severities0113 {
		wantItems = append(wantItems, strconv.Itoa(want[s])+" "+s)
	}

	pb, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("html not written: %v", err)
	}
	page := string(pb)
	if got := pageCounts0113(page); !slices.Equal(got, wantItems) {
		t.Errorf("page Summary counts = %q, want the json rows' severities %q", got, wantItems)
	}
	if n := strings.Count(page, `<div class="f">`); n != len(doc.Findings) {
		t.Errorf("page shows %d findings, json has %d", n, len(doc.Findings))
	}
	if !strings.Contains(page, inventoryLine0113) {
		t.Errorf("page does not say %q", inventoryLine0113)
	}
}
