package main

// Feature 0108 S13 E2E tests (design §5.6, Q1): a site that cwe and cbom both
// report is shown once, with both engines named, through the real main().
//
// TestE2E_0108FoldRealEngines launches this test binary as the CLI from a
// directory pyruntime reads as a checkout (agents/ is a link to this
// repository's agents/), so the real cwe and cbom engines run in the bundled
// Python on a fixture with one RSA-1024 key, which cwe (crypto_check, weak
// key) and cbom (key establishment) both tag CWE-326 on one line. It skips
// only through requires_engine (shared.testing.offline_engines), the S3
// helper every 0108 test that runs a real engine calls first.
//
// The other cases answer a fixed report from a python3 stand-in, so the
// fold reaches every format through main() with no Python at all.

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// fold0108 is the site the fixed reports fold, and its two check_ids.
const (
	foldPath0108   = "app/keys.py"
	foldLine0108   = 12
	foldCWEID0108  = "cwe.crypto.weak_key"
	foldCBOMID0108 = "cbom.key_establishment.rsa"
)

// sitesNote0108 matches the count the text findings line adds for one
// folded site; sitesNote2_0108 for two.
var (
	sitesNote0108   = regexp.MustCompile(`\b1 sites? reported by more than one engine\b`)
	sitesNote2_0108 = regexp.MustCompile(`\b2 sites reported by more than one engine\b`)
)

// repoRoot0108 is this repository's root (the cli tests run in cli/).
func repoRoot0108(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// devPython0108 is the dev venv's interpreter, which has pytest and
// jsonschema; the test fails when it is missing (`make build-agents-dev`).
func devPython0108(t *testing.T, root string) string {
	t.Helper()
	py := filepath.Join(root, "agents", ".venv-dev", "bin", "python3")
	if _, err := os.Stat(py); err != nil {
		t.Fatalf("no dev venv at %s (run `make build-agents-dev`): %v", py, err)
	}
	return py
}

// requiresEngineProg calls requires_engine for each type and exits 3 with
// the skip reason when it skips.
const requiresEngineProg = `import sys
sys.path[:0] = [sys.argv[1]]
import pytest
from shared.testing.offline_engines import requires_engine
for t in sys.argv[2:]:
    try:
        requires_engine(t)
    except pytest.skip.Exception as exc:
        print(exc)
        raise SystemExit(3)
`

// requiresEngines0108 skips the test when requires_engine skips for one of
// types (a fast rollback); any other failure of the call fails the test.
func requiresEngines0108(t *testing.T, root string, types ...string) {
	t.Helper()
	args := append([]string{"-I", "-c", requiresEngineProg, filepath.Join(root, "agents", "shared")}, types...)
	out, err := exec.Command(devPython0108(t, root), args...).CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return
	case errors.As(err, &ee) && ee.ExitCode() == 3:
		t.Skipf("requires_engine: %s", strings.TrimSpace(string(out)))
	default:
		t.Fatalf("requires_engine did not run: %v\n%s", err, out)
	}
}

// realCheckout0108 is a directory pyruntime reads as a checkout, its agents/
// a link to this repository's, with a copy of this test binary in it.
func realCheckout0108(t *testing.T, root string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "backend"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile0108(t, filepath.Join(dir, "backend"), "go.mod", []byte("module example.invalid/backend\n"))
	if err := os.Symlink(filepath.Join(root, "agents"), filepath.Join(dir, "agents")); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin", "vulture")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	copyExecutable0108(t, os.Args[0], bin)
	return bin
}

// rsaFixture0108 is a repository with one RSA-1024 key at app/keys.py:5.
func rsaFixture0108(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile0108(t, filepath.Join(dir, "app"), "keys.py", []byte(
		"from cryptography.hazmat.primitives.asymmetric import rsa\n\n\n"+
			"def make_key():\n"+
			"    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"))
	return dir
}

// wireRow0108 is the part of a vulture-check/1 finding these tests read.
type wireRow0108 struct {
	CheckID   string `json:"check_id"`
	Severity  string `json:"severity"`
	Category  string `json:"category"`
	FilePath  string `json:"file_path"`
	LineStart int    `json:"line_start"`
}

// textRows0108 are the row lines of the text file group headed
// `file: <path>`, each with the line after it.
func textRows0108(t *testing.T, out, path string) (rows, next []string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	at := slices.Index(lines, "file: "+path)
	if at < 0 {
		t.Fatalf("no header %q in:\n%s", "file: "+path, out)
	}
	rowRE := regexp.MustCompile(`^\s+(\d+|-)\s+[A-Z]+\s`)
	for i := at + 1; i < len(lines) && lines[i] != "" && !strings.HasPrefix(lines[i], "file: "); i++ {
		if rowRE.MatchString(lines[i]) && i+1 < len(lines) {
			rows, next = append(rows, lines[i]), append(next, strings.TrimSpace(lines[i+1]))
		}
	}
	return rows, next
}

// findingsLine0108 is the text line that starts `Findings: `.
func findingsLine0108(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Findings: ") {
			return l
		}
	}
	return ""
}

// sarifSchemaProg validates a SARIF file against the vendored schema.
const sarifSchemaProg = `import json, sys
from jsonschema import Draft4Validator
schema = json.load(open(sys.argv[1]))
doc = json.load(open(sys.argv[2]))
errors = [e.message for e in Draft4Validator(schema).iter_errors(doc)]
print("\n".join(errors))
raise SystemExit(1 if errors else 0)
`

// sarifValid0108 fails the test when the SARIF file at path is not valid
// SARIF 2.1.0 (agents/cbom/cbom_agent/data/schemas/sarif-2.1.0.schema.json).
func sarifValid0108(t *testing.T, root, path string) {
	t.Helper()
	schema := filepath.Join(root, "agents", "cbom", "cbom_agent", "data", "schemas", "sarif-2.1.0.schema.json")
	if out, err := exec.Command(devPython0108(t, root), "-I", "-c", sarifSchemaProg, schema, path).CombinedOutput(); err != nil {
		t.Errorf("the SARIF output is not valid SARIF 2.1.0: %v\n%s", err, out)
	}
}

// sarifFoldResult0108 is a SARIF result with the properties the fold adds.
type sarifFoldResult0108 struct {
	RuleID     string `json:"ruleId"`
	Properties struct {
		Engines []string         `json:"vultureEngines"`
		Folded  []map[string]any `json:"vultureFoldedResults"`
	} `json:"properties"`
}

// sarifResults0108 decodes the results of the SARIF file at path.
func sarifResults0108(t *testing.T, path string) []sarifFoldResult0108 {
	t.Helper()
	var log struct {
		Runs []struct {
			Results []sarifFoldResult0108 `json:"results"`
		} `json:"runs"`
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("SARIF not written: %v", err)
	}
	if err := json.Unmarshal(b, &log); err != nil || len(log.Runs) != 1 {
		t.Fatalf("SARIF does not decode to one run (%v):\n%s", err, b)
	}
	return log.Runs[0].Results
}

// The real engines on the RSA-1024 fixture: the JSON keeps both rows, the
// text shows one row naming both engines, SARIF has one schema-valid result
// for the site, and the exit code is the unfolded rows' (cwe high blocks).
func TestE2E_0108FoldRealEngines(t *testing.T) {
	root := repoRoot0108(t)
	requiresEngines0108(t, root, "cwe", "cbom")
	bin := realCheckout0108(t, root)
	fixture := rsaFixture0108(t)
	out := t.TempDir()
	jsonPath, sarifPath := filepath.Join(out, "out.json"), filepath.Join(out, "out.sarif")
	r := e2e0108Run(t, bin, 300*time.Second, nil, "check", "--types", "cwe,cbom", "--root", fixture,
		"--output", "text", "--output", "json="+jsonPath, "--output", "sarif="+sarifPath)

	b, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("json not written (exit %d, stderr %q): %v", r.code, r.stderr, err)
	}
	var doc struct {
		Findings []wireRow0108 `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("json output: %v", err)
	}
	var cwe, cbom []wireRow0108
	for _, f := range doc.Findings {
		if f.FilePath != "app/keys.py" || f.LineStart != 5 {
			continue
		}
		switch {
		case strings.HasPrefix(f.CheckID, "cwe."):
			cwe = append(cwe, f)
		case strings.HasPrefix(f.CheckID, "cbom."):
			cbom = append(cbom, f)
		}
	}
	if len(cwe) != 1 || len(cbom) != 1 || cwe[0].Category != cbom[0].Category {
		t.Fatalf("the fixture is not one site both engines report: json rows at app/keys.py:5 cwe %+v, cbom %+v", cwe, cbom)
	}
	if !strings.EqualFold(cwe[0].Severity, "high") {
		t.Fatalf("the cwe row is %s, want high (it blocks under cwe's default gate)", cwe[0].Severity)
	}
	if r.code != exitBlocked {
		t.Errorf("exit = %d, want 1: the unfolded cwe high row blocks (stderr %q)", r.code, r.stderr)
	}

	rows, next := textRows0108(t, r.stdout, "app/keys.py")
	if len(rows) != 1 || !strings.Contains(rows[0], cwe[0].CheckID) {
		t.Fatalf("text rows of app/keys.py = %q, want the one cwe row %s:\n%s", rows, cwe[0].CheckID, r.stdout)
	}
	want := "found by: cwe (" + cwe[0].CheckID + ", " + strings.ToUpper(cwe[0].Severity) + "), cbom (" +
		cbom[0].CheckID + ", " + strings.ToUpper(cbom[0].Severity) + ")"
	if next[0] != want {
		t.Errorf("line under the shown row = %q, want %q", next[0], want)
	}
	if line := findingsLine0108(r.stdout); !sitesNote0108.MatchString(line) {
		t.Errorf("findings line = %q, want the count of sites reported by more than one engine", line)
	}

	results := sarifResults0108(t, sarifPath)
	var site []sarifFoldResult0108
	for _, res := range results {
		if res.RuleID == cbom[0].CheckID {
			t.Errorf("SARIF has a result of the folded cbom row")
		}
		if res.RuleID == cwe[0].CheckID {
			site = append(site, res)
		}
	}
	if len(site) != 1 || !slices.Equal(site[0].Properties.Engines, []string{"cwe", "cbom"}) || len(site[0].Properties.Folded) != 2 {
		t.Errorf("SARIF results of the site = %+v, want one with vultureEngines [cwe cbom] and two vultureFoldedResults", site)
	}
	sarifValid0108(t, root, sarifPath)
}

// foldRow0108 is one finding row of the fixed reports.
func foldRow0108(id, sev, path string, line int, cat string) map[string]any {
	return map[string]any{
		"check_id": id, "severity": sev, "category": cat, "title": "title of " + id, "description": "",
		"file_path": path, "line_start": line, "line_end": line, "code_snippet": "",
		"recommendation": "fix " + id, "references": []string{},
	}
}

// foldTLS0108 is the second site the fixed reports fold: cwe and cbom both
// high, so with no gate registry order decides.
const (
	foldTLSPath0108   = "app/tls.py"
	foldTLSCWEID0108  = "cwe.crypto.broken_algorithm"
	foldTLSCBOMID0108 = "cbom.protocol.tls"
)

// foldReport0108 is a fixed report: the pair at app/keys.py:12 (cwe
// severity cweSev, cbom high; cbomLine moves the cbom row off the site), the
// pair at app/tls.py:7 (both high), two cwe rows at app/hash.py:3 (one
// engine: never folded), a cwe and a cbom row at app/cfg.py:2 with no
// category and two titles (two title keys: never folded) and the CycloneDX
// document. gated puts cwe's gate at
// high (its high rows block); else no gate applies.
func foldReport0108(t *testing.T, gated bool, cweSev string, cbomLine int) []byte {
	t.Helper()
	findings := []map[string]any{
		foldRow0108(foldCWEID0108, cweSev, foldPath0108, foldLine0108, "CWE-326"),
		foldRow0108("cwe.crypto.weak_hash", "medium", "app/hash.py", 3, "CWE-328"),
		foldRow0108("cwe.crypto.hash_reuse", "low", "app/hash.py", 3, "CWE-328"),
		foldRow0108(foldTLSCWEID0108, "high", foldTLSPath0108, 7, "CWE-327"),
		foldRow0108("cwe.config.debug", "low", "app/cfg.py", 2, ""),
		foldRow0108(foldCBOMID0108, "high", foldPath0108, cbomLine, "CWE-326"),
		foldRow0108(foldTLSCBOMID0108, "high", foldTLSPath0108, 7, "CWE-327"),
		foldRow0108("cbom.inventory.config", "low", "app/cfg.py", 2, ""),
	}
	cweBy := map[string]any{"medium": 1, "low": 2, "high": 1}
	cweBy[cweSev] = cweBy[cweSev].(int) + 1
	verdict, exitOn, blocking := "pass", any(nil), []any{}
	if gated {
		verdict, exitOn, blocking = "blocked", "high", []any{3}
		if cweSev == "high" {
			blocking = []any{0, 3}
		}
	}
	return chk0110Patch(t, chk0110Report(t, verdict, findings, nil, true), func(rep map[string]any) {
		cbom := rep["engines"].([]any)[0].(map[string]any)
		cbom["exit_on"] = nil
		cbom["summary"] = map[string]any{"findings": 3, "blocking": 0, "scanned": 3, "outside_file_set": 0,
			"by_severity": map[string]any{"high": 2, "low": 1}}
		cwe := map[string]any{"type": "cwe", "status": "complete", "errors": []any{}, "exit_on": exitOn, "inventory": map[string]any{},
			"summary": map[string]any{"findings": 5, "blocking": len(blocking), "scanned": 4, "outside_file_set": 0,
				"by_severity": cweBy}}
		rep["engines"] = []any{cwe, cbom}
		rep["blocking_rows"] = blocking
		rep["exit_on"] = exitOn
	})
}

// noFold0108 checks the two rows at app/hash.py:3 (one engine) and
// the two at app/cfg.py:2 (two title keys) stay two rows each, none naming
// engines.
func noFold0108(t *testing.T, text string) {
	t.Helper()
	for _, path := range []string{"app/hash.py", "app/cfg.py"} {
		rows, next := textRows0108(t, text, path)
		if len(rows) != 2 || slices.ContainsFunc(next, func(l string) bool { return strings.HasPrefix(l, "found by") }) {
			t.Errorf("%s rows = %q, next %q; want two rows, not folded", path, rows, next)
		}
	}
}

// foldRun0108 runs check through main() on the fixed report with every
// format: text on stdout, the rest to files. It returns the run and each
// output by format.
func foldRun0108(t *testing.T, report []byte, code string, extra ...string) (scan0110Result, map[string]string) {
	t.Helper()
	types := offline0108(t)
	bin, dir := e2eOutputs0108(t, report, code)
	formats := []string{"md", "html", "sarif", "github", "gitlab", "junit", "json"}
	if slices.Contains(types, documentEngine["cyclonedx"]) {
		formats = append(formats, "cyclonedx", "csv")
	}
	args := append([]string{"check", "--types", strings.Join(types, ","), "--output", "text"}, extra...)
	for _, f := range formats {
		args = append(args, "--output", f+"="+filepath.Join(dir, "out."+f))
	}
	r := e2e0108Run(t, bin, 60*time.Second, nil, args...)
	outs := map[string]string{"text": r.stdout}
	for _, f := range formats {
		b, err := os.ReadFile(filepath.Join(dir, "out."+f))
		if err != nil {
			t.Fatalf("--output %s not written (exit %d, stderr %q): %v", f, r.code, r.stderr, err)
		}
		outs[f] = string(b)
	}
	return r, outs
}

// Every format through main(): the gated cwe row is shown and names cbom;
// the JSON is the engine's bytes, both rows; exit as the unfolded rows give.
func TestE2E_0108FoldEveryFormatThroughMain(t *testing.T) {
	report := foldReport0108(t, true, "high", foldLine0108)
	r, outs := foldRun0108(t, report, "1")
	if r.code != exitBlocked {
		t.Errorf("exit = %d, want 1 (stderr %q)", r.code, r.stderr)
	}
	foundBy := "found by: cwe (" + foldCWEID0108 + ", HIGH), cbom (" + foldCBOMID0108 + ", HIGH)"
	rows, next := textRows0108(t, outs["text"], foldPath0108)
	if len(rows) != 1 || !strings.Contains(rows[0], foldCWEID0108) || next[0] != foundBy {
		t.Errorf("text rows of %s = %q, next %q; want the cwe row and %q", foldPath0108, rows, next, foundBy)
	}
	if !sitesNote2_0108.MatchString(findingsLine0108(outs["text"])) {
		t.Errorf("text findings line %q lacks the count of 2 sites", findingsLine0108(outs["text"]))
	}
	noFold0108(t, outs["text"])
	also := "(also reported by cbom: " + foldCBOMID0108 + ")"
	checks := map[string][]string{
		"md":     {"found by:", foldCBOMID0108},
		"html":   {"found by: cwe (", foldCBOMID0108},
		"sarif":  {`"vultureEngines"`, `"vultureFoldedResults"`},
		"github": {also},
		"gitlab": {also},
		"junit":  {"<properties>", foldCBOMID0108},
	}
	for format, wants := range checks {
		for _, want := range wants {
			if !strings.Contains(outs[format], want) {
				t.Errorf("%s output lacks %q:\n%s", format, want, outs[format])
			}
		}
	}
	if strings.Contains(outs["github"], "title="+foldCBOMID0108) {
		t.Errorf("github annotates the folded cbom row:\n%s", outs["github"])
	}
	if outs["json"] != string(report) && strings.TrimSuffix(outs["json"], "\n") != string(report) {
		t.Errorf("json output is not the engine's bytes:\n%s\nwant\n%s", outs["json"], report)
	}
}

// --exit-on none: no gate applies, so the more severe cbom row is shown and
// names cwe; exit 0 as the unfolded rows give.
func TestE2E_0108FoldWithoutGateThroughMain(t *testing.T) {
	r, outs := foldRun0108(t, foldReport0108(t, false, "medium", foldLine0108), "0", "--exit-on", "none")
	if r.code != 0 {
		t.Errorf("exit = %d, want 0 (stderr %q)", r.code, r.stderr)
	}
	foundBy := "found by: cbom (" + foldCBOMID0108 + ", HIGH), cwe (" + foldCWEID0108 + ", MEDIUM)"
	rows, next := textRows0108(t, outs["text"], foldPath0108)
	if len(rows) != 1 || !strings.Contains(rows[0], foldCBOMID0108) || next[0] != foundBy {
		t.Errorf("text rows of %s = %q, next %q; want the cbom row and %q", foldPath0108, rows, next, foundBy)
	}
	if want := "(also reported by cwe: " + foldCWEID0108 + ")"; !strings.Contains(outs["github"], want) {
		t.Errorf("github output lacks %q:\n%s", want, outs["github"])
	}
	// A tie with no gate goes to registry order: cwe before cbom.
	tie := "found by: cwe (" + foldTLSCWEID0108 + ", HIGH), cbom (" + foldTLSCBOMID0108 + ", HIGH)"
	rows, next = textRows0108(t, outs["text"], foldTLSPath0108)
	if len(rows) != 1 || !strings.Contains(rows[0], foldTLSCWEID0108) || next[0] != tie {
		t.Errorf("text rows of %s = %q, next %q; want the cwe row and %q", foldTLSPath0108, rows, next, tie)
	}
	noFold0108(t, outs["text"])
}

// green at RED (guard): the cbom documents are cbom's inventory and are not
// folded: cyclonedx and csv are byte for byte those of the same run with
// nothing to fold.
func TestE2E_0108FoldLeavesDocumentsThroughMain(t *testing.T) {
	if !slices.Contains(offline0108(t), documentEngine["cyclonedx"]) {
		t.Fatalf("the document engine %q is not an offline type", documentEngine["cyclonedx"])
	}
	_, folded := foldRun0108(t, foldReport0108(t, true, "high", foldLine0108), "1")
	_, apart := foldRun0108(t, foldReport0108(t, true, "high", foldLine0108+1), "1")
	for _, f := range []string{"cyclonedx", "csv"} {
		if folded[f] == "" || folded[f] != apart[f] {
			t.Errorf("%s output differs when a site is folded:\n%s\nwant\n%s", f, folded[f], apart[f])
		}
	}
}
