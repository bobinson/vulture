package main

// Feature 0108 S8 (design §5.2, §5.4; audits #2, #18, #32): the three new
// check formats (github, gitlab, junit) on stdout; one Prepare per run,
// whatever the number of outputs (the package variable prepareReport is the
// one place the CLI prepares, so a test counts its calls); --color always
// colours only the text on stdout; writeOutput and renderOutput keep their
// signatures and their bytes; and the engine note `vulture check: note:
// engine of each finding unknown…` goes to stderr once, the exit code
// staying the verdict's.
//
// Every type passed to check comes from agentregistry.OfflineTypes()
// (firstOffline0108), never a literal. The TestE2E_ cases run the real
// main() in a child (check_e2e_0108_test.go), so `go test -run
// 'TestE2E_0108|TestScan0110Probe'` alone reaches the S8 Go lines too.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/pkg/report"
)

// note0108 starts the stderr line of the engine note (design §5.2).
const note0108 = "vulture check: note: engine of each finding unknown"

// esc0108 starts every ANSI escape sequence.
const esc0108 = "\x1b"

// out0108Finding is one finding of check_id id, severity sev, in path.
func out0108Finding(id, sev, path string, line int) map[string]any {
	f := chk0110Finding(sev)
	f["check_id"], f["file_path"], f["line_start"], f["line_end"] = id, path, line, line
	f["title"] = "Finding " + id
	return f
}

// oneFinding0108 is a pass report of typ with one high finding.
func oneFinding0108(t *testing.T, typ string) []byte {
	t.Helper()
	b := chk0110Report(t, "pass", []map[string]any{out0108Finding("x.high", "high", "src/keys.py", 3)}, nil, true)
	return chk0110Patch(t, b, func(rep map[string]any) {
		rep["engines"].([]any)[0].(map[string]any)["type"] = typ
	})
}

// secondType0108 is a second engine type for a two-engine report: the
// second offline type, or a made-up one while there is only one.
func secondType0108(t *testing.T) string {
	t.Helper()
	if types := offline0108(t); len(types) > 1 {
		return types[1]
	}
	return offline0108(t)[0] + "-other"
}

// twoEngine0108 is a report with two engine blocks and three findings;
// with summary, the blocks' counts (2 and 1) add up to the findings.
func twoEngine0108(t *testing.T, verdict string, summary bool) []byte {
	t.Helper()
	first, second := firstOffline0108(t), secondType0108(t)
	findings := []map[string]any{
		out0108Finding("a.one", "high", "a.py", 1), out0108Finding("a.two", "low", "b.py", 2),
		out0108Finding("b.one", "medium", "c.py", 3),
	}
	return chk0110Patch(t, chk0110Report(t, verdict, findings, nil, false), func(rep map[string]any) {
		block := rep["engines"].([]any)[0].(map[string]any)
		other := map[string]any{"type": second, "status": "complete", "errors": []any{}, "inventory": map[string]any{}}
		block["type"] = first
		if summary {
			block["summary"] = map[string]any{"findings": 2}
			other["summary"] = map[string]any{"findings": 1}
		}
		rep["engines"] = []any{block, other}
	})
}

// countPrepare0108 replaces prepareReport for the test with a wrapper of
// report.Prepare that counts its calls and keeps the last result.
func countPrepare0108(t *testing.T) (calls *int, last *report.Prepared) {
	t.Helper()
	calls, last = new(int), new(report.Prepared)
	set0108(t, &prepareReport, func(r report.Report) report.Prepared {
		*calls++
		*last = report.Prepare(r)
		return *last
	})
	return calls, last
}

// checkFormatParses0108 fails the test when out is not what format writes.
func checkFormatParses0108(t *testing.T, format, out string) {
	t.Helper()
	switch format {
	case "github":
		if !strings.HasPrefix(out, "::error file=") {
			t.Errorf("github stdout %q does not start with ::error file=", out)
		}
	case "gitlab":
		var rows []map[string]any
		if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) == 0 {
			t.Errorf("gitlab stdout is not a non-empty JSON array (%v): %q", err, out)
		}
	case "junit":
		var s struct {
			XMLName xml.Name `xml:"testsuites"`
			Suites  []struct {
				Name string `xml:"name,attr"`
			} `xml:"testsuite"`
		}
		if err := xml.Unmarshal([]byte(out), &s); err != nil || len(s.Suites) == 0 {
			t.Errorf("junit stdout is not <testsuites> with a suite (%v): %q", err, out)
		}
	}
}

func TestCheckNewFormatsToStdout_0108(t *testing.T) {
	typ := firstOffline0108(t)
	for _, format := range []string{"github", "gitlab", "junit"} {
		t.Run(format, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: oneFinding0108(t, typ)}}
			if code := h.run("--types", typ, "--output", format); code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			checkFormatParses0108(t, format, h.stdout.String())
		})
	}
}

func TestCheckPreparesOnceAndColoursStdoutText_0108(t *testing.T) {
	typ := firstOffline0108(t)
	calls, last := countPrepare0108(t)
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.sarif"), filepath.Join(dir, "b.md")
	h := &chk0110Harness{child: chk0110Child{stdout: oneFinding0108(t, typ)}}
	code := h.run("--types", typ, "--color", "always", "--output", "text", "--output", "sarif="+a, "--output", "md="+b)
	if code != exitPass {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if *calls != 1 {
		t.Fatalf("prepareReport called %d times for three outputs, want 1", *calls)
	}
	var want bytes.Buffer
	if err := report.RenderPreparedText(&want, *last, report.TextOptions{Color: true}); err != nil {
		t.Fatal(err)
	}
	if got := h.stdout.String(); got != want.String() || !strings.Contains(got, esc0108) {
		t.Errorf("stdout is not the coloured text of the one Prepared:\n%q\nwant\n%q", got, want.String())
	}
	for path, format := range map[string]string{a: "sarif", b: "md"} {
		var buf bytes.Buffer
		if err := report.RenderPrepared(&buf, format, *last); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != buf.String() || strings.Contains(string(got), esc0108) {
			t.Errorf("%s file differs from RenderPrepared of the one Prepared (%v)", format, err)
		}
	}
}

func TestCheckColourOnlyForStdoutText_0108(t *testing.T) {
	typ := firstOffline0108(t)
	cases := []struct {
		name   string
		args   []string
		colour bool
	}{
		{"always", []string{"--color", "always"}, true},
		{"always, text to a file", []string{"--color", "always", "--output", "text=" + filepath.Join(t.TempDir(), "r.txt")}, false},
		{"never", []string{"--color", "never"}, false},
		{"auto to a buffer", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: oneFinding0108(t, typ)}}
			if code := h.run(append([]string{"--types", typ}, tc.args...)...); code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if got := strings.Contains(h.stdout.String(), esc0108); got != tc.colour {
				t.Errorf("stdout coloured %v, want %v: %q", got, tc.colour, h.stdout.String())
			}
		})
	}
	file := filepath.Join(t.TempDir(), "r.txt")
	h := &chk0110Harness{child: chk0110Child{stdout: oneFinding0108(t, typ)}}
	if code := h.run("--types", typ, "--color", "always", "--output", "text="+file); code != exitPass {
		t.Fatalf("exit = %d", code)
	}
	if b, err := os.ReadFile(file); err != nil || strings.Contains(string(b), esc0108) || !strings.Contains(string(b), "file: ") {
		t.Errorf("text file %q (%v): want the new layout and no colour", b, err)
	}
}

// writeOutput and renderOutput keep their signatures (check_cov_test.go
// calls them) and write what report.Render writes; each prepares once.
func TestWriteOutputAndRenderOutputKeepTheirBytes_0108(t *testing.T) {
	raw := oneFinding0108(t, firstOffline0108(t))
	rep, err := report.FromCheckJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := countPrepare0108(t)
	for _, format := range []string{"text", "sarif", "html", "md", "github", "gitlab", "junit"} {
		var want bytes.Buffer
		if err := report.Render(&want, format, rep); err != nil {
			t.Errorf("%s: Render: %v", format, err)
			continue
		}
		before := *calls
		var got bytes.Buffer
		if err := renderOutput(&got, format, raw, rep); err != nil || got.String() != want.String() {
			t.Errorf("%s: renderOutput wrote other bytes (%v)", format, err)
		}
		if *calls != before+1 {
			t.Errorf("%s: renderOutput prepared %d times, want 1", format, *calls-before)
		}
		var stdout bytes.Buffer
		if err := writeOutput(&stdout, outputSpec{format: format}, raw, rep); err != nil || stdout.String() != want.String() {
			t.Errorf("%s: writeOutput to stdout wrote other bytes (%v)", format, err)
		}
		path := filepath.Join(t.TempDir(), "out."+format)
		if err := writeOutput(&stdout, outputSpec{format: format, path: path}, raw, rep); err != nil {
			t.Errorf("%s: writeOutput to a file: %v", format, err)
		} else if b, _ := os.ReadFile(path); string(b) != want.String() {
			t.Errorf("%s: writeOutput file differs", format)
		}
	}
	var got bytes.Buffer
	if err := renderOutput(&got, "json", raw, rep); err != nil || got.String() != string(raw) {
		t.Errorf("json: renderOutput must write the engine's own bytes (%v)", err)
	}
	got.Reset()
	if err := renderOutput(&got, "cyclonedx", raw, rep); err != nil || !strings.Contains(got.String(), `"bomFormat"`) {
		t.Errorf("cyclonedx: renderOutput must write the document (%v): %q", err, got.String())
	}
}

func TestCheckEngineNoteOnStderrOnce_0108(t *testing.T) {
	typ := firstOffline0108(t)
	h := &chk0110Harness{child: chk0110Child{stdout: twoEngine0108(t, "blocked", false), code: 1}}
	if code := h.run("--types", typ, "--output", "text", "--output", "sarif="+filepath.Join(t.TempDir(), "s.sarif")); code != exitBlocked {
		t.Fatalf("exit = %d, want the verdict's 1 (stderr %q)", code, h.stderr.String())
	}
	if n := strings.Count(h.stderr.String(), note0108); n != 1 {
		t.Errorf("stderr holds the note %d times, want once: %q", n, h.stderr.String())
	}
	ok := &chk0110Harness{child: chk0110Child{stdout: twoEngine0108(t, "pass", true)}}
	if code := ok.run("--types", typ); code != exitPass || strings.Contains(ok.stderr.String(), "note:") {
		t.Errorf("counts that add up: exit %d, stderr %q; want 0 and no note", code, ok.stderr.String())
	}
}

// --- through the real main() ---

// richReport0108 is a blocked report with three engines (one without
// findings), summaries and
// blocking_rows, a baseline block, partly and not scanned files, files
// skipped, more rows than the github cap, a row without a line, one of
// unknown severity and a hostile title: every new renderer has work.
func richReport0108(t *testing.T) []byte {
	t.Helper()
	first, second := firstOffline0108(t), secondType0108(t)
	var findings []map[string]any
	var blocking []any
	for i, sev := range []string{"critical", "high", "medium", "low", "info", "urgent"} {
		for j := range 12 {
			f := out0108Finding("r."+sev, sev, "src/"+sev+".py", j*10)
			f["line_end"] = j*10 + 2
			if i == 0 && j == 0 {
				f["title"] = "ok\n::error::forged"
				f["category"] = "CWE-89"
				f["references"] = []string{"owner:@app-team"}
			}
			if i < 2 {
				blocking = append(blocking, len(findings))
			}
			findings = append(findings, f)
		}
	}
	// Rows on one line of one file: the text sort falls through to severity, then check_id.
	findings = append(findings, out0108Finding("t.b", "low", "src/critical.py", 0), out0108Finding("t.a", "low", "src/critical.py", 0),
		out0108Finding("t.c", "high", "src/critical.py", 0))
	findings = append(findings, out0108Finding("s.only", "high", "lib/x.py", 4))
	n := len(findings)
	return chk0110Patch(t, chk0110Report(t, "blocked", findings, nil, true), func(rep map[string]any) {
		block := rep["engines"].([]any)[0].(map[string]any)
		block["type"], block["exit_on"] = first, "high"
		block["summary"] = map[string]any{"findings": n - 1, "blocking": len(blocking), "scanned": 6, "outside_file_set": 1,
			"by_severity": map[string]any{"critical": 12, "high": 12, "medium": 12, "low": 12, "info": 12}}
		other := map[string]any{"type": second, "status": "partial", "errors": []any{}, "exit_on": nil, "inventory": map[string]any{},
			"summary": map[string]any{"findings": 1, "blocking": 0, "by_severity": map[string]any{"high": 1}}}
		idle := map[string]any{"type": second + "-idle", "status": "complete", "errors": []any{}, "exit_on": nil, "inventory": map[string]any{},
			"summary": map[string]any{"findings": 0, "blocking": 0, "by_severity": map[string]any{}}}
		rep["engines"] = []any{block, other, idle}
		rep["blocking_rows"] = blocking
		rows := rep["findings"].([]any)
		for i, r := range rows {
			r.(map[string]any)["baseline"] = i == 30 // a medium row, not in blocking_rows
		}
		rep["baseline"] = map[string]any{"path": "base.json", "matched": 1, "new": n - 1, "stale": nil}
		rep["files_skipped"] = 2
		rep["not_scanned"] = []any{
			map[string]any{"path": "app/wide.py", "reason": "long_lines_skipped", "partial": true, "lines_skipped": 3},
			map[string]any{"path": "vendor/big.js", "reason": "too_large"},
		}
	})
}

// e2eOutputs0108 is a checkout answering report with exit code code, and a
// directory for the output files.
func e2eOutputs0108(t *testing.T, report []byte, code string) (bin, dir string) {
	t.Helper()
	dir = t.TempDir()
	reportFile := writeFile0108(t, dir, "report.json", report)
	return e2e0108Checkout(t, replyScript0108(filepath.Join(dir, "args.txt"), reportFile, code)), dir
}

func TestE2E_0108CheckOutputsThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, dir := e2eOutputs0108(t, richReport0108(t), "1")
	files := map[string]string{}
	args := []string{"check", "--types", typ, "--color", "always", "--output", "text"}
	for _, f := range []string{"github", "gitlab", "junit", "sarif", "md", "html"} {
		files[f] = filepath.Join(dir, "out."+f)
		args = append(args, "--output", f+"="+files[f])
	}
	r := e2e0108Run(t, bin, 60*time.Second, nil, args...)
	if r.code != exitBlocked {
		t.Fatalf("exit = %d, want the verdict's 1 (stderr %q)", r.code, r.stderr)
	}
	for _, want := range []string{esc0108, "file: ", "Skipped: 2 selected files no engine read", "(1 in baseline, not shown)", "gate high:", "owner: @app-team"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout text lacks %q:\n%s", want, r.stdout)
		}
	}
	read := func(f string) string {
		b, err := os.ReadFile(files[f])
		if err != nil {
			t.Fatalf("output %s not written: %v", f, err)
		}
		return string(b)
	}
	github := read("github")
	if n := strings.Count(github, "::error file="); n != 10 || !strings.Contains(github, "more findings") || strings.Count(github, "\n") > 30 {
		t.Errorf("github: %d ::error lines, want 10 and one overflow line:\n%s", n, github)
	}
	checkFormatParses0108(t, "gitlab", read("gitlab"))
	checkFormatParses0108(t, "junit", read("junit"))
	for f, want := range map[string]string{"sarif": "vulture-check/full/", "md": "| Engine |", "html": "gate high:", "junit": `name="no findings"`} {
		if out := read(f); !strings.Contains(out, want) || strings.Contains(out, esc0108) {
			t.Errorf("%s output lacks %q or holds colour:\n%s", f, want, out)
		}
	}
}

// A failed write is exit 2, named on stderr; the other outputs are written.
func TestE2E_0108FailedWriteThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, dir := e2eOutputs0108(t, oneFinding0108(t, typ), "0")
	junit := filepath.Join(dir, "out.junit")
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, "--output", "github",
		"--output", "sarif="+filepath.Join(dir, "missing", "out.sarif"), "--output", "junit="+junit)
	if r.code != exitError || !strings.Contains(r.stderr, "vulture check: --output sarif:") {
		t.Fatalf("exit %d, stderr %q; want 2 and the failed --output sarif named", r.code, r.stderr)
	}
	if b, err := os.ReadFile(junit); err != nil || !strings.Contains(string(b), "<testsuites") || !strings.HasPrefix(r.stdout, "::error file=") {
		t.Errorf("the other outputs were not written (%v): stdout %q", err, r.stdout)
	}
}

func TestE2E_0108FailedEngineJUnitThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	failed := chk0110Patch(t, chk0110Report(t, "error", nil, []string{"skill boom failed: \x1b[31mRuntimeError"}, false), func(rep map[string]any) {
		rep["engines"].([]any)[0].(map[string]any)["type"] = typ
	})
	bin, _ := e2eOutputs0108(t, failed, "2")
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, "--output", "junit")
	if r.code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, `name="engine error"`) || !strings.Contains(r.stdout, `message="engine failed"`) || strings.Contains(r.stdout, esc0108) {
		t.Errorf("junit of a failed engine:\n%s", r.stdout)
	}
}

func TestE2E_0108CheckColourThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, _ := e2eOutputs0108(t, oneFinding0108(t, typ), "0")
	cases := []struct {
		name   string
		env    []string
		args   []string
		colour bool
	}{
		{"always", []string{"NO_COLOR=1"}, []string{"--color", "always"}, true},
		{"never", nil, []string{"--color", "never"}, false},
		{"auto to a pipe", []string{"NO_COLOR="}, nil, false},
		{"auto with NO_COLOR", []string{"NO_COLOR=1"}, []string{"--color", "auto"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e2e0108Run(t, bin, 60*time.Second, tc.env, append([]string{"check", "--types", typ}, tc.args...)...)
			if r.code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", r.code, r.stderr)
			}
			if got := strings.Contains(r.stdout, esc0108); got != tc.colour || !strings.Contains(r.stdout, "file: ") {
				t.Errorf("stdout coloured %v, want %v, in the new layout: %q", got, tc.colour, r.stdout)
			}
		})
	}
}

// With stdout on a character device (/dev/null) --color auto colours; the
// output cannot be read there, so the SARIF file shows the run went
// through, with and without NO_COLOR.
func TestE2E_0108CheckToACharacterDevice(t *testing.T) {
	typ := firstOffline0108(t)
	bin, dir := e2eOutputs0108(t, oneFinding0108(t, typ), "0")
	for i, env := range [][]string{{"NO_COLOR="}, {"NO_COLOR=1"}} {
		sarif := filepath.Join(dir, "s"+string(rune('0'+i))+".sarif")
		code := e2eDevNull0108(t, bin, env, "check", "--types", typ, "--output", "text", "--output", "sarif="+sarif)
		if b, err := os.ReadFile(sarif); code != exitPass || err != nil || !strings.Contains(string(b), "vulture-check/full/") {
			t.Errorf("%v: exit %d, sarif %v; want 0 and a check SARIF", env, code, err)
		}
	}
}

// e2eDevNull0108 runs bin as the CLI with stdout on /dev/null and returns
// its exit code.
func e2eDevNull0108(t *testing.T, bin string, env []string, args ...string) int {
	t.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	home := t.TempDir()
	cmd := exec.Command(bin, "-test.run=^TestScan0110Probe$")
	cmd.Env = append(os.Environ(), "SCAN0110_PROBE_ARGS="+strings.Join(args, "\x1f"), "HOME="+home, "VULTURE_HOME="+home)
	cmd.Env = append(cmd.Env, env...)
	cmd.Dir, cmd.Stdout = home, null
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if cmd.ProcessState == nil {
			t.Fatalf("the CLI did not run: %v", err)
		}
		return cmd.ProcessState.ExitCode()
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("the CLI did not end within 60s; stderr: %s", stderr.String())
	}
	return -1
}

func TestE2E_0108EngineNoteThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, _ := e2eOutputs0108(t, twoEngine0108(t, "blocked", false), "1")
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, "--output", "junit")
	if r.code != exitBlocked {
		t.Fatalf("exit = %d, want the verdict's 1 (stderr %q)", r.code, r.stderr)
	}
	if n := strings.Count(r.stderr, note0108); n != 1 {
		t.Errorf("stderr holds the note %d times, want once: %q", n, r.stderr)
	}
	if !strings.Contains(r.stdout, `<testsuite name="vulture"`) {
		t.Errorf("junit without engines does not use the one suite vulture:\n%s", r.stdout)
	}
}
