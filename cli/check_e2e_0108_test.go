package main

// Feature 0108 S6 E2E tests: the S6 behaviour through the real main() in a
// child process, the way a user runs the binary. `go test -run 'TestE2E_0108'`
// alone reaches every S6 line of check.go, output.go and scan_output.go, and
// agentregistry/offline.go and report.CleanText through them.
//
// The child is this test binary run as the CLI (TestScan0110Probe, in
// scan_output_0110_test.go). For the cases that start an engine, a copy of
// the binary sits in a temporary directory that pyruntime reads as a Vulture
// checkout (backend/go.mod, agents/shared/shared/offline/check.py), whose
// agents/.venv/bin/python3 is a shell script: so the real realCheckEnv,
// pyruntime.Resolve and runChild run, with no Python and no network.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/textutil"
)

// e2e0108Result is what one run of the CLI gave.
type e2e0108Result struct {
	stdout, stderr string
	code           int
}

// e2e0108Run runs bin as the CLI with args and extra environment, and fails
// the test when it has not ended after wait.
func e2e0108Run(t *testing.T, bin string, wait time.Duration, env []string, args ...string) e2e0108Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	home := t.TempDir()
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestScan0110Probe$")
	cmd.Env = append(os.Environ(), "SCAN0110_PROBE_ARGS="+strings.Join(args, "\x1f"), "HOME="+home, "VULTURE_HOME="+home)
	cmd.Env = append(cmd.Env, env...)
	cmd.Dir = home
	// A grandchild left holding the pipes must not keep this test waiting.
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("the CLI did not end within %s; stderr: %s", wait, stderr.String())
	}
	var ee *exec.ExitError
	code := 0
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("the CLI did not run: %v", err)
	}
	return e2e0108Result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// e2e0108Main runs the test binary itself as the CLI (no runtime around it).
func e2e0108Main(t *testing.T, args ...string) e2e0108Result {
	t.Helper()
	return e2e0108Run(t, os.Args[0], 60*time.Second, nil, args...)
}

// e2e0108Checkout builds a directory pyruntime reads as a checkout, with a
// copy of this test binary in it and python3 the given shell script. It
// returns the binary's path.
func e2e0108Checkout(t *testing.T, script string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"backend/go.mod":                        "module example.invalid/backend\n",
		"agents/shared/shared/offline/check.py": "",
		"agents/.venv/bin/python3":              "#!/bin/sh\n" + script,
	}
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(root, "bin", "vulture")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	copyExecutable0108(t, os.Args[0], bin)
	return bin
}

// copyExecutable0108 hard-links src to dst, or copies it when the link fails.
func copyExecutable0108(t *testing.T, src, dst string) {
	t.Helper()
	if os.Link(src, dst) == nil {
		return
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// replyScript0108 is a python3 stand-in that writes its arguments, one per
// line, to argsFile and answers the report in reportFile with exit code code.
func replyScript0108(argsFile, reportFile, code string) string {
	return "printf '%s\\n' \"$@\" > '" + argsFile + "'\ncat '" + reportFile + "'\nexit " + code + "\n"
}

// writeFile0108 writes b to a new file in dir and returns its path.
func writeFile0108(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// --- usage errors (no engine starts) ---

func TestE2E_0108CheckTypesThroughMain(t *testing.T) {
	available := "(available: " + strings.Join(offline0108(t), ", ") + ")"
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no --types", []string{"check"}, "usage: pass --types " + available},
		{"unknown type", []string{"check", "--types", "bogus"}, "usage: unknown --types 'bogus' " + available},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e2e0108Main(t, tc.args...)
			if r.code != exitError {
				t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("stderr = %q, want %q", r.stderr, tc.want)
			}
		})
	}
}

func TestE2E_0108CheckFlagMessagesThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	var flags []string
	for k := range checkFlags {
		if k != "--" {
			flags = append(flags, k)
		}
	}
	slices.Sort(flags)
	t.Run("unknown flag", func(t *testing.T) {
		r := e2e0108Main(t, "check", "--types", typ, "--no-such-flag")
		if r.code != exitError || !strings.Contains(r.stderr, strings.Join(flags, ", ")) || !strings.Contains(r.stderr, "--color") {
			t.Fatalf("exit %d, stderr %q; want 2 and the check flags %q with --color", r.code, r.stderr, strings.Join(flags, ", "))
		}
	})
	t.Run("unknown output", func(t *testing.T) {
		r := e2e0108Main(t, "check", "--types", typ, "--output", "yaml")
		if r.code != exitError || !strings.Contains(r.stderr, strings.Join(checkFormatList, ", ")) || len(checkFormatList) == 0 {
			t.Fatalf("exit %d, stderr %q; want 2 and the check formats %q", r.code, r.stderr, checkFormatList)
		}
	})
	t.Run("bad --color", func(t *testing.T) {
		r := e2e0108Main(t, "check", "--types", typ, "--color", "purple")
		if r.code != exitError || !strings.Contains(r.stderr, "--color") || strings.Contains(r.stderr, "unknown flag") {
			t.Fatalf("exit %d, stderr %q; want 2 and a --color usage error", r.code, r.stderr)
		}
	})
}

// A document format asked of a run whose types lack its engine: the error
// names the engine. Each offline type that is not the document engine is
// tried (a case about cbom's own document formats).
func TestE2E_0108DocumentsErrorThroughMain(t *testing.T) {
	types := offline0108(t)
	engine := documentEngine["csv"]
	if engine == "" {
		t.Fatalf("documentEngine = %v maps no engine to csv", documentEngine)
	}
	for _, typ := range types {
		if typ == engine {
			continue
		}
		r := e2e0108Main(t, "check", "--types", typ, "--output", "csv=out.csv")
		if r.code != exitError || !strings.Contains(r.stderr, "need "+engine+" in --types") {
			t.Fatalf("--types %s --output csv: exit %d, stderr %q; want 2 naming %s", typ, r.code, r.stderr, engine)
		}
	}
}

// --- help ---

func TestE2E_0108HelpThroughMain(t *testing.T) {
	types := offline0108(t)
	r := e2e0108Main(t, "help")
	if r.code != 0 {
		t.Fatalf("exit = %d (stderr %q)", r.code, r.stderr)
	}
	check := words0108(between0108(t, r.stdout, "Check Options", "API Key Management"))
	wants := []string{
		"available: " + strings.Join(types, ", ") + ")",
		"--exit-on none turns every gate off",
		strings.Join(checkFormatList, ", "),
	}
	for _, typ := range types {
		wants = append(wants, gateWords0108(typ))
	}
	for _, want := range wants {
		if !strings.Contains(check, want) {
			t.Errorf("the check help does not hold %q:\n%s", want, check)
		}
	}
	scan := words0108(between0108(t, r.stdout, "--output <format>", "--exit-on <severity>"))
	if want := "text (default), json, sarif, html, md; scan also cyclonedx, csv (need cbom in --types)"; !strings.Contains(scan, want) {
		t.Errorf("the scan --output help = %q, want %q", scan, want)
	}
}

// The scan warning through main() keeps today's list words (guard), built
// from the scan list.
func TestE2E_0108ScanWarningThroughMain(t *testing.T) {
	scanType := agentregistry.ScanAgentTypes()[0]
	srv := scan0110Server(t, []string{scanType}, nil)
	r := e2e0108Main(t, scan0110Args(srv, scanType, "--output", "yaml")...)
	if r.code != 0 {
		t.Fatalf("exit = %d (stderr %q)", r.code, r.stderr)
	}
	if want := "(want " + orList0108(scanFormatList) + ")"; len(scanFormatList) == 0 || !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr = %q, want %q", r.stderr, want)
	}
}

// --- runs that start the engine (fake checkout) ---

// A full run: every offline type, --exit-on none and --color forwarded as
// the design says, a json file and (when the document engine runs) the
// document formats written, under no limit and under the default limit.
func TestE2E_0108CheckRunsInACheckout(t *testing.T) {
	types := offline0108(t)
	for _, limit := range []string{"0", "abc", "120"} {
		t.Run("limit "+limit, func(t *testing.T) {
			dir := t.TempDir()
			argsFile := filepath.Join(dir, "args.txt")
			reportFile := writeFile0108(t, dir, "report.json", e2e0108Report(t, types))
			bin := e2e0108Checkout(t, replyScript0108(argsFile, reportFile, "0"))
			outputs := []string{filepath.Join(dir, "out.json")}
			args := []string{"check", "--types", strings.Join(types, ","), "--exit-on", "none", "--color", "never", "--output", "json=" + outputs[0]}
			docs := slices.Contains(types, documentEngine["cyclonedx"])
			if docs {
				outputs = append(outputs, filepath.Join(dir, "bom.json"), filepath.Join(dir, "bom.csv"))
				args = append(args, "--output", "cyclonedx="+outputs[1], "--output", "csv="+outputs[2])
			}
			r := e2e0108Run(t, bin, 60*time.Second, []string{limitVar0108 + "=" + limit}, args...)
			if r.code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", r.code, r.stderr)
			}
			b, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("the engine did not start: %v", err)
			}
			child := strings.Split(strings.TrimSpace(string(b)), "\n")
			if v, _ := chk0110Value(child, "--exit-on"); v != "none" {
				t.Errorf("engine args = %q, want --exit-on none", child)
			}
			if chk0110Has(child, "--color") || chk0110Has(child, "never") {
				t.Errorf("engine args = %q: --color must stay in Go", child)
			}
			if chk0110Has(child, "--document") != docs {
				t.Errorf("engine args = %q: --document must follow the document outputs (%v)", child, docs)
			}
			for _, p := range outputs {
				if _, err := os.Stat(p); err != nil {
					t.Errorf("output %s not written: %v", p, err)
				}
			}
		})
	}
}

// e2e0108Report is a pass report with one engine block per type; the first
// carries the CycloneDX document.
func e2e0108Report(t *testing.T, types []string) []byte {
	t.Helper()
	return chk0110Patch(t, chk0110Report(t, "pass", nil, nil, true), func(rep map[string]any) {
		first := rep["engines"].([]any)[0].(map[string]any)
		engines := make([]any, 0, len(types))
		for _, typ := range types {
			block := map[string]any{"type": typ, "status": "complete", "errors": []any{}, "inventory": map[string]any{}}
			if typ == documentEngine["cyclonedx"] {
				block = first
			}
			engines = append(engines, block)
		}
		rep["engines"] = engines
	})
}

// An engine error reaches stderr on one line, cleaned.
func TestE2E_0108EngineErrorCleanThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	dir := t.TempDir()
	msg := typ + " skill boom failed: \x1b[31mred\u202e evil first\nsecond line " + token0108()
	reportFile := writeFile0108(t, dir, "report.json", report0108(t, typ, "error", []string{msg}))
	bin := e2e0108Checkout(t, replyScript0108(filepath.Join(dir, "args.txt"), reportFile, "2"))
	r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ)
	if r.code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
	}
	var line string
	for _, l := range strings.Split(r.stderr, "\n") {
		if strings.HasPrefix(l, "vulture check: engine failed: ") {
			line = l
		}
	}
	if !strings.Contains(line, "first second line") {
		t.Fatalf("no one-line engine error in stderr %q", r.stderr)
	}
	if strings.ContainsAny(line, "\x1b\u202e") || strings.Contains(line, token0108()) || !strings.Contains(line, textutil.RedactionPlaceholder) {
		t.Fatalf("engine error not cleaned: %q", line)
	}
}

// A sleeping engine is stopped at the limit: exit 2, the timeout line, no
// output file. In the child, childGrace keeps its default (5 s); the script
// execs sleep, so SIGTERM ends it at once.
func TestE2E_0108CheckTimeoutThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin := e2e0108Checkout(t, "exec sleep 30\n")
	out := filepath.Join(t.TempDir(), "out.json")
	start := time.Now()
	r := e2e0108Run(t, bin, 8*time.Second, []string{limitVar0108 + "=1"}, "check", "--types", typ, "--output", "json="+out)
	if r.code != exitError {
		t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
	}
	const want = "vulture check: engine failed: timed out after 1s (VULTURE_AGENT_MAX_AUDIT_SECONDS"
	if !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr = %q, want %q", r.stderr, want)
	}
	if took := time.Since(start); took > 6*time.Second {
		t.Errorf("the run took %s; the limit is 1s", took)
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists after a timeout (err %v)", out, err)
	}
}
