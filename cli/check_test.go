package main

// Feature 0110 RED tests: `vulture-ci check`, the offline CBOM entry point.
//
// Design §5.14 ("Go entry", "Exit mapping", "Flags", "No network (D19)"),
// §8 F16, F17, F20, F26, decisions D9, D19, D29. Every test drives runCheck
// through the checkEnv seam: a fake Resolve (the runtime lookup) and a fake
// Run (the Python child), so no interpreter, no network and no global state.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vulture/backend/pkg/pyruntime"
)

// chk0110Runtime is the runtime the fake Resolve hands back.
func chk0110Runtime() pyruntime.Runtime {
	return pyruntime.Runtime{
		Python:    "/opt/vulture/runtime/python/bin/python3.12",
		AgentDirs: []string{"/opt/vulture/runtime/agents/shared", "/opt/vulture/runtime/agents/cbom"},
	}
}

// chk0110Finding is one CBOM finding in the shape the engine emits (D16).
func chk0110Finding(severity string) map[string]any {
	return map[string]any{
		"check_id":       "cbom.key_establishment.rsa",
		"title":          "RSA key establishment (1024)",
		"severity":       severity,
		"category":       "CWE-326",
		"file_path":      "src/keys.py",
		"line_start":     3,
		"line_end":       3,
		"description":    "RSA-1024 is not approved (Vulture choice).",
		"recommendation": "Move to ML-KEM-1024.",
		"agent_type":     "cbom",
	}
}

// chk0110Doc is a minimal CycloneDX 1.6 document with one crypto asset.
func chk0110Doc() map[string]any {
	return map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": map[string]any{
			"properties": []any{map[string]any{"name": "vulture:scope", "value": "full"}},
		},
		"components": []any{map[string]any{
			"type":    "cryptographic-asset",
			"bom-ref": "crypto/rsa/1024/key_establishment", // §5.11 content-derived form
			"name":    "RSA",
			"cryptoProperties": map[string]any{
				"assetType": "algorithm",
				"algorithmProperties": map[string]any{
					"primitive":              "pke",
					"parameterSetIdentifier": "1024",
				},
			},
			"evidence": map[string]any{
				"occurrences": []any{map[string]any{"location": "src/keys.py", "line": 3, "additionalContext": "owners=@crypto-team"}},
			},
			"properties": []any{
				map[string]any{"name": "vulture:pqc_class", "value": "broken"},
				map[string]any{"name": "vulture:quantum", "value": "shor_vulnerable"},
				map[string]any{"name": "vulture:policy_row", "value": "1"},
			},
		}},
		"compositions": []any{map[string]any{"aggregate": "complete"}},
	}
}

// chk0110Report builds a vulture-check/1 report (§5.14). engineErrors, when
// non-empty, is the cbom engine's errors list.
func chk0110Report(t *testing.T, verdict string, findings []map[string]any, engineErrors []string, withDoc bool) []byte {
	t.Helper()
	if findings == nil {
		findings = []map[string]any{}
	}
	if engineErrors == nil {
		engineErrors = []string{}
	}
	status := "complete"
	if len(engineErrors) > 0 {
		status = "failed"
	}
	rep := map[string]any{
		"schema":         "vulture-check/1",
		"tool_version":   "dev",
		"policy":         map[string]any{"id": "nsa-pp-26-4956", "sha256": strings.Repeat("0", 64)},
		"verdict":        verdict,
		"exit_on":        nil,
		"selection":      map[string]any{"mode": "full"},
		"files_selected": 1,
		"scanned":        []string{"src/keys.py"},
		"not_scanned":    []any{},
		"engines": []any{map[string]any{
			"type":   "cbom",
			"status": status,
			"errors": engineErrors,
			"inventory": map[string]any{
				// §5.10: the score lives in inventory.score only;
				// pqc_readiness carries no second score.
				// Key set as in backend/pkg/report/testdata/check_full.json.
				"pqc_readiness": map[string]any{
					"status": "complete", "scope": "full",
					"policy":         map[string]any{"id": "nsa-pp-26-4956", "sha256": strings.Repeat("0", 64)},
					"in_scope_total": 1, "ready": 0, "not_ready": 1,
					"counts":                            map[string]any{"broken": 1},
					"by_function":                       map[string]any{"key_establishment": map[string]any{"broken": 1}},
					"quantum":                           map[string]any{"shor_vulnerable": 1, "pq": 0, "symmetric": 0},
					"shor_vulnerable_key_establishment": 1,
					"libraries":                         0,
					"incomplete_sources":                []any{},
					"incomplete_sources_total":          0,
					"document":                          "not_built",
				},
				"score": 0,
			},
		}},
		"files_skipped": 0,
		"findings":      findings,
	}
	if withDoc {
		rep["documents"] = map[string]any{"cbom": map[string]any{"cyclonedx": chk0110Doc()}}
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	return b
}

// chk0110Patch decodes a report, applies fn and encodes it again.
func chk0110Patch(t *testing.T, b []byte, fn func(rep map[string]any)) []byte {
	t.Helper()
	var rep map[string]any
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	fn(rep)
	out, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	return out
}

// chk0110Child is a scripted Python child.
type chk0110Child struct {
	stdout []byte
	code   int
	err    error
}

// chk0110Harness records what runCheck did with its seams.
type chk0110Harness struct {
	stdout, stderr bytes.Buffer
	resolveCalls   []string
	runCalls       [][]string
	resolveErr     error
	child          chk0110Child
	onRun          func()
}

func (h *chk0110Harness) env() checkEnv {
	return checkEnv{
		Stdout: &h.stdout,
		Stderr: &h.stderr,
		Exe:    "/opt/vulture/bin/vulture-ci",
		Resolve: func(exe string) (pyruntime.Runtime, error) {
			h.resolveCalls = append(h.resolveCalls, exe)
			if h.resolveErr != nil {
				return pyruntime.Runtime{}, h.resolveErr
			}
			return chk0110Runtime(), nil
		},
		Run: func(argv []string) ([]byte, int, error) {
			h.runCalls = append(h.runCalls, append([]string(nil), argv...))
			if h.onRun != nil {
				h.onRun()
			}
			return h.child.stdout, h.child.code, h.child.err
		},
	}
}

func (h *chk0110Harness) run(args ...string) int {
	return runCheck(args, h.env())
}

// childArgs returns the arguments after the §5.14 launch prefix
// `<python> -I -c <BOOTSTRAP> <n> <dir_1> … <dir_n>`.
func (h *chk0110Harness) childArgs(t *testing.T) []string {
	t.Helper()
	if len(h.runCalls) != 1 {
		t.Fatalf("Run called %d times, want 1", len(h.runCalls))
	}
	argv := h.runCalls[0]
	if len(argv) < 5 {
		t.Fatalf("argv too short for the launch prefix: %q", argv)
	}
	n, err := strconv.Atoi(argv[4])
	if err != nil || n < 1 || 5+n > len(argv) {
		t.Fatalf("argv[4] must be the directory count, got %q (argv %q)", argv[4], argv)
	}
	return argv[5+n:]
}

func chk0110Has(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

func chk0110Value(args []string, flag string) (string, bool) {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1], true
		}
		if strings.HasPrefix(a, flag+"=") {
			return strings.TrimPrefix(a, flag+"="), true
		}
	}
	return "", false
}

// --- Exit mapping (§5.14 "Exit mapping", F17, F26, D9) ---

func TestCheck0110ExitMapping(t *testing.T) {
	high := []map[string]any{chk0110Finding("high")}
	cases := []struct {
		name  string
		child func(t *testing.T) chk0110Child
		want  int
	}{
		{"pass exits 0", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false), code: 0}
		}, 0},
		{"no_files exits 0", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "no_files", nil, nil, false), code: 0}
		}, 0},
		{"D9 high findings without --exit-on still pass", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", high, nil, false), code: 0}
		}, 0},
		{"F6-F11 files not scanned leave a pass at 0 (D9)", func(t *testing.T) chk0110Child {
			b := chk0110Patch(t, chk0110Report(t, "pass", high, nil, false), func(rep map[string]any) {
				rep["not_scanned"] = []any{
					map[string]any{"path": "package-lock.json", "reason": "unreadable"},
					map[string]any{"path": "vendor/big.jar", "reason": "too_large"},
					map[string]any{"path": "src/min.js", "reason": "long_lines_skipped"},
				}
			})
			return chk0110Child{stdout: b, code: 0}
		}, 0},
		{"F13 document dropped for size still passes", func(t *testing.T) chk0110Child {
			b := chk0110Patch(t, chk0110Report(t, "pass", high, nil, false), func(rep map[string]any) {
				eng := rep["engines"].([]any)[0].(map[string]any)
				inv := eng["inventory"].(map[string]any)
				inv["pqc_readiness"].(map[string]any)["document"] = "dropped_for_size"
			})
			return chk0110Child{stdout: b, code: 0}
		}, 0},
		{"F26 blocked with child 1 exits 1", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "blocked", high, nil, false), code: 1}
		}, 1},
		{"child 0 but verdict blocked is not a pass", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "blocked", high, nil, false), code: 0}
		}, 2},
		{"child 1 but verdict pass is not blocked", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false), code: 1}
		}, 2},
		{"child 0 with engine errors", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, []string{"cbom inventory failed: ValueError"}, false), code: 0}
		}, 2},
		{"verdict error", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "error", nil, []string{"policy invalid"}, false), code: 2}
		}, 2},
		{"verdict error with child 0", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "error", nil, nil, false), code: 0}
		}, 2},
		{"child exits 2", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false), code: 2}
		}, 2},
		{"child exits 3", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false), code: 3}
		}, 2},
		{"child killed 137", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: nil, code: 137}
		}, 2},
		{"empty stdout", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: []byte{}, code: 0}
		}, 2},
		{"non-JSON stdout", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: []byte("Traceback (most recent call last):\n"), code: 0}
		}, 2},
		{"another schema", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: []byte(`{"schema":"vulture-offline/1","verdict":"pass","findings":[],"engines":[]}`), code: 0}
		}, 2},
		{"no schema", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: []byte(`{"verdict":"pass","findings":[],"engines":[]}`), code: 0}
		}, 2},
		{"unknown verdict", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "maybe", nil, nil, false), code: 0}
		}, 2},
		{"Run error with code 0", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false), code: 0, err: errors.New("signal: killed")}
		}, 2},
		{"Run error with code 1 and blocked", func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "blocked", high, nil, false), code: 1, err: errors.New("signal: terminated")}
		}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &chk0110Harness{child: tc.child(t)}
			if got := h.run("--types", "cbom"); got != tc.want {
				t.Fatalf("exit = %d, want %d (stderr %q)", got, tc.want, h.stderr.String())
			}
			if len(h.runCalls) != 1 {
				t.Fatalf("Run called %d times, want 1", len(h.runCalls))
			}
		})
	}
}

// F17: a broken engine is reported as such, not as a silent 2.
func TestCheck0110EngineFailureSaysSo(t *testing.T) {
	cases := []chk0110Child{
		{stdout: []byte("not json"), code: 0},
		{stdout: nil, code: 139},
		{stdout: []byte(`{"schema":"other/2"}`), code: 0},
	}
	for i, c := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			h := &chk0110Harness{child: c}
			if got := h.run("--types", "cbom"); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if !strings.Contains(strings.ToLower(h.stderr.String()), "engine failed") {
				t.Errorf("stderr must say the engine failed, got %q", h.stderr.String())
			}
		})
	}
}

// --- Runtime (F16, D1) ---

func TestCheck0110NoRuntimeExits2WithoutRunning(t *testing.T) {
	h := &chk0110Harness{resolveErr: errors.New("no python runtime found")}
	got := h.run("--types", "cbom")
	if got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
	if len(h.runCalls) != 0 {
		t.Fatalf("Run must not be called without a runtime, got %d calls", len(h.runCalls))
	}
	if !strings.Contains(strings.ToLower(h.stderr.String()), "install") {
		t.Errorf("stderr must say how to install the runtime, got %q", h.stderr.String())
	}
}

func TestCheck0110ResolveGetsOwnExecutable(t *testing.T) {
	h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false)}}
	h.run("--types", "cbom")
	if len(h.resolveCalls) != 1 || h.resolveCalls[0] != "/opt/vulture/bin/vulture-ci" {
		t.Fatalf("Resolve must be called once with env.Exe, got %q", h.resolveCalls)
	}
}

func TestCheck0110LaunchPrefix(t *testing.T) {
	h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false)}}
	if got := h.run("--types", "cbom"); got != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
	}
	if len(h.runCalls) != 1 {
		t.Fatalf("Run called %d times, want 1", len(h.runCalls))
	}
	argv := h.runCalls[0]
	rt := chk0110Runtime()
	want := []string{rt.Python, "-I", "-c", pyruntime.Bootstrap()}
	for i, w := range want {
		if i >= len(argv) || argv[i] != w {
			t.Fatalf("argv[%d] mismatch, want %q (argv %q)", i, w, argv)
		}
	}
	if len(argv) < 5 {
		t.Fatalf("argv too short for the launch prefix: %q", argv)
	}
	n, err := strconv.Atoi(argv[4])
	if err != nil || n < 1 || 5+n > len(argv) {
		t.Fatalf("argv[4] must be the directory count, got %q (argv %q)", argv[4], argv)
	}
	dirs := argv[5 : 5+n]
	if !chk0110Has(dirs, "/opt/vulture/runtime/agents/shared") {
		t.Errorf("agent dirs must include agents/shared, got %q", dirs)
	}
	for _, d := range dirs {
		if !chk0110Has(rt.AgentDirs, d) {
			t.Errorf("agent dir %q is not from the resolved runtime %q", d, rt.AgentDirs)
		}
	}
	if !chk0110Has(dirs, "/opt/vulture/runtime/agents/cbom") {
		t.Errorf("agent dirs must include the cbom agent dir, got %q", dirs)
	}
}

// --- Pass-through (D29, D9, §5.14 Flags) ---

func TestCheck0110PassThrough(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		flags  []string          // must appear as-is
		values map[string]string // flag → value
		absent []string
	}{
		{"default whole repository", []string{"--types", "cbom"},
			nil, map[string]string{"--types": "cbom"},
			[]string{"--changed", "--base", "--exit-on", "--document"}},
		{"changed", []string{"--types", "cbom", "--changed"},
			[]string{"--changed"}, map[string]string{"--types": "cbom"}, []string{"--base"}},
		{"base", []string{"--types", "cbom", "--base", "origin/main"},
			nil, map[string]string{"--base": "origin/main"}, []string{"--changed"}},
		{"root", []string{"--types", "cbom", "--root", "/srv/repo"},
			nil, map[string]string{"--root": "/srv/repo"}, nil},
		{"exit-on given", []string{"--types", "cbom", "--exit-on", "high"},
			nil, map[string]string{"--exit-on": "high"}, nil},
		{"named files", []string{"--types", "cbom", "src/a.py", "src/b.go"},
			[]string{"src/a.py", "src/b.go"}, nil, []string{"--changed", "--base"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false)}}
			if got := h.run(tc.args...); got != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
			}
			ca := h.childArgs(t)
			for _, f := range tc.flags {
				if !chk0110Has(ca, f) {
					t.Errorf("child args %q lack %q", ca, f)
				}
			}
			for f, v := range tc.values {
				if got, ok := chk0110Value(ca, f); !ok || got != v {
					t.Errorf("child args %q: %s = %q, want %q", ca, f, got, v)
				}
			}
			for _, f := range tc.absent {
				if chk0110Has(ca, f) {
					t.Errorf("child args %q must not carry %q", ca, f)
				}
			}
		})
	}
}

func TestCheck0110PassesToolVersion(t *testing.T) {
	h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false)}}
	h.run("--types", "cbom")
	// §5.14 Release: cli gains `var Version = "dev"` (set by -X main.Version)
	// and passes it to the child as --tool-version.
	if v, ok := chk0110Value(h.childArgs(t), "--tool-version"); !ok || v != Version {
		t.Fatalf("child args must carry --tool-version %q, got %q", Version, h.childArgs(t))
	}
}

// --document is passed exactly when cyclonedx or csv is among the outputs.
func TestCheck0110DocumentOnlyForCBOMOutputs(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		outputs []string
		want    bool
	}{
		{"text", []string{"--output", "text"}, false},
		{"json", []string{"--output", "json"}, false},
		{"sarif and md", []string{"--output", "sarif=" + dir + "/a.sarif", "--output", "md"}, false},
		{"cyclonedx", []string{"--output", "cyclonedx=" + dir + "/cbom.json"}, true},
		{"csv", []string{"--output", "csv=" + dir + "/cbom.csv"}, true},
		{"csv on stdout with json file", []string{"--output", "csv", "--output", "json=" + dir + "/r.json"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, tc.want)}}
			args := append([]string{"--types", "cbom"}, tc.outputs...)
			if got := h.run(args...); got != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
			}
			if got := chk0110Has(h.childArgs(t), "--document"); got != tc.want {
				t.Fatalf("--document passed = %v, want %v (child args %q)", got, tc.want, h.childArgs(t))
			}
		})
	}
}

// --- No network (D19, F21) ---

func TestCheck0110RefusesPublishingFlags(t *testing.T) {
	cases := [][]string{
		{"--types", "cbom", "--server", "https://vulture.example.com"},
		{"--types", "cbom", "--api-key", "vk_test"},
		{"--types", "cbom", "--publish"},
		{"--server", "https://vulture.example.com", "--types", "cbom"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", nil, nil, false)}}
			if got := h.run(args...); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if !strings.Contains(h.stderr.String(), "0111") {
				t.Errorf("stderr must name 0111, got %q", h.stderr.String())
			}
			if len(h.runCalls) != 0 {
				t.Errorf("the engine must not run, got %d calls", len(h.runCalls))
			}
		})
	}
}

// D19: check never calls resolveToken, so it never logs in or writes a token.
// HOME and VULTURE_HOME point at an empty directory that must stay empty.
func TestCheck0110WritesNoTokenOrConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VULTURE_HOME", home)
	h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "pass", []map[string]any{chk0110Finding("high")}, nil, false)}}
	if got := h.run("--types", "cbom"); got != 0 {
		t.Fatalf("exit = %d, want 0", got)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("check wrote into HOME: %v", entries)
	}
}

// F18/F19: git problems in change-set mode are found by the Python runner,
// which answers verdict error with exit 2; the client passes that on as 2.
func TestCheck0110ChangeSetGitErrorExits2(t *testing.T) {
	for _, args := range [][]string{
		{"--types", "cbom", "--changed"},
		{"--types", "cbom", "--base", "origin/main"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			b := chk0110Patch(t, chk0110Report(t, "error", nil, nil, false), func(rep map[string]any) {
				sel := map[string]any{"mode": strings.TrimPrefix(args[2], "--")}
				if len(args) > 3 {
					sel["base_ref"] = args[3]
				}
				rep["selection"] = sel
			})
			h := &chk0110Harness{child: chk0110Child{stdout: b, code: 2}}
			if got := h.run(args...); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if len(h.runCalls) != 1 {
				t.Fatalf("the runner owns git (§5.14); Run called %d times, want 1", len(h.runCalls))
			}
		})
	}
}

// D19 through the real entry point: `vulture-ci check` with a publishing flag
// is refused by main() before any socket is opened. The httptest server
// counts every request it gets; it must get none. HOME stays empty.
func TestCheck0110MainRefusesServerWithoutNetwork(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "check must not call the server", http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	cases := []struct {
		name string
		args []string
	}{
		{"server", []string{"check", "--types", "cbom", "--server", srv.URL}},
		{"api-key", []string{"check", "--types", "cbom", "--api-key", "vk_test", "--server", srv.URL}},
		{"publish", []string{"check", "--types", "cbom", "--publish", "--server", srv.URL}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan0110Run(t, tc.args...)
			if res.code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %s)", res.code, res.stderr)
			}
			if !strings.Contains(res.stderr, "0111") {
				t.Errorf("stderr must name 0111, got %q", res.stderr)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("check opened %d request(s) to the server", n)
	}
}

// --- --types (F20) ---

func TestCheck0110TypesMissingOrUnknown(t *testing.T) {
	cases := [][]string{
		{},
		{"--types", "nope"},
		{"--types", ""},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := &chk0110Harness{child: chk0110Child{stdout: chk0110Report(t, "error", nil, []string{"usage"}, false), code: 2}}
			// Go or Python may refuse it (the design leaves the side open);
			// either way it is a usage error, never a pass.
			if got := h.run(args...); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
		})
	}
}
