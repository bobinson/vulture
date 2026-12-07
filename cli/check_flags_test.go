package main

// Feature 0110 RED tests: `vulture-ci check --output FORMAT[=PATH]`.
//
// Design §5.13 ("Rules for every renderer": FORMAT[=PATH], at most one stdout
// format, Lstat target check before the engine runs, temp file + rename,
// failed write is exit 2 after the other outputs; cyclonedx/csv need cbom),
// §8 F22, F23. Fixtures come from check_test.go (chk0110*).

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const chk0110CSVHeader = "algorithm,primitive,class,quantum,key_size,file,line,library,library_version,owner"

func chk0110PassChild(t *testing.T, withDoc bool) chk0110Child {
	return chk0110Child{stdout: chk0110Report(t, "pass", []map[string]any{chk0110Finding("high")}, nil, withDoc)}
}

func chk0110DirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Every format check accepts, to stdout, gives exit 0 on a passing run.
func TestCheck0110OutputFormatsAccepted(t *testing.T) {
	for _, format := range []string{"text", "json", "sarif", "html", "md", "cyclonedx", "csv"} {
		t.Run(format, func(t *testing.T) {
			withDoc := format == "cyclonedx" || format == "csv"
			h := &chk0110Harness{child: chk0110PassChild(t, withDoc)}
			if got := h.run("--types", "cbom", "--output", format); got != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
			}
			if h.stdout.Len() == 0 {
				t.Fatalf("--output %s wrote nothing to stdout", format)
			}
		})
	}
}

// `json` for check is the raw vulture-check/1 bytes (plan, report.Render note).
func TestCheck0110JSONIsRawChildBytes(t *testing.T) {
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "json"); got != 0 {
		t.Fatalf("exit = %d, want 0", got)
	}
	if !bytes.Equal(bytes.TrimSpace(h.stdout.Bytes()), bytes.TrimSpace(h.child.stdout)) {
		t.Fatalf("stdout differs from the child's vulture-check/1 bytes:\n%s", h.stdout.String())
	}
}

// Usage errors on --output: exit 2 and the engine never runs.
func TestCheck0110OutputUsageErrors(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{"unknown format", []string{"--types", "cbom", "--output", "yaml"}},
		{"unknown format with path", []string{"--types", "cbom", "--output", "yaml=" + filepath.Join(dir, "x.yaml")}},
		{"empty format", []string{"--types", "cbom", "--output", "=" + filepath.Join(dir, "x")}},
		{"two stdout formats", []string{"--types", "cbom", "--output", "json", "--output", "md"}},
		{"missing value", []string{"--types", "cbom", "--output"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110PassChild(t, false)}
			if got := h.run(tc.args...); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if len(h.runCalls) != 0 {
				t.Errorf("a usage error must stop before the engine, got %d Run calls", len(h.runCalls))
			}
		})
	}
}

// F22: cyclonedx and csv need cbom in the run. The offline client knows only
// cbom, so a run without it is refused (either as F20 or F22): exit 2.
func TestCheck0110CBOMOutputsNeedCBOM(t *testing.T) {
	dir := t.TempDir()
	for _, out := range []string{"cyclonedx", "csv", "cyclonedx=" + filepath.Join(dir, "c.json"), "csv=" + filepath.Join(dir, "c.csv")} {
		t.Run(out, func(t *testing.T) {
			h := &chk0110Harness{child: chk0110PassChild(t, true)}
			if got := h.run("--types", "cwe", "--output", out); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if names := chk0110DirNames(t, dir); len(names) != 0 {
				t.Errorf("nothing may be written, found %v", names)
			}
		})
	}
}

// F23: a target that is a symlink (live or dangling) or not a regular file is
// a usage error found before the engine runs; nothing is written.
func TestCheck0110OutputTargetMustBeRegular(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	const original = "do not touch"
	if err := os.WriteFile(real, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.md")

	cases := []struct {
		name, target string
	}{
		{"symlink to a regular file", link},
		{"dangling symlink", dangling},
		{"directory", subdir},
		{"fifo", fifo},
		{"device", "/dev/null"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.target == "/dev/null" && os.Geteuid() == 0 {
				// A wrong implementation running as root could replace
				// /dev/null by rename; never risk the host's device node.
				t.Skip("device case is not run as root")
			}
			h := &chk0110Harness{child: chk0110PassChild(t, false)}
			got := h.run("--types", "cbom", "--output", "md="+good, "--output", "json="+tc.target)
			if got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
			if len(h.runCalls) != 0 {
				t.Errorf("targets are checked before the engine runs, got %d Run calls", len(h.runCalls))
			}
			if b, _ := os.ReadFile(real); string(b) != original {
				t.Errorf("symlink target was changed: %q", b)
			}
			if _, err := os.Lstat(good); err == nil {
				t.Errorf("nothing may be written on a usage error, but %s exists", good)
			}
			if _, err := os.Lstat(filepath.Join(dir, "nowhere")); err == nil {
				t.Errorf("the dangling symlink was followed")
			}
		})
	}
}

// Temp file + rename: an existing regular file is replaced, and no temp file
// is left behind.
func TestCheck0110OutputReplacesRegularFileAtomically(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	if err := os.WriteFile(target, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "json="+target); got != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
	}
	b, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	if err := json.Unmarshal(b, &rep); err != nil || rep["schema"] != "vulture-check/1" {
		t.Fatalf("target is not the vulture-check/1 report: %q", b)
	}
	if names := chk0110DirNames(t, dir); len(names) != 1 || names[0] != "report.json" {
		t.Fatalf("directory must hold only the target, got %v", names)
	}
	fi, err := os.Lstat(target)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("target must be a regular file, got %v %v", fi, err)
	}
}

// §10.5: `--output sarif=a.sarif --output md` writes the file and prints md.
func TestCheck0110FileAndStdoutTogether(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "a.sarif")
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "sarif="+sarifPath, "--output", "md"); got != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
	}
	b, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("sarif file not written: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(b, &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("sarif file is not SARIF 2.1.0: %.200s", b)
	}
	if h.stdout.Len() == 0 || bytes.Contains(h.stdout.Bytes(), []byte(`"version": "2.1.0"`)) ||
		bytes.Contains(h.stdout.Bytes(), []byte(`"version":"2.1.0"`)) {
		t.Fatalf("stdout must carry md, not sarif: %.200s", h.stdout.String())
	}
}

// cyclonedx and csv come from the document the engine built (--document).
func TestCheck0110CBOMFilesFromDocument(t *testing.T) {
	dir := t.TempDir()
	cdx := filepath.Join(dir, "cbom.cdx.json")
	csvPath := filepath.Join(dir, "cbom.csv")
	h := &chk0110Harness{child: chk0110PassChild(t, true)}
	if got := h.run("--types", "cbom", "--output", "cyclonedx="+cdx, "--output", "csv="+csvPath); got != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
	}
	b, err := os.ReadFile(cdx)
	if err != nil {
		t.Fatalf("cyclonedx not written: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || doc["bomFormat"] != "CycloneDX" || doc["specVersion"] == nil {
		t.Fatalf("cyclonedx file is not the engine's document: %.200s", b)
	}
	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatalf("csv not written: %v", err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("csv must hold a header and at least one row: %v %v", rows, err)
	}
	if got := strings.Join(rows[0], ","); got != chk0110CSVHeader {
		t.Fatalf("csv header = %q, want %q", got, chk0110CSVHeader)
	}
}

// A write that fails after the engine ran is exit 2 (never a pass), and the
// other outputs are still written, whichever order they were given in. The
// fake engine replaces the doomed target's directory with a regular file, so
// the failure happens at write time, past the Lstat pre-check, and creating
// the directory again cannot succeed either.
func TestCheck0110FailedWriteIsExit2AfterOtherOutputs(t *testing.T) {
	children := []struct {
		name  string
		extra []string
		child func(t *testing.T) chk0110Child
	}{
		{"pass", nil, func(t *testing.T) chk0110Child { return chk0110PassChild(t, false) }},
		{"blocked", []string{"--exit-on", "high"}, func(t *testing.T) chk0110Child {
			return chk0110Child{stdout: chk0110Report(t, "blocked", []map[string]any{chk0110Finding("high")}, nil, false), code: 1}
		}},
	}
	for _, c := range children {
		for _, doomedFirst := range []bool{false, true} {
			name := c.name + "/doomed last"
			if doomedFirst {
				name = c.name + "/doomed first"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				good := filepath.Join(dir, "good.json")
				doomedDir := filepath.Join(dir, "doomed")
				if err := os.Mkdir(doomedDir, 0o755); err != nil {
					t.Fatal(err)
				}
				doomed := filepath.Join(doomedDir, "second.md")
				h := &chk0110Harness{child: c.child(t)}
				h.onRun = func() {
					_ = os.RemoveAll(doomedDir)
					_ = os.WriteFile(doomedDir, []byte("not a directory"), 0o644)
				}
				outs := []string{"--output", "json=" + good, "--output", "md=" + doomed}
				if doomedFirst {
					outs = []string{"--output", "md=" + doomed, "--output", "json=" + good}
				}
				args := append(append([]string{"--types", "cbom"}, c.extra...), outs...)
				if got := h.run(args...); got != 2 {
					t.Fatalf("exit = %d, want 2", got)
				}
				b, err := os.ReadFile(good)
				if err != nil {
					t.Fatalf("the other output must still be written: %v", err)
				}
				if !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(h.child.stdout)) {
					t.Fatalf("the other output is not the full json report: %.200s", b)
				}
			})
		}
	}
}

// FORMAT[=PATH] splits at the first "=": a path may itself hold "=".
func TestCheck0110OutputPathMayContainEquals(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "a=b.json")
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "json="+target); got != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target %s not written: %v", target, err)
	}
}

// With every output sent to a file, the child's report is not echoed to
// stdout as a second stdout format.
func TestCheck0110FileOutputsDoNotPrintJSON(t *testing.T) {
	dir := t.TempDir()
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "sarif="+filepath.Join(dir, "a.sarif")); got != 0 {
		t.Fatalf("exit = %d, want 0", got)
	}
	var rep map[string]any
	if json.Unmarshal(bytes.TrimSpace(h.stdout.Bytes()), &rep) == nil && rep["schema"] != nil {
		t.Fatalf("stdout must not carry the raw report when json was not asked for: %.200s", h.stdout.String())
	}
}
