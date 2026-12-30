package main

// Feature 0108 S7 (design §4.9, §5.1; F9): the Go side of the two baseline
// flags. `--baseline FILE` and `--write-baseline FILE` are forwarded to the
// engine verbatim; Python reads, checks and writes the file. The
// --write-baseline target is Lstat-checked before the run like an --output
// target: an existing target that is not a regular file (a folder, a live or
// dangling symlink) is a usage error naming the target, and the engine never
// starts. Python checks it again just before the write.
//
// Every type passed to check comes from agentregistry.OfflineTypes()
// (firstOffline0108), never a literal. The unit cases use the scripted child
// of check_test.go (chk0110Harness); the TestE2E_ cases run the real main()
// in a child with a python3 stand-in (check_e2e_0108_test.go), so
// `go test -run TestE2E_0108` alone reaches the S7 Go lines too.
//
// Nothing here is green at RED: at HEAD both flags are unknown flags, whose
// error names neither the target path nor "needs a value".

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var baselineFlags0108 = []string{"--baseline", "--write-baseline"}

// adjacent0108 reports whether args holds flag immediately followed by value,
// exactly once.
func adjacent0108(args []string, flag, value string) bool {
	n := 0
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			n++
		}
	}
	return n == 1
}

func TestCheckBaselineFlagsForwardedVerbatim_0108(t *testing.T) {
	typ := firstOffline0108(t)
	existing := filepath.Join(t.TempDir(), "existing.json")
	if err := os.WriteFile(existing, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	values := []string{
		"base.json",
		"my dir/base line.json",
		filepath.Join(t.TempDir(), "new.json"),
		existing,
	}
	for _, flag := range baselineFlags0108 {
		for _, v := range values {
			t.Run(flag+" "+v, func(t *testing.T) {
				h := &chk0110Harness{child: passChild0108(t, typ)}
				if code := h.run("--types", typ, flag, v); code != exitPass {
					t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
				}
				args := h.childArgs(t)
				if !adjacent0108(args, flag, v) {
					t.Fatalf("engine args = %q, want %s %q once", args, flag, v)
				}
			})
		}
	}
}

func TestCheckBothBaselineFlagsForwardedInOrder_0108(t *testing.T) {
	typ := firstOffline0108(t)
	h := &chk0110Harness{child: passChild0108(t, typ)}
	if code := h.run("--types", typ, "--write-baseline", "w.json", "--baseline", "b.json"); code != exitPass {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	args := h.childArgs(t)
	if !adjacent0108(args, "--write-baseline", "w.json") || !adjacent0108(args, "--baseline", "b.json") {
		t.Fatalf("engine args = %q, want both flags with their values", args)
	}
}

// writeTargets0108 builds the targets --write-baseline must refuse, by name.
func writeTargets0108(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	folder := filepath.Join(dir, "a folder")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.json")
	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(victim, live); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere.txt"), dangling); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"folder": folder, "live symlink": live, "dangling symlink": dangling}
}

func TestCheckWriteBaselineTargetRefusedBeforeTheRun_0108(t *testing.T) {
	typ := firstOffline0108(t)
	targets := writeTargets0108(t)
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, typ)}
			code := h.run("--types", typ, "--write-baseline", target)
			if code != exitError {
				t.Fatalf("exit = %d, want 2", code)
			}
			if len(h.runCalls) != 0 || len(h.resolveCalls) != 0 {
				t.Fatalf("the engine started (%d runs, %d lookups); a usage error must stop first", len(h.runCalls), len(h.resolveCalls))
			}
			stderr := h.stderr.String()
			if !strings.Contains(stderr, target) || !strings.Contains(stderr, "--write-baseline") {
				t.Fatalf("stderr = %q, want a usage error naming --write-baseline and %q", stderr, target)
			}
		})
	}
	victim := filepath.Join(filepath.Dir(targets["live symlink"]), "victim.txt")
	if b, err := os.ReadFile(victim); err != nil || string(b) != "victim\n" {
		t.Fatalf("the symlink's target changed: %q, %v", b, err)
	}
}

func TestCheckBaselineFlagsNeedAValue_0108(t *testing.T) {
	typ := firstOffline0108(t)
	for _, flag := range baselineFlags0108 {
		t.Run(flag, func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, typ)}
			if code := h.run("--types", typ, flag); code != exitError {
				t.Fatalf("exit = %d, want 2", code)
			}
			if len(h.runCalls) != 0 {
				t.Fatal("the engine started on a usage error")
			}
			if want := flag + " needs a value"; !strings.Contains(h.stderr.String(), want) {
				t.Fatalf("stderr = %q, want %q", h.stderr.String(), want)
			}
		})
	}
}

func TestCheckUnknownFlagListsTheBaselineFlags_0108(t *testing.T) {
	typ := firstOffline0108(t)
	h := &chk0110Harness{child: passChild0108(t, typ)}
	if code := h.run("--types", typ, "--no-such-flag"); code != exitError {
		t.Fatalf("exit = %d, want 2", code)
	}
	stderr := h.stderr.String()
	for _, flag := range baselineFlags0108 {
		if !strings.Contains(stderr, flag+",") && !strings.HasSuffix(strings.TrimSpace(stderr), flag+")") {
			t.Errorf("stderr = %q, want the flag list to name %s", stderr, flag)
		}
	}
	if !strings.Contains(stderr, checkFlagList0108()) {
		t.Errorf("stderr = %q, want the list %q", stderr, checkFlagList0108())
	}
}

// --- through the real main() ---

// baselineCheckout0108 is a checkout whose engine stand-in records its
// arguments in argsFile, prints a passing report of typ and exits 0.
func baselineCheckout0108(t *testing.T, typ string) (bin, argsFile, dir string) {
	t.Helper()
	dir = t.TempDir()
	argsFile = filepath.Join(dir, "args.txt")
	reportFile := writeFile0108(t, dir, "report.json", report0108(t, typ, "pass", nil))
	return e2e0108Checkout(t, replyScript0108(argsFile, reportFile, "0")), argsFile, dir
}

func TestE2E_0108BaselineFlagsThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, argsFile, dir := baselineCheckout0108(t, typ)
	read := filepath.Join(dir, "base branch", "baseline.json")
	write := filepath.Join(dir, "new baseline.json")
	for _, flag := range []struct{ name, value string }{{"--baseline", read}, {"--write-baseline", write}} {
		t.Run(flag.name, func(t *testing.T) {
			_ = os.Remove(argsFile)
			r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, flag.name, flag.value)
			if r.code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", r.code, r.stderr)
			}
			b, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("the engine did not start: %v", err)
			}
			child := strings.Split(strings.TrimSpace(string(b)), "\n")
			if !adjacent0108(child, flag.name, flag.value) {
				t.Fatalf("engine args = %q, want %s %q once", child, flag.name, flag.value)
			}
		})
	}
}

func TestE2E_0108WriteBaselineTargetRefusedThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	bin, argsFile, _ := baselineCheckout0108(t, typ)
	for name, target := range writeTargets0108(t) {
		t.Run(name, func(t *testing.T) {
			r := e2e0108Run(t, bin, 60*time.Second, nil, "check", "--types", typ, "--write-baseline", target)
			if r.code != exitError {
				t.Fatalf("exit = %d, want 2 (stderr %q)", r.code, r.stderr)
			}
			if !strings.Contains(r.stderr, target) || !strings.Contains(r.stderr, "--write-baseline") {
				t.Fatalf("stderr = %q, want a usage error naming --write-baseline and %q", r.stderr, target)
			}
			if _, err := os.Stat(argsFile); err == nil {
				t.Fatal("the engine started on a refused target")
			}
		})
	}
}

func TestE2E_0108BaselineFlagsNeedAValueThroughMain(t *testing.T) {
	typ := firstOffline0108(t)
	for _, flag := range baselineFlags0108 {
		t.Run(flag, func(t *testing.T) {
			r := scan0110Run(t, "check", "--types", typ, flag)
			if want := flag + " needs a value"; r.code != exitError || !strings.Contains(r.stderr, want) {
				t.Fatalf("exit %d, stderr %q; want 2 and %q", r.code, r.stderr, want)
			}
		})
	}
}
