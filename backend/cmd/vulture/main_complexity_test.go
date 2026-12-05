package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests pin what main, runServer and runStart do, as seen from outside:
// what they print and how the process exits. Each one runs this test binary
// again as a child that calls main() with the given arguments.

const (
	cxMainEnv = "VULTURE_CX_MAIN"      // "1" turns the child into `vulture <args>`
	cxArgsEnv = "VULTURE_CX_MAIN_ARGS" // the args, split by argSep; empty = no args
)

// TestVultureMainChild_cx is not a test on its own: in a child process it
// becomes `vulture <args>`. When main returns, the child exits 99.
func TestVultureMainChild_cx(t *testing.T) {
	if os.Getenv(cxMainEnv) != "1" {
		t.Skip("helper process only")
	}
	os.Args = []string{os.Args[0]}
	if a := os.Getenv(cxArgsEnv); a != "" {
		os.Args = append(os.Args, strings.Split(a, argSep)...)
	}
	main()
	os.Exit(99)
}

// childCmd builds the child process. extraEnv entries win over the parent's.
func childCmd(t *testing.T, dir string, args []string, extraEnv ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(self, "-test.run=^TestVultureMainChild_cx$")
	cmd.Dir = dir
	env := append(os.Environ(), cxMainEnv+"=1", cxArgsEnv+"="+strings.Join(args, argSep))
	cmd.Env = append(env, extraEnv...)
	return cmd
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	}
	t.Fatalf("run child: %v", err)
	return -1
}

func runChild(t *testing.T, args []string, extraEnv ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := childCmd(t, t.TempDir(), args, extraEnv...)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	return so.String(), se.String(), exitCode(t, err)
}

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("child process signals are unix-only")
	}
}

// --- main ----------------------------------------------------------------

func TestMainVersion_cx(t *testing.T) {
	out, errOut, code := runChild(t, []string{"version"})
	if code != 99 || out != "vulture "+Version+"\n" || errOut != "" {
		t.Fatalf("version: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestMainHelpAliases_cx(t *testing.T) {
	for _, name := range []string{"help", "--help", "-h"} {
		out, errOut, code := runChild(t, []string{name})
		if code != 99 || !strings.HasPrefix(out, "Usage: vulture <command> [options]\n") || errOut != "" {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", name, code, out, errOut)
		}
	}
}

func TestMainUnknownCommand_cx(t *testing.T) {
	out, errOut, code := runChild(t, []string{"bogus"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if errOut != "unknown command: bogus\n\n" {
		t.Errorf("stderr = %q", errOut)
	}
	if !strings.HasPrefix(out, "Usage: vulture <command> [options]\n") {
		t.Errorf("stdout does not start with the usage: %q", out)
	}
}

func TestMainPluginExitsWithDispatchCode_cx(t *testing.T) {
	_, _, code := runChild(t, []string{"plugin", "help"})
	if code != 0 {
		t.Errorf("plugin help: exit = %d, want 0", code)
	}
	_, _, code = runChild(t, []string{"plugin", "no-such-subcommand"})
	if code == 0 || code == 99 {
		t.Errorf("plugin bad subcommand: exit = %d, want dispatchPlugin's non-zero code", code)
	}
}

func TestMainScanWithoutTarget_cx(t *testing.T) {
	_, errOut, code := runChild(t, []string{"scan"})
	if code != 1 || errOut != "usage: vulture scan <path_or_url>\n" {
		t.Errorf("scan: code=%d stderr=%q", code, errOut)
	}
}

// --- runServer -----------------------------------------------------------

func TestRunServerStrictLLMEndpointFails_cx(t *testing.T) {
	_, errOut, code := runChild(t, []string{"serve"},
		"VULTURE_ALLOW_INSECURE_LLM=", "VULTURE_STRICT_LLM_ENDPOINT=true",
		"OPENAI_BASE_URL=http://example.com/v1", "VULTURE_EMBEDDING_URL=")
	if code != 1 || !strings.Contains(errOut, "insecure LLM endpoint (strict mode): ") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

// serverEnv is a local-mode server on a free loopback port with its own db.
func serverEnv(t *testing.T, dir string, extra ...string) []string {
	t.Helper()
	env := []string{
		"VULTURE_LOCAL_MODE=true",
		"VULTURE_DB_DSN=",
		"VULTURE_DB_PATH=" + filepath.Join(dir, "vulture.db"),
		"VULTURE_LISTEN_ADDR=127.0.0.1:0",
		"VULTURE_HOME=" + filepath.Join(dir, "home"),
		"VULTURE_STRICT_LLM_ENDPOINT=",
		"OPENAI_BASE_URL=",
		"VULTURE_EMBEDDING_URL=",
	}
	return append(env, extra...)
}

// serveUntilSignal starts `vulture <args>`, waits for wantLines in its
// log, sends SIGTERM, and returns the whole log and the exit code.
func serveUntilSignal(t *testing.T, args []string, env []string, wantLines ...string) (string, int) {
	t.Helper()
	cmd := childCmd(t, t.TempDir(), args, env...)
	pr, pw := io.Pipe()
	cmd.Stderr = pw
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	var log strings.Builder
	ready := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		sc := bufio.NewScanner(pr)
		signalled := false
		for sc.Scan() {
			log.WriteString(sc.Text() + "\n")
			if !signalled && containsAll(log.String(), wantLines) {
				signalled = true
				close(ready)
			}
		}
		if !signalled {
			close(ready)
		}
	}()
	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Error("server did not start in time")
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	err := cmd.Wait()
	_ = pw.Close()
	<-finished // the reader has seen every line
	return log.String(), exitCode(t, err)
}

func containsAll(s string, subs []string) bool {
	for _, x := range subs {
		if !strings.Contains(s, x) {
			return false
		}
	}
	return true
}

func TestRunServerStartsAndStopsOnSignal_cx(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	for _, args := range [][]string{{"serve"}, {"server"}, nil} {
		out, code := serveUntilSignal(t, args, serverEnv(t, dir, "VULTURE_LLM_BROKER=off"),
			"vulture backend starting on 127.0.0.1:0")
		if code != 99 {
			t.Fatalf("args %v: exit = %d, want 99 (runServer returns)\nlog:\n%s", args, code, out)
		}
		want := []string{"vulture backend starting on 127.0.0.1:0", "shutting down gracefully...", "server stopped"}
		if !inOrder(out, want) {
			t.Errorf("args %v: log lines out of order or missing\nlog:\n%s", args, out)
		}
		if strings.Contains(out, "llm-broker") {
			t.Errorf("args %v: broker started while off\nlog:\n%s", args, out)
		}
	}
}

func TestRunServerStartsBrokerWhenOn_cx(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	env := serverEnv(t, dir, "VULTURE_LLM_BROKER=on", "VULTURE_LLM_BROKER_LISTEN=127.0.0.1:0")
	out, code := serveUntilSignal(t, []string{"serve"}, env,
		"vulture backend starting on 127.0.0.1:0")
	if strings.Contains(out, "server init:") {
		t.Skipf("broker cannot start in this environment:\n%s", out)
	}
	if code != 99 {
		t.Fatalf("exit = %d, want 99\nlog:\n%s", code, out)
	}
	want := []string{"shutting down gracefully...", "server stopped"}
	if !inOrder(out, want) {
		t.Errorf("log lines out of order or missing\nlog:\n%s", out)
	}
	if !strings.Contains(out, "vulture llm-broker (internal) starting on 127.0.0.1:0") {
		t.Errorf("broker did not start\nlog:\n%s", out)
	}
}

func TestRunServerListenErrorIsFatal_cx(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	env := serverEnv(t, dir, "VULTURE_LLM_BROKER=off", "VULTURE_LISTEN_ADDR=127.0.0.1:-1")
	_, errOut, code := runChild(t, []string{"serve"}, env...)
	if code != 1 || !strings.Contains(errOut, "server error: listen tcp: address -1: invalid port\n") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

func inOrder(s string, subs []string) bool {
	at := 0
	for _, x := range subs {
		i := strings.Index(s[at:], x)
		if i < 0 {
			return false
		}
		at += i + len(x)
	}
	return true
}

// --- runStart ------------------------------------------------------------

func TestRunStartAllowNetWithLocalMode_cx(t *testing.T) {
	_, errOut, code := runChild(t, []string{"start", "--unsafe-allow-network", "--yes"},
		"VULTURE_LOCAL_MODE=true")
	want := "refusing to start: --unsafe-allow-network is incompatible with VULTURE_LOCAL_MODE=true (S2)\n"
	if code != 1 || errOut != want {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

func TestRunStartAllowNetNeedsYes_cx(t *testing.T) {
	_, errOut, code := runChild(t, []string{"start", "--unsafe-allow-network"},
		"VULTURE_LOCAL_MODE=")
	want := "--unsafe-allow-network exposes the daemon on the LAN. Re-run with --yes to confirm.\n"
	if code != 1 || errOut != want {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

// brokenInstallHome is an install whose data dir is a file, so the run dir
// cannot be made.
func brokenInstallHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, name := range []string{"VERSION", "data"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestRunStartRunDirFails_cx(t *testing.T) {
	home := brokenInstallHome(t)
	for _, args := range [][]string{{"start"}, {"start", "--foreground"}, {"start", "--no-detach"}} {
		_, errOut, code := runChild(t, args, "VULTURE_LOCAL_MODE=", "VULTURE_HOME="+home)
		if code != 1 || !strings.HasPrefix(errOut, "mkdir run dir: ") {
			t.Errorf("args %v: code=%d stderr=%q", args, code, errOut)
		}
	}
}

func TestRunStartAllowNetWarnsThenContinues_cx(t *testing.T) {
	home := brokenInstallHome(t)
	_, errOut, code := runChild(t, []string{"start", "--unsafe-allow-network", "--yes"},
		"VULTURE_LOCAL_MODE=", "VULTURE_HOME="+home)
	warn := "WARNING: --unsafe-allow-network: daemon listening on 0.0.0.0; " +
		"VULTURE_LOCAL_MODE=true is incompatible with this flag.\n"
	if code != 1 || !strings.HasPrefix(errOut, warn+"mkdir run dir: ") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}
