package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/agentregistry"
)

// Feature 0110 §5.14 "Native vulture check" (D18): `vulture check` execs
// `<dir of EvalSymlinks(os.Executable())>/vulture-ci check <args…>`. Users run
// `vulture` through the ~/.local/bin symlink, so the symlink is resolved first;
// vulture-ci is never looked up on PATH; a missing one is exit 2, "reinstall
// Vulture".

const ciName = "vulture-ci"

func writeExe(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("eval tempdir: %v", err)
	}
	return d
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

// checkLayout is one filesystem arrangement: it returns the exe path to pass
// to checkTarget and the vulture-ci path expected ("" = an error expected).
type checkLayout func(t *testing.T) (exe, want string)

// install is the native layout: <home>/bin/vulture with its vulture-ci beside it.
func install(t *testing.T, withCI bool) (binDir, exe string) {
	t.Helper()
	binDir = realDir(t)
	exe = filepath.Join(binDir, "vulture")
	writeExe(t, exe, "#!/bin/sh\n")
	if withCI {
		writeExe(t, filepath.Join(binDir, ciName), "#!/bin/sh\n")
	}
	return binDir, exe
}

var checkTargetCases = []struct {
	name   string
	layout checkLayout
}{
	{"real binary with vulture-ci beside it", func(t *testing.T) (string, string) {
		bin, exe := install(t, true)
		return exe, filepath.Join(bin, ciName)
	}},
	{"~/.local/bin symlink resolves to the install dir", func(t *testing.T) (string, string) {
		bin, exe := install(t, true)
		link := filepath.Join(realDir(t), "vulture")
		symlink(t, exe, link)
		return link, filepath.Join(bin, ciName)
	}},
	{"chain of symlinks resolves to the real binary", func(t *testing.T) (string, string) {
		bin, exe := install(t, true)
		mid := filepath.Join(realDir(t), "vulture")
		symlink(t, exe, mid)
		top := filepath.Join(realDir(t), "vulture")
		symlink(t, mid, top)
		return top, filepath.Join(bin, ciName)
	}},
	{"relative symlink target", func(t *testing.T) (string, string) {
		base := realDir(t)
		bin := filepath.Join(base, "home", "bin")
		local := filepath.Join(base, "local", "bin")
		for _, d := range []string{bin, local} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeExe(t, filepath.Join(bin, "vulture"), "#!/bin/sh\n")
		writeExe(t, filepath.Join(bin, ciName), "#!/bin/sh\n")
		link := filepath.Join(local, "vulture")
		symlink(t, filepath.Join("..", "..", "home", "bin", "vulture"), link)
		return link, filepath.Join(bin, ciName)
	}},
	{"binary reached through a symlinked directory", func(t *testing.T) (string, string) {
		bin, _ := install(t, true)
		dirLink := filepath.Join(realDir(t), "bin")
		symlink(t, bin, dirLink)
		return filepath.Join(dirLink, "vulture"), filepath.Join(bin, ciName)
	}},
	{"vulture-ci beside the symlink only, not the binary: error", func(t *testing.T) (string, string) {
		_, exe := install(t, false)
		linkDir := realDir(t)
		writeExe(t, filepath.Join(linkDir, ciName), "#!/bin/sh\n")
		link := filepath.Join(linkDir, "vulture")
		symlink(t, exe, link)
		return link, ""
	}},
	{"missing vulture-ci: error", func(t *testing.T) (string, string) {
		_, exe := install(t, false)
		return exe, ""
	}},
	{"dangling symlink: error", func(t *testing.T) (string, string) {
		link := filepath.Join(realDir(t), "vulture")
		symlink(t, filepath.Join(realDir(t), "gone"), link)
		return link, ""
	}},
}

func TestCheckTarget_0110(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink layout is a unix install")
	}
	for _, tc := range checkTargetCases {
		t.Run(tc.name, func(t *testing.T) {
			exe, want := tc.layout(t)
			got, err := checkTarget(exe)
			if want == "" {
				if err == nil {
					t.Fatalf("checkTarget(%s) = %q, nil; want an error", exe, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("checkTarget(%s): %v", exe, err)
			}
			if got != want {
				t.Errorf("checkTarget(%s) = %q, want %q", exe, got, want)
			}
		})
	}
}

// A vulture-ci on PATH is never used.
func TestCheckTargetIgnoresPATH_0110(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix install")
	}
	onPath := realDir(t)
	writeExe(t, filepath.Join(onPath, ciName), "#!/bin/sh\n")
	t.Setenv("PATH", onPath)
	_, exe := install(t, false)
	if got, err := checkTarget(exe); err == nil {
		t.Fatalf("checkTarget = %q, nil; a vulture-ci on PATH must not be used", got)
	}
}

// §5.1: the native default scan never runs the explicit-only cbom agent.
func TestScanAuditTypesExcludeCBOM_0110(t *testing.T) {
	if !agentregistry.IsInTree("cbom") {
		t.Fatal("cbom is not in the agent registry")
	}
	if got := scanAuditTypes(); slices.Contains(got, "cbom") {
		t.Errorf("scanAuditTypes() = %v; cbom is explicit-only and must not run by default", got)
	}
}

// --- end to end: the real main() through a symlink ------------------------

const (
	mainArgsEnv = "VULTURE_0110_MAIN_ARGS"
	argSep      = "\x1f" // unit separator: an environment value cannot hold NUL
)

// TestVultureMainHelper_0110 is not a test on its own: in a child process it
// becomes `vulture <args>` (args from mainArgsEnv, separated by argSep).
func TestVultureMainHelper_0110(t *testing.T) {
	args := os.Getenv(mainArgsEnv)
	if args == "" {
		t.Skip("helper process only")
	}
	os.Args = append([]string{os.Args[0]}, strings.Split(args, argSep)...)
	main()
	os.Exit(99) // `check` must exec or exit, never return
}

// fakeCI prints its arguments one per line, then its process id and a marker
// of where it ran from, and exits 7 so the test sees the exit code pass
// through. The process id proves syscall.Exec: it equals the vulture
// process's own id only when vulture was replaced, not when it forked a child.
const fakeCI = "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\necho \"pid=$$\"\necho \"from=$0\"\nexit 7\n"

// nativeInstall copies this test binary to <bin>/vulture and links it from a
// second directory, as install.sh links ~/.local/bin/vulture.
func nativeInstall(t *testing.T, ci string) (link, bin string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	bin = realDir(t)
	copyFile(t, self, filepath.Join(bin, "vulture"))
	if ci != "" {
		writeExe(t, filepath.Join(bin, ciName), ci)
	}
	link = filepath.Join(realDir(t), "vulture")
	symlink(t, filepath.Join(bin, "vulture"), link)
	return link, bin
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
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

func runNative(t *testing.T, link string, path string, args ...string) (stdout, stderr string, code, pid int) {
	t.Helper()
	cmd := exec.Command(link, "-test.run=^TestVultureMainHelper_0110$")
	cmd.Env = append(os.Environ(), mainArgsEnv+"="+strings.Join(args, argSep), "PATH="+path)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		code = 0
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatalf("run %s: %v", link, err)
	}
	return so.String(), se.String(), code, cmd.Process.Pid
}

func TestNativeCheckExecsVultureCI_0110(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("syscall.Exec and the symlinked install are unix-only")
	}
	link, bin := nativeInstall(t, fakeCI)
	args := []string{"check", "--types", "cbom", "--output", "sarif=vulture.sarif", "a.py"}
	out, errOut, code, pid := runNative(t, link, os.Getenv("PATH"), args...)
	if code != 7 {
		t.Fatalf("exit = %d, want vulture-ci's 7 passed through\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[len(lines)-1], "from=") || !strings.HasPrefix(lines[len(lines)-2], "pid=") {
		t.Fatalf("vulture-ci did not run: stdout %q", out)
	}
	if got := strings.TrimPrefix(lines[len(lines)-2], "pid="); got != strconv.Itoa(pid) {
		t.Errorf("vulture-ci ran as pid %s, vulture as %d: vulture must exec vulture-ci (syscall.Exec), not start a child", got, pid)
	}
	if got := lines[:len(lines)-2]; !slices.Equal(got, args) {
		t.Errorf("vulture-ci got args %q, want %q (`check` and every argument, in order)", got, args)
	}
	ran := strings.TrimPrefix(lines[len(lines)-1], "from=")
	if ran != filepath.Join(bin, ciName) {
		t.Errorf("ran %q, want the vulture-ci beside the resolved binary %q", ran, filepath.Join(bin, ciName))
	}
}

func TestNativeCheckMissingCIExits2_0110(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix install")
	}
	decoyDir := realDir(t)
	writeExe(t, filepath.Join(decoyDir, ciName), "#!/bin/sh\necho decoy\nexit 0\n")
	link, _ := nativeInstall(t, "")
	path := decoyDir + string(os.PathListSeparator) + os.Getenv("PATH")
	out, errOut, code, _ := runNative(t, link, path, "check", "--types", "cbom")
	if code != 2 {
		t.Errorf("exit = %d, want 2 when vulture-ci is missing\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if strings.Contains(out, "decoy") {
		t.Error("vulture check ran a vulture-ci found on PATH")
	}
	if !strings.Contains(strings.ToLower(errOut), "reinstall") {
		t.Errorf("stderr %q does not tell the user to reinstall Vulture", errOut)
	}
}
