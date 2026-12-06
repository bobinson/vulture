package pyruntime_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulture/backend/pkg/pyruntime"
)

// A binary path that does not exist cannot be resolved.
func TestResolveMissingExecutable_cov(t *testing.T) {
	isolate(t)
	_, err := pyruntime.Resolve(filepath.Join(t.TempDir(), "absent", "vulture-ci"))
	if !errors.Is(err, pyruntime.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// An install (VERSION present) whose bundled interpreter is gone is an
// error, never a fallback to some other python.
func TestResolveInstallWithoutInterpreter_cov(t *testing.T) {
	vh, _, pathDir := isolate(t)
	fakeInterp(t, filepath.Join(pathDir, "python3"))
	writeFile(t, filepath.Join(vh, "VERSION"), "1.0.0\n", 0o644)
	exe := fakeBinary(t, filepath.Join(t.TempDir(), "bin", "vulture-ci"))
	if _, err := pyruntime.ResolveWith(exe, pyruntime.ResolveOptions{AllowPATH: true}); !errors.Is(err, pyruntime.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// A non-executable venv file is not an interpreter.
func TestResolveSkipsNonExecutableInterpreter_cov(t *testing.T) {
	isolate(t)
	root := newCheckout(t)
	writeFile(t, filepath.Join(root, "agents", ".venv", "bin", "python3"), "", 0o644)
	fakeInterp(t, filepath.Join(root, "agents", ".venv-dev", "bin", "python3"))
	exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))
	rt, err := pyruntime.Resolve(exe)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(resolved(t, root), "agents", ".venv-dev", "bin", "python3"); rt.Python != want {
		t.Fatalf("Python = %q, want %q", rt.Python, want)
	}
	if _, err := os.Stat(rt.AgentDirs[0]); err != nil {
		t.Fatalf("first agent dir %q: %v", rt.AgentDirs[0], err)
	}
}
