// Package pyruntime finds the Python interpreter and the agent source
// directories the CI client's `check` command runs (feature 0110 §5.14, D1).
//
// Two layouts:
//
//  1. checkout: found by walking up from the calling binary's resolved path
//     (never the cwd); a checkout holds backend/go.mod and
//     agents/shared/shared/offline/check.py. Interpreter order:
//     agents/.venv/bin/python3, agents/.venv/bin/python,
//     agents/.venv-dev/bin/python3, then python3 on PATH only with AllowPATH.
//  2. install: vhome.PythonBin(home) with the agents at vhome.AgentsDir(home), used only when vhome.IsInstall() and the binary
//     is not inside a checkout.
//
// The child is started as `python -I -c <Bootstrap()> <n> <dirs…> <args…>`:
// -I ignores every PYTHON* variable and keeps the cwd off sys.path, so the
// agent directories are passed as arguments, never through PYTHONPATH.
package pyruntime

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/vhome"
)

// bootstrap is the fixed `-c` program of design §5.14 "Launch".
const bootstrap = "import sys; n = int(sys.argv[1]); sys.path[:0] = sys.argv[2:2 + n]; " +
	"from shared.offline.check import main; raise SystemExit(main(sys.argv[2 + n:]))"

// checkoutMarkers are the files that make a directory a Vulture checkout.
var checkoutMarkers = []string{
	filepath.Join("backend", "go.mod"),
	filepath.Join("agents", "shared", "shared", "offline", "check.py"),
}

// venvInterpreters is the checkout interpreter order, relative to <root>/agents.
var venvInterpreters = []string{
	filepath.Join(".venv", "bin", "python3"),
	filepath.Join(".venv", "bin", "python"),
	filepath.Join(".venv-dev", "bin", "python3"),
}

// ErrNotFound is wrapped by every "no runtime" error.
var ErrNotFound = errors.New("vulture Python runtime not found")

// Runtime is an interpreter and the agent source directories to put first on
// its sys.path.
type Runtime struct {
	Python    string
	AgentDirs []string
}

// ResolveOptions tunes Resolve. AllowPATH lets a checkout without a venv fall
// back to python3 on PATH (the launcher's old behaviour); `check` leaves it
// off because it needs the locked dependencies.
type ResolveOptions struct {
	AllowPATH bool
}

// Resolve is ResolveWith with the zero options.
func Resolve(exe string) (Runtime, error) {
	return ResolveWith(exe, ResolveOptions{})
}

// ResolveWith finds the runtime for the binary at exe (symlinks resolved).
func ResolveWith(exe string, o ResolveOptions) (Runtime, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return Runtime{}, fmt.Errorf("%w: resolve %s: %v", ErrNotFound, exe, err)
	}
	if root, ok := findCheckout(filepath.Dir(resolved)); ok {
		return fromCheckout(root, o)
	}
	return fromInstall()
}

// Bootstrap returns the fixed `-c` program.
func Bootstrap() string { return bootstrap }

// Argv returns the full child argv: python, -I, -c, the bootstrap, the
// directory count, the directories, then args. It never aliases its inputs.
func Argv(rt Runtime, args []string) []string {
	argv := make([]string, 0, 5+len(rt.AgentDirs)+len(args))
	argv = append(argv, rt.Python, "-I", "-c", bootstrap, strconv.Itoa(len(rt.AgentDirs)))
	argv = append(argv, rt.AgentDirs...)
	return append(argv, args...)
}

// findCheckout walks up from dir to the first directory holding every marker.
func findCheckout(dir string) (string, bool) {
	for {
		if isCheckout(dir) {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func isCheckout(dir string) bool {
	for _, m := range checkoutMarkers {
		if !isFile(filepath.Join(dir, m)) {
			return false
		}
	}
	return true
}

func fromCheckout(root string, o ResolveOptions) (Runtime, error) {
	agents := filepath.Join(root, "agents")
	py := firstExecutable(agents, venvInterpreters)
	if py == "" && o.AllowPATH {
		py, _ = exec.LookPath("python3")
	}
	if py == "" {
		return Runtime{}, fmt.Errorf("%w: checkout %s has no agents/.venv or agents/.venv-dev (run `make build-agents-dev`)", ErrNotFound, root)
	}
	return Runtime{Python: py, AgentDirs: agentDirs(agents)}, nil
}

func fromInstall() (Runtime, error) {
	if !vhome.IsInstall() {
		return Runtime{}, fmt.Errorf("%w: no checkout around this binary and no native install (install Vulture with install.sh)", ErrNotFound)
	}
	home := vhome.Home()
	py := vhome.PythonBin(home)
	if !isExecutable(py) {
		return Runtime{}, fmt.Errorf("%w: %s is missing (reinstall Vulture)", ErrNotFound, py)
	}
	return Runtime{Python: py, AgentDirs: agentDirs(vhome.AgentsDir(home))}, nil
}

// agentDirs returns <agents>/shared then every registry agent directory
// present, in registry order. The Python engine registry imports only the
// selected type, so listing every present directory costs nothing.
func agentDirs(agents string) []string {
	dirs := []string{filepath.Join(agents, "shared")}
	for _, a := range agentregistry.AllAgents {
		d := filepath.Join(agents, a.DirName)
		if isDir(d) {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

func firstExecutable(base string, rels []string) string {
	for _, rel := range rels {
		if p := filepath.Join(base, rel); isExecutable(p) {
			return p
		}
	}
	return ""
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
