// Tests for feature 0110 §5.14 "Runtime" and "Launch" (decision D1).
//
// pyruntime is the one place that knows where the Python interpreter and the
// agent source directories live, for both layouts:
//
//  1. install:  <vhome.Home()>/runtime/python/bin/python3.12, agents at
//     <home>/runtime/agents;
//  2. checkout: found by walking up from the calling binary's own path
//     (symlinks resolved, never the cwd); a checkout holds backend/go.mod and
//     agents/shared/shared/offline/check.py. Interpreter order:
//     agents/.venv/bin/python3, agents/.venv/bin/python,
//     agents/.venv-dev/bin/python3, then python3 on PATH only with AllowPATH.
//
// Every layout is built in t.TempDir(): symlinks, exec bits and a fake go.mod
// do not belong in testdata/.
package pyruntime_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/pyruntime"
)

// wantBootstrap is the BOOTSTRAP constant of design §5.14 "Launch", verbatim.
const wantBootstrap = "import sys; n = int(sys.argv[1]); sys.path[:0] = sys.argv[2:2 + n]; " +
	"from shared.offline.check import main; raise SystemExit(main(sys.argv[2 + n:]))"

// --- fixtures ---------------------------------------------------------------

// isolate points VULTURE_HOME and HOME at empty temp dirs and PATH at an empty
// dir, so a real ~/.vulture or a host python never leaks into a case.
func isolate(t *testing.T) (vhome, home, pathDir string) {
	t.Helper()
	vhome = filepath.Join(t.TempDir(), "vhome")
	home = t.TempDir()
	pathDir = t.TempDir()
	t.Setenv("VULTURE_HOME", vhome)
	t.Setenv("HOME", home)
	t.Setenv("PATH", pathDir)
	return vhome, home, pathDir
}

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// fakeInterp writes an executable shell script, which passes both a stat
// check and exec.LookPath.
func fakeInterp(t *testing.T, path string) {
	t.Helper()
	writeFile(t, path, "#!/bin/sh\nexit 0\n", 0o755)
}

// fakeBinary writes a stand-in for the calling binary (vulture-ci / vulture).
func fakeBinary(t *testing.T, path string) string {
	t.Helper()
	writeFile(t, path, "binary", 0o755)
	return path
}

// resolved returns the symlink-free spelling of a temp path, which is what a
// layout found through EvalSymlinks(exe) is spelled with.
func resolved(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// newCheckout builds a checkout with both markers and the named interpreters
// (relative to <root>/agents). It returns the root.
func newCheckout(t *testing.T, interps ...string) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "backend", "go.mod"), "module github.com/vulture/backend\n", 0o644)
	writeFile(t, filepath.Join(root, "agents", "shared", "shared", "offline", "check.py"), "", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "agents", "cbom"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range interps {
		fakeInterp(t, filepath.Join(root, "agents", rel))
	}
	return root
}

// newInstall builds a native install under home: VERSION, the bundled
// interpreter and the agents tree.
func newInstall(t *testing.T, home string) {
	t.Helper()
	writeFile(t, filepath.Join(home, "VERSION"), "1.0.0\n", 0o644)
	fakeInterp(t, filepath.Join(home, "runtime", "python", "bin", "python3.12"))
	writeFile(t, filepath.Join(home, "runtime", "agents", "shared", "shared", "offline", "check.py"), "", 0o644)
	if err := os.MkdirAll(filepath.Join(home, "runtime", "agents", "cbom"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// assertAgentDirs checks only what the design fixes: <agents root>/shared is
// among the directories and every directory lies under the agents root. Which
// per-type directories Resolve adds is not fixed (Resolve takes no types).
func assertAgentDirs(t *testing.T, rt pyruntime.Runtime, agentsRoot string) {
	t.Helper()
	shared := filepath.Join(agentsRoot, "shared")
	found := false
	for _, d := range rt.AgentDirs {
		if d == shared {
			found = true
		}
		if d != agentsRoot && !strings.HasPrefix(d, agentsRoot+string(filepath.Separator)) {
			t.Errorf("AgentDirs entry %q is outside the agents root %q", d, agentsRoot)
		}
	}
	if !found {
		t.Errorf("AgentDirs = %q, want it to contain %q", rt.AgentDirs, shared)
	}
}

// --- install layout ---------------------------------------------------------

func TestResolveInstallLayout(t *testing.T) {
	cases := []struct {
		name string
		// useVultureHome: VULTURE_HOME names the home; otherwise it is empty
		// and the home is $HOME/.vulture.
		useVultureHome bool
	}{
		{name: "VULTURE_HOME set", useVultureHome: true},
		{name: "VULTURE_HOME unset falls back to HOME/.vulture", useVultureHome: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh, home, _ := isolate(t)
			installHome := vh
			if !tc.useVultureHome {
				t.Setenv("VULTURE_HOME", "")
				installHome = filepath.Join(home, ".vulture")
			}
			newInstall(t, installHome)
			exe := fakeBinary(t, filepath.Join(t.TempDir(), "bin", "vulture-ci"))

			rt, err := pyruntime.Resolve(exe)
			if err != nil {
				t.Fatalf("Resolve(%q) error: %v", exe, err)
			}
			wantPy := filepath.Join(installHome, "runtime", "python", "bin", "python3.12")
			if rt.Python != wantPy {
				t.Errorf("Python = %q, want %q", rt.Python, wantPy)
			}
			assertAgentDirs(t, rt, filepath.Join(installHome, "runtime", "agents"))
		})
	}
}

// --- checkout layout --------------------------------------------------------

func TestResolveCheckoutInterpreterOrder(t *testing.T) {
	cases := []struct {
		name    string
		interps []string // relative to <root>/agents
		want    string   // relative to <root>/agents
	}{
		{
			name:    ".venv python3 beats everything",
			interps: []string{".venv/bin/python3", ".venv/bin/python", ".venv-dev/bin/python3"},
			want:    ".venv/bin/python3",
		},
		{
			name:    ".venv python beats .venv-dev",
			interps: []string{".venv/bin/python", ".venv-dev/bin/python3"},
			want:    ".venv/bin/python",
		},
		{
			name:    "only .venv",
			interps: []string{".venv/bin/python3"},
			want:    ".venv/bin/python3",
		},
		{
			name:    "only .venv-dev",
			interps: []string{".venv-dev/bin/python3"},
			want:    ".venv-dev/bin/python3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			root := newCheckout(t, tc.interps...)
			exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))

			rt, err := pyruntime.Resolve(exe)
			if err != nil {
				t.Fatalf("Resolve error: %v", err)
			}
			rroot := resolved(t, root)
			want := filepath.Join(rroot, "agents", filepath.FromSlash(tc.want))
			if rt.Python != want {
				t.Errorf("Python = %q, want %q", rt.Python, want)
			}
			assertAgentDirs(t, rt, filepath.Join(rroot, "agents"))
		})
	}
}

// A venv interpreter is usually a symlink to the base interpreter. Resolving
// it would leave the venv (and its locked dependencies) behind.
func TestResolveKeepsVenvInterpreterSymlink(t *testing.T) {
	isolate(t)
	root := newCheckout(t)
	target := filepath.Join(t.TempDir(), "base", "python3.12")
	fakeInterp(t, target)
	link := filepath.Join(root, "agents", ".venv", "bin", "python3")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))

	rt, err := pyruntime.Resolve(exe)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	want := filepath.Join(resolved(t, root), "agents", ".venv", "bin", "python3")
	if rt.Python != want {
		t.Errorf("Python = %q, want the venv path %q (not its target)", rt.Python, want)
	}
}

func TestResolveFindsCheckoutFromDeepBinary(t *testing.T) {
	isolate(t)
	root := newCheckout(t, ".venv-dev/bin/python3")
	exe := fakeBinary(t, filepath.Join(root, "backend", "build", "out", "linux", "vulture-ci"))

	rt, err := pyruntime.Resolve(exe)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	want := filepath.Join(resolved(t, root), "agents", ".venv-dev", "bin", "python3")
	if rt.Python != want {
		t.Errorf("Python = %q, want %q", rt.Python, want)
	}
}

// Both markers are required; a tree holding only one is not a checkout, so a
// binary there falls through to the install.
func TestResolveCheckoutNeedsBothMarkers(t *testing.T) {
	cases := []struct {
		name   string
		remove string // marker removed, relative to the root
	}{
		{name: "no backend/go.mod", remove: "backend/go.mod"},
		{name: "no agents/shared/shared/offline/check.py", remove: "agents/shared/shared/offline/check.py"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh, _, _ := isolate(t)
			newInstall(t, vh)
			root := newCheckout(t, ".venv/bin/python3")
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(tc.remove))); err != nil {
				t.Fatal(err)
			}
			exe := fakeBinary(t, filepath.Join(root, "a", "b", "vulture-ci"))

			rt, err := pyruntime.Resolve(exe)
			if err != nil {
				t.Fatalf("Resolve error: %v", err)
			}
			want := filepath.Join(vh, "runtime", "python", "bin", "python3.12")
			if rt.Python != want {
				t.Errorf("Python = %q, want the install interpreter %q", rt.Python, want)
			}
			assertAgentDirs(t, rt, filepath.Join(vh, "runtime", "agents"))
		})
	}
}

// A binary inside a checkout uses that checkout even when a native install is
// present (§14: a dev build never runs an older installed engine).
func TestResolveCheckoutBeatsInstall(t *testing.T) {
	vh, _, _ := isolate(t)
	newInstall(t, vh)
	root := newCheckout(t, ".venv-dev/bin/python3")
	exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))

	rt, err := pyruntime.Resolve(exe)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	rroot := resolved(t, root)
	want := filepath.Join(rroot, "agents", ".venv-dev", "bin", "python3")
	if rt.Python != want {
		t.Errorf("Python = %q, want the checkout interpreter %q", rt.Python, want)
	}
	assertAgentDirs(t, rt, filepath.Join(rroot, "agents"))
}

// A checkout with no venv does not borrow the installed engine either.
func TestResolveCheckoutWithoutVenvDoesNotUseInstall(t *testing.T) {
	vh, _, _ := isolate(t)
	newInstall(t, vh)
	root := newCheckout(t)
	exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))

	rt, err := pyruntime.Resolve(exe)
	if err == nil {
		t.Fatalf("Resolve = %+v, want an error (checkout without a venv, AllowPATH off)", rt)
	}
	if strings.HasPrefix(rt.Python, vh) {
		t.Errorf("Python = %q comes from the install %q; a checkout binary must not use it", rt.Python, vh)
	}
}

// --- AllowPATH (launcher only) ----------------------------------------------

func TestResolveAllowPATH(t *testing.T) {
	cases := []struct {
		name      string
		interps   []string // relative to <root>/agents
		allowPATH bool
		// noPATHPython: PATH holds no python3 at all.
		noPATHPython bool
		wantErr      bool
		wantPATH     bool   // want the python3 on PATH
		want         string // relative to <root>/agents, when not PATH and no error
	}{
		{name: "no venv, PATH python3, AllowPATH off: error", allowPATH: false, wantErr: true},
		{name: "no venv, PATH python3, AllowPATH on: PATH", allowPATH: true, wantPATH: true},
		{name: "no venv, no PATH python3, AllowPATH on: error", allowPATH: true, noPATHPython: true, wantErr: true},
		{
			name:      ".venv-dev still beats PATH with AllowPATH on",
			interps:   []string{".venv-dev/bin/python3"},
			allowPATH: true,
			want:      ".venv-dev/bin/python3",
		},
		{
			name:      ".venv still beats PATH with AllowPATH on",
			interps:   []string{".venv/bin/python3"},
			allowPATH: true,
			want:      ".venv/bin/python3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, pathDir := isolate(t)
			pathPy := filepath.Join(pathDir, "python3")
			if !tc.noPATHPython {
				fakeInterp(t, pathPy)
			}
			root := newCheckout(t, tc.interps...)
			exe := fakeBinary(t, filepath.Join(root, "backend", "vulture"))

			rt, err := pyruntime.ResolveWith(exe, pyruntime.ResolveOptions{AllowPATH: tc.allowPATH})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveWith = %+v, want an error", rt)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveWith error: %v", err)
			}
			rroot := resolved(t, root)
			want := filepath.Join(rroot, "agents", filepath.FromSlash(tc.want))
			if tc.wantPATH {
				want = pathPy
			}
			if rt.Python != want {
				t.Errorf("Python = %q, want %q", rt.Python, want)
			}
			// A PATH interpreter still runs the checkout's agent sources
			// (the launcher builds each agent's PYTHONPATH from them).
			assertAgentDirs(t, rt, filepath.Join(rroot, "agents"))
		})
	}
}

// AllowPATH only extends the checkout order. A binary outside any checkout
// with a native install present still uses the bundled interpreter, never the
// python3 on PATH.
func TestResolveAllowPATHDoesNotOverrideInstall(t *testing.T) {
	vh, _, pathDir := isolate(t)
	fakeInterp(t, filepath.Join(pathDir, "python3"))
	newInstall(t, vh)
	exe := fakeBinary(t, filepath.Join(t.TempDir(), "bin", "vulture"))

	rt, err := pyruntime.ResolveWith(exe, pyruntime.ResolveOptions{AllowPATH: true})
	if err != nil {
		t.Fatalf("ResolveWith error: %v", err)
	}
	want := filepath.Join(vh, "runtime", "python", "bin", "python3.12")
	if rt.Python != want {
		t.Errorf("Python = %q, want the install interpreter %q", rt.Python, want)
	}
	assertAgentDirs(t, rt, filepath.Join(vh, "runtime", "agents"))
}

// Resolve is ResolveWith with the zero options: AllowPATH off, which is what
// `check` needs (it requires the locked dependencies).
func TestResolveEqualsResolveWithZeroOptions(t *testing.T) {
	cases := []struct {
		name    string
		interps []string
	}{
		{name: "venv present", interps: []string{".venv-dev/bin/python3"}},
		{name: "only PATH python3", interps: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, pathDir := isolate(t)
			fakeInterp(t, filepath.Join(pathDir, "python3"))
			root := newCheckout(t, tc.interps...)
			exe := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))

			got, gotErr := pyruntime.Resolve(exe)
			want, wantErr := pyruntime.ResolveWith(exe, pyruntime.ResolveOptions{})
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("Resolve err = %v, ResolveWith(zero) err = %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Resolve = %+v, ResolveWith(zero) = %+v", got, want)
			}
		})
	}
}

// --- symlinked binary -------------------------------------------------------

// Users run binaries through a symlink (~/.local/bin/vulture). The checkout is
// found from the symlink's target, not from where the link sits.
func TestResolveSymlinkedBinaryFindsCheckout(t *testing.T) {
	isolate(t)
	root := newCheckout(t, ".venv/bin/python3")
	real := fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))
	link := filepath.Join(t.TempDir(), "local", "bin", "vulture-ci")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	rt, err := pyruntime.Resolve(link)
	if err != nil {
		t.Fatalf("Resolve(symlink) error: %v", err)
	}
	rroot := resolved(t, root)
	want := filepath.Join(rroot, "agents", ".venv", "bin", "python3")
	if rt.Python != want {
		t.Errorf("Python = %q, want %q", rt.Python, want)
	}
	assertAgentDirs(t, rt, filepath.Join(rroot, "agents"))
}

// §10.4 "a binary under a symlinked path": here a DIRECTORY on the binary's
// path is the link. Walking up the unresolved spelling passes through a tree
// with no markers; walking up the resolved one finds the checkout.
func TestResolveBinaryUnderSymlinkedDirFindsCheckout(t *testing.T) {
	vh, _, _ := isolate(t)
	newInstall(t, vh)
	root := newCheckout(t, ".venv/bin/python3")
	fakeBinary(t, filepath.Join(root, "cli", "vulture-ci"))
	linkDir := filepath.Join(t.TempDir(), "plain", "bin")
	if err := os.MkdirAll(filepath.Dir(linkDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "cli"), linkDir); err != nil {
		t.Fatal(err)
	}

	rt, err := pyruntime.Resolve(filepath.Join(linkDir, "vulture-ci"))
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	rroot := resolved(t, root)
	want := filepath.Join(rroot, "agents", ".venv", "bin", "python3")
	if rt.Python != want {
		t.Errorf("Python = %q, want the checkout interpreter %q (not the install)", rt.Python, want)
	}
	assertAgentDirs(t, rt, filepath.Join(rroot, "agents"))
}

// The reverse: a link that sits inside a checkout but points at a binary
// elsewhere belongs to where it points, so that checkout is not used.
func TestResolveSymlinkInsideCheckoutPointingOutIsNotCheckout(t *testing.T) {
	vh, _, _ := isolate(t)
	newInstall(t, vh)
	root := newCheckout(t, ".venv/bin/python3")
	real := fakeBinary(t, filepath.Join(t.TempDir(), "elsewhere", "vulture-ci"))
	link := filepath.Join(root, "cli", "vulture-ci")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	rt, err := pyruntime.Resolve(link)
	if err != nil {
		t.Fatalf("Resolve error: %v", err)
	}
	want := filepath.Join(vh, "runtime", "python", "bin", "python3.12")
	if rt.Python != want {
		t.Errorf("Python = %q, want the install interpreter %q", rt.Python, want)
	}
	assertAgentDirs(t, rt, filepath.Join(vh, "runtime", "agents"))
}

// --- never the cwd ----------------------------------------------------------

func TestResolveNeverUsesCwd(t *testing.T) {
	cases := []struct {
		name        string
		withInstall bool
	}{
		{name: "cwd is a checkout, no install: error", withInstall: false},
		{name: "cwd is a checkout, install present: install", withInstall: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh, _, pathDir := isolate(t)
			fakeInterp(t, filepath.Join(pathDir, "python3"))
			if tc.withInstall {
				newInstall(t, vh)
			}
			cwdCheckout := newCheckout(t, ".venv/bin/python3", ".venv-dev/bin/python3")
			t.Chdir(cwdCheckout)
			exe := fakeBinary(t, filepath.Join(t.TempDir(), "bin", "vulture-ci"))

			rt, err := pyruntime.Resolve(exe)
			if !tc.withInstall {
				if err == nil {
					t.Fatalf("Resolve = %+v, want an error (the cwd checkout must not count)", rt)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve error: %v", err)
			}
			want := filepath.Join(vh, "runtime", "python", "bin", "python3.12")
			if rt.Python != want {
				t.Errorf("Python = %q, want the install interpreter %q", rt.Python, want)
			}
		})
	}
}

// --- nothing found ----------------------------------------------------------

// No checkout and no install: an error (the client maps it to exit 2 with how
// to install the runtime; the wording is the caller's, so it is not pinned).
func TestResolveNothingFound(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, vh string)
	}{
		{name: "empty home", setup: func(*testing.T, string) {}},
		{
			name: "home without VERSION is not an install",
			setup: func(t *testing.T, vh string) {
				fakeInterp(t, filepath.Join(vh, "runtime", "python", "bin", "python3.12"))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh, _, pathDir := isolate(t)
			fakeInterp(t, filepath.Join(pathDir, "python3"))
			tc.setup(t, vh)
			exe := fakeBinary(t, filepath.Join(t.TempDir(), "bin", "vulture-ci"))

			rt, err := pyruntime.Resolve(exe)
			if err == nil {
				t.Fatalf("Resolve = %+v, want an error", rt)
			}
			if strings.TrimSpace(err.Error()) == "" {
				t.Error("error text is empty; it must say what is missing")
			}
		})
	}
}

// --- Bootstrap and Argv -----------------------------------------------------

func TestBootstrapIsTheDesignConstant(t *testing.T) {
	if got := pyruntime.Bootstrap(); got != wantBootstrap {
		t.Errorf("Bootstrap() =\n%q\nwant\n%q", got, wantBootstrap)
	}
}

func TestArgvShape(t *testing.T) {
	cases := []struct {
		name string
		rt   pyruntime.Runtime
		args []string
		want []string
	}{
		{
			name: "no dirs, no args",
			rt:   pyruntime.Runtime{Python: "/py"},
			args: nil,
			want: []string{"/py", "-I", "-c", wantBootstrap, "0"},
		},
		{
			name: "one dir, args",
			rt:   pyruntime.Runtime{Python: "/py", AgentDirs: []string{"/a/shared"}},
			args: []string{"--types", "cbom"},
			want: []string{"/py", "-I", "-c", wantBootstrap, "1", "/a/shared", "--types", "cbom"},
		},
		{
			name: "several dirs, dash args and a numeric arg pass through unchanged",
			rt: pyruntime.Runtime{
				Python:    "/v/.venv/bin/python3",
				AgentDirs: []string{"/a/shared", "/a/cbom", "/a/prove"},
			},
			args: []string{"--exit-on", "high", "-x", "3", "file with space.py"},
			want: []string{
				"/v/.venv/bin/python3", "-I", "-c", wantBootstrap, "3",
				"/a/shared", "/a/cbom", "/a/prove",
				"--exit-on", "high", "-x", "3", "file with space.py",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pyruntime.Argv(tc.rt, tc.args)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Argv =\n%q\nwant\n%q", got, tc.want)
			}
			if len(got) > 4 && got[4] != strconv.Itoa(len(tc.rt.AgentDirs)) {
				t.Errorf("argv[4] = %q, want the dir count %d", got[4], len(tc.rt.AgentDirs))
			}
		})
	}
}

// Argv must not alias the caller's slices: appending to the result cannot
// change rt.AgentDirs or args.
func TestArgvDoesNotAliasInputs(t *testing.T) {
	dirs := make([]string, 1, 8)
	dirs[0] = "/a/shared"
	args := make([]string, 1, 8)
	args[0] = "--types"
	rt := pyruntime.Runtime{Python: "/py", AgentDirs: dirs}

	got := pyruntime.Argv(rt, args)
	for i := range got {
		got[i] = "mutated"
	}
	if dirs[0] != "/a/shared" || args[0] != "--types" {
		t.Errorf("Argv result aliases its inputs: dirs=%q args=%q", dirs, args)
	}
}

// --- real launch ------------------------------------------------------------

// The real `-I -c` launch: the agent dirs go first on sys.path, a decoy
// shared/ package in the cwd and one on PYTHONPATH are not imported, and the
// arguments after the dirs reach main(argv) unchanged; main's return value is
// the exit code.
func TestArgvRealLaunchIgnoresCwdAndPYTHONPATH(t *testing.T) {
	py := realPython(t)

	agents := t.TempDir()
	sharedDir := filepath.Join(agents, "shared")
	// The agent dirs are prepended, so the real shared/ would win over a decoy
	// even without -I. The probes tell: each lives ONLY in the cwd or ONLY on
	// PYTHONPATH, so finding either means -I did not take effect.
	mainSrc := "import importlib.util\n" +
		"def main(argv):\n" +
		"    leaks = [m for m in ('vulture_cwd_probe', 'vulture_env_probe') if importlib.util.find_spec(m)]\n" +
		"    print('REAL', '|'.join(argv), 'LEAKS=' + ','.join(leaks))\n" +
		"    return 7\n"
	writeFile(t, filepath.Join(sharedDir, "shared", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(sharedDir, "shared", "offline", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(sharedDir, "shared", "offline", "check.py"), mainSrc, 0o644)

	decoySrc := "def main(argv):\n    print('DECOY')\n    return 0\n"
	cwd := t.TempDir()
	writeFile(t, filepath.Join(cwd, "shared", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(cwd, "shared", "offline", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(cwd, "shared", "offline", "check.py"), decoySrc, 0o644)
	envDecoy := t.TempDir()
	writeFile(t, filepath.Join(envDecoy, "shared", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(envDecoy, "shared", "offline", "__init__.py"), "", 0o644)
	writeFile(t, filepath.Join(envDecoy, "shared", "offline", "check.py"), decoySrc, 0o644)
	writeFile(t, filepath.Join(cwd, "vulture_cwd_probe.py"), "", 0o644)
	writeFile(t, filepath.Join(envDecoy, "vulture_env_probe.py"), "", 0o644)

	rt := pyruntime.Runtime{Python: py, AgentDirs: []string{sharedDir}}
	argv := pyruntime.Argv(rt, []string{"--types", "cbom", "-v"})
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "PYTHONPATH="+envDecoy)
	out, err := cmd.Output()

	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 7 {
		t.Fatalf("launch err = %v (output %q), want exit 7 from main()", err, out)
	}
	const wantOut = "REAL --types|cbom|-v LEAKS="
	if got := strings.TrimSpace(string(out)); got != wantOut {
		t.Errorf("stdout = %q, want %q (the agent dir module, args passed through, nothing from the cwd or PYTHONPATH)", got, wantOut)
	}
}

// realPython finds a real interpreter (not a pyenv shim script) or skips.
func realPython(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	out, err := exec.Command(p, "-I", "-c", "import sys; print(sys.executable)").Output()
	if err != nil {
		t.Skipf("python3 not runnable: %v", err)
	}
	exe := strings.TrimSpace(string(out))
	if exe == "" {
		t.Skip("python3 reports no sys.executable")
	}
	return exe
}
