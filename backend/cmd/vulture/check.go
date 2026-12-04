package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ciBinary is the CI client `vulture check` hands over to (feature 0110 D18).
const ciBinary = "vulture-ci"

// errNoCI means vulture-ci is not beside the resolved vulture binary.
var errNoCI = errors.New("vulture-ci is missing next to the vulture binary; reinstall Vulture")

// checkTarget returns the vulture-ci beside the real vulture binary: exe's
// symlinks are resolved first, because users run vulture through the
// ~/.local/bin symlink. PATH is never searched.
func checkTarget(exe string) (string, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("%w (resolve %s: %v)", errNoCI, exe, err)
	}
	ci := filepath.Join(filepath.Dir(resolved), ciBinary)
	st, err := os.Stat(ci)
	if err != nil || !st.Mode().IsRegular() {
		return "", errNoCI
	}
	return ci, nil
}

// runCheck replaces this process with `vulture-ci check <args…>`, so exit
// codes and signals pass through unchanged. It returns only on failure,
// which is exit 2.
func runCheck() {
	fmt.Fprintf(os.Stderr, "vulture check: %v\n", execCheck(os.Args[2:]))
	os.Exit(2)
}

// execCheck finds vulture-ci for this binary and execs it; it returns only
// an error.
func execCheck(args []string) error {
	exe, err := os.Executable()
	return execFrom(exe, err, args)
}

// execFrom execs the vulture-ci beside exe (os.Executable's result, passed in
// so every path that returns can be tested; a working exec never returns).
func execFrom(exe string, exeErr error, args []string) error {
	if exeErr != nil {
		return fmt.Errorf("%w (%v)", errNoCI, exeErr)
	}
	ci, err := checkTarget(exe)
	if err != nil {
		return err
	}
	return execCI(ci, append([]string{ci, "check"}, args...))
}
