//go:build linux || darwin || freebsd

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Feature 0110 S10: `vulture check` replaces itself with vulture-ci. An exec
// that works leaves no coverage behind (the process image is gone), so these
// tests drive every path that RETURNS: no executable path, no vulture-ci
// beside it, and a vulture-ci the system refuses to run.

func TestExecFromExecutableError_0110(t *testing.T) {
	err := execFrom("", errors.New("no /proc"), []string{"--help"})
	if !errors.Is(err, errNoCI) {
		t.Fatalf("execFrom with an executable error = %v, want errNoCI", err)
	}
}

func TestExecFromMissingCI_0110(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vulture")
	writeExe(t, exe, "#!/bin/sh\n")
	if err := execFrom(exe, nil, nil); !errors.Is(err, errNoCI) {
		t.Fatalf("execFrom with no vulture-ci = %v, want errNoCI", err)
	}
}

// A vulture-ci that is a regular file but not executable: exec(2) refuses it,
// so execFrom returns that error and this process keeps running.
func TestExecFromRefusedCI_0110(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vulture")
	writeExe(t, exe, "#!/bin/sh\n")
	if err := os.WriteFile(filepath.Join(dir, ciBinary), []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := execFrom(exe, nil, []string{"--types", "cbom"})
	if err == nil || errors.Is(err, errNoCI) {
		t.Fatalf("execFrom with a non-executable vulture-ci = %v, want the exec error", err)
	}
}

func TestExecCIReturnsTheExecError_0110(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	if err := execCI(missing, []string{missing, "check"}); err == nil {
		t.Fatal("execCI of a missing program returned nil")
	}
}
