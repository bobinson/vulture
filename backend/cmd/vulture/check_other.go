//go:build !linux && !darwin && !freebsd

package main

import (
	"os"
	"os/exec"
)

// execCI runs the CI client as a child where exec(2) is not available and
// exits with its code.
func execCI(path string, argv []string) error {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	if cmd.ProcessState != nil {
		os.Exit(cmd.ProcessState.ExitCode())
	}
	return err
}
