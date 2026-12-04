//go:build linux || darwin || freebsd

package main

import (
	"os"
	"syscall"
)

// execCI replaces this process with the CI client.
func execCI(path string, argv []string) error {
	return syscall.Exec(path, argv, os.Environ())
}
