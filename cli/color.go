package main

import (
	"io"
	"os"
)

// colorText reports whether the text on stdout is coloured: --color always,
// or auto ("" too) when out is a character device and NO_COLOR is unset or
// empty (no-color.org); never is no colour (feature 0108 §5.3).
func colorText(mode string, out io.Writer) bool {
	if mode == "always" || mode == "never" {
		return mode == "always"
	}
	return os.Getenv("NO_COLOR") == "" && isCharDevice(out)
}

// isCharDevice reports whether out is a file open on a character device (a
// terminal), not a pipe, a regular file or a buffer.
func isCharDevice(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
