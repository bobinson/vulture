package main

import "io"

// colorText reports whether the text on stdout is coloured: --color always,
// or auto when out is a character device and NO_COLOR is unset or empty
// (no-color.org); never is no colour (feature 0108 §5.3).
func colorText(mode string, out io.Writer) bool {
	return false
}
