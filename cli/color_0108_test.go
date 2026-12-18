package main

// Feature 0108 S8 (design §5.3, P12): colorText decides whether the text on
// stdout is coloured. --color always colours, never does not; auto colours
// when stdout is a character device and NO_COLOR is unset or empty
// (no-color.org, an outside convention, not a VULTURE_* flag). A pipe and a
// writer that is not a file are never coloured under auto. The default
// (no --color) is auto.

import (
	"bytes"
	"os"
	"testing"
)

// devNull0108 opens /dev/null, a character device, for writing.
func devNull0108(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// pipe0108 is the write end of a new pipe.
func pipe0108(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	return w
}

func TestColorAutoFollowsTheDevice_0108(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if !colorText("auto", devNull0108(t)) {
		t.Error("auto on a character device: want colour")
	}
	if !colorText("", devNull0108(t)) {
		t.Error("no --color (auto) on a character device: want colour")
	}
	if colorText("auto", pipe0108(t)) {
		t.Error("auto on a pipe: want no colour")
	}
	if colorText("auto", &bytes.Buffer{}) {
		t.Error("auto on a writer that is not a file: want no colour")
	}
}

func TestColorAutoHonoursNoColor_0108(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if colorText("auto", devNull0108(t)) {
		t.Error("auto with NO_COLOR=1: want no colour")
	}
	t.Setenv("NO_COLOR", "")
	if !colorText("auto", devNull0108(t)) {
		t.Error("auto with NO_COLOR empty: want colour")
	}
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		t.Fatal(err)
	}
	if !colorText("auto", devNull0108(t)) {
		t.Error("auto with NO_COLOR unset: want colour")
	}
}

func TestColorAlwaysAndNever_0108(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if !colorText("always", pipe0108(t)) || !colorText("always", &bytes.Buffer{}) {
		t.Error("always: want colour on any writer, NO_COLOR set or not")
	}
	t.Setenv("NO_COLOR", "")
	if colorText("never", devNull0108(t)) {
		t.Error("never on a character device: want no colour")
	}
}
