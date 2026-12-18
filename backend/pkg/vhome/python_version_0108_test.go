package vhome

// Feature 0108 final review (dry-12): the bundled interpreter's name is built
// from PythonVersion, the one Go spelling of the version.

import (
	"path/filepath"
	"testing"
)

func TestPythonBinUsesPythonVersion_0108(t *testing.T) {
	if PythonVersion != "3.14" {
		t.Fatalf("PythonVersion = %q, want 3.14", PythonVersion)
	}
	if got := filepath.Base(PythonBin("/h")); got != "python"+PythonVersion {
		t.Fatalf("PythonBin base = %q, want python%s", got, PythonVersion)
	}
}
