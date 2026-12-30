package main

// Feature 0108 final review (maintainability-1, dry-12, coverage-8): the fix
// texts name the one Python version the runtime takes (no "+": install.sh
// refuses a newer minor, and litellm needs Python < 3.15), built from
// vhome.PythonVersion.

import (
	"strings"
	"testing"

	"github.com/vulture/backend/internal/localdev"
	"github.com/vulture/backend/pkg/vhome"
)

func TestNoAgentsWarningNamesTheOnePythonVersion_0108(t *testing.T) {
	msg := noAgentsWarning()
	if !strings.Contains(msg, "Install Python "+vhome.PythonVersion+" and reinstall") || strings.Contains(msg, vhome.PythonVersion+"+") {
		t.Fatalf("warning = %q, want 'Install Python %s and reinstall' and no '+'", msg, vhome.PythonVersion)
	}
	if !strings.HasPrefix(msg, "WARNING: no audit agents are reachable") {
		t.Fatalf("warning = %q, want the same opening words", msg)
	}
}

func TestDoctorPythonFixNamesTheOnePythonVersion_0108(t *testing.T) {
	t.Setenv("VULTURE_HOME", t.TempDir())
	c := checkPython(localdev.ModeInstall)
	if !strings.Contains(c.fix, "install Python "+vhome.PythonVersion+" and") || strings.Contains(c.fix, vhome.PythonVersion+"+") {
		t.Fatalf("fix = %q, want 'install Python %s and' and no '+'", c.fix, vhome.PythonVersion)
	}
}
