package vhome

import (
	"path/filepath"
	"testing"
)

func TestInstallLayout_0110(t *testing.T) {
	home := filepath.Join("h", ".vulture")
	cases := map[string]string{
		RuntimeDir(home): filepath.Join(home, "runtime"),
		PythonBin(home):  filepath.Join(home, "runtime", "python", "bin", "python3.12"),
		AgentsDir(home):  filepath.Join(home, "runtime", "agents"),
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestNoHomeIsNotAnInstall_0110(t *testing.T) {
	t.Setenv("VULTURE_HOME", "")
	t.Setenv("HOME", "")
	if Home() != "" || IsInstall() {
		t.Fatalf("Home() = %q, IsInstall() = %v without a home", Home(), IsInstall())
	}
}
