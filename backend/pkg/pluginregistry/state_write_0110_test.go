package pluginregistry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveStateFailures_0110(t *testing.T) {
	if err := SaveState("", StateFile{}); err == nil {
		t.Fatal("an empty path must be refused")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(filepath.Join(file, "state.toml"), StateFile{}); err == nil || !strings.Contains(err.Error(), "mkdir state dir") {
		t.Fatalf("state dir under a file: %v", err)
	}
	busy := filepath.Join(dir, "busy")
	if err := os.MkdirAll(filepath.Join(busy, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(busy, StateFile{}); err == nil || !strings.Contains(err.Error(), "write state") {
		t.Fatalf("state path is a non-empty directory: %v", err)
	}
}
