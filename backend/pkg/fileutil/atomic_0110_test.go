package fileutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomicWritesWithPerm_0110(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "new" {
		t.Fatalf("content = %q, %v", b, err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("perm = %v, want 0640", st.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
}

func TestWriteFileAtomicFailures_0110(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFileAtomic(filepath.Join(dir, "absent", "f"), nil, 0o644); err == nil ||
		!strings.Contains(err.Error(), "create temp") {
		t.Fatalf("missing dir: %v", err)
	}
	busy := filepath.Join(dir, "busy")
	if err := os.MkdirAll(filepath.Join(busy, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(busy, []byte("x"), 0o644); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("rename over a non-empty dir: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
}

func TestWriteSyncedFailures_0110(t *testing.T) {
	closed, err := os.CreateTemp(t.TempDir(), "c")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	if err := fillTemp(closed, []byte("x"), 0o644); err == nil || !strings.Contains(err.Error(), "chmod temp") {
		t.Fatalf("closed file: %v", err)
	}
	readOnly, err := os.Open(closed.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	if err := writeSynced(readOnly, []byte("x"), 0o644); err == nil || !strings.Contains(err.Error(), "write temp") {
		t.Fatalf("read-only file: %v", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if err := writeSynced(w, []byte("x"), 0o600); err == nil || !strings.Contains(err.Error(), "fsync temp") {
		t.Fatalf("pipe: %v", err)
	}
}
