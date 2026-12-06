package fileutil

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Feature 0110: one folder the server cannot read failed the whole source
// ("count files: open …: permission denied"). A folder below the root that
// cannot be read is skipped; the root itself and a cancelled walk still fail.

func lockedTree(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir := t.TempDir()
	touch0110(t, filepath.Join(dir, "a.go"))
	locked := filepath.Join(dir, "backup", "archive")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	touch0110(t, filepath.Join(locked, "wal"))
	touch0110(t, filepath.Join(dir, "backup", "readme"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	return dir
}

func touch0110(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCountFilesSkipsAnUnreadableFolder(t *testing.T) {
	dir := lockedTree(t)
	count, err := CountFiles(dir)
	if err != nil {
		t.Fatalf("an unreadable folder below the root must not fail the count: %v", err)
	}
	if count != 2 {
		t.Errorf("want 2 (a.go, backup/readme), got %d", count)
	}
}

func TestCountFilesFailsOnAnUnreadableRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir := t.TempDir()
	touch0110(t, filepath.Join(dir, "a.go"))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if _, err := CountFiles(dir); err == nil {
		t.Error("an unreadable root must still fail")
	}
}

func TestCountFilesStillStopsWhenCancelled(t *testing.T) {
	dir := lockedTree(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CountFilesCtx(ctx, dir); err == nil {
		t.Error("a cancelled walk must fail")
	}
}
