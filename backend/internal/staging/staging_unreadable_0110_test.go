package staging

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Feature 0110: one folder or file the server cannot read failed the whole
// staging (and with it the plugin scan), as it failed source ingest. What the
// scanner cannot read it skips; staging now does the same. An unreadable root
// still fails, and so does any error other than permission.

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
}

func writeFile0110(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func lock0110(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
}

func TestStage_SkipsWhatItCannotRead(t *testing.T) {
	skipIfRoot(t)
	src := t.TempDir()
	writeFile0110(t, filepath.Join(src, "app", "main.go"))
	writeFile0110(t, filepath.Join(src, "backup", "archive", "wal"))
	writeFile0110(t, filepath.Join(src, "app", "secret.pem"))
	lock0110(t, filepath.Join(src, "backup", "archive"))
	lock0110(t, filepath.Join(src, "app", "secret.pem"))

	staged, err := Stage(context.Background(), src, t.TempDir(), "a-0110")
	if err != nil {
		t.Fatalf("an unreadable folder or file must not fail staging: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staged, "app", "main.go")); err != nil {
		t.Errorf("readable file not staged: %v", err)
	}
	for _, rel := range []string{"app/secret.pem", "backup/archive/wal"} {
		if _, err := os.Lstat(filepath.Join(staged, rel)); err == nil {
			t.Errorf("%s: an unreadable entry must not be staged", rel)
		}
	}
}

func TestStage_FailsOnAnUnreadableRoot(t *testing.T) {
	skipIfRoot(t)
	src := t.TempDir()
	writeFile0110(t, filepath.Join(src, "main.go"))
	lock0110(t, src)
	if _, err := Stage(context.Background(), src, t.TempDir(), "a-root"); err == nil {
		t.Error("an unreadable root must still fail")
	}
}
