package fileutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to a temp file in path's directory and renames
// it over path, so a reader sees the old file or the new one, never a part.
// perm is set on the temp file before any byte is written (whatever the
// umask), the data is fsynced before the rename, and the temp file never
// outlives a failure.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	err = fillTemp(tmp, data, perm)
	if err == nil {
		err = renameTemp(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// fillTemp writes and syncs f, then closes it; a close error is kept even
// when the write succeeded.
func fillTemp(f *os.File, data []byte, perm os.FileMode) error {
	err := writeSynced(f, data, perm)
	return errors.Join(err, f.Close())
}

func writeSynced(f *os.File, data []byte, perm os.FileMode) error {
	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync temp: %w", err)
	}
	return nil
}

func renameTemp(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
