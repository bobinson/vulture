package fileutil

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/vulture/backend/pkg/scanignore"
)

// CountFiles walks root and returns the total count of regular files,
// skipping the version-control stores and the folders of the scanner's
// default ignore file (pkg/scanignore). Uses a background context.
func CountFiles(root string) (int, error) {
	return CountFilesCtx(context.Background(), root)
}

// CountFilesCtx is the context-aware variant of CountFiles. The walk
// honours ctx cancellation: if the caller cancels (e.g. HTTP client
// disconnects, request deadline exceeded), the walk aborts with the
// context error rather than running to completion. Important for
// large-monorepo cases where the walk would otherwise pin a request
// goroutine for seconds.
func CountFilesCtx(ctx context.Context, root string) (int, error) {
	c := counter{ctx: ctx, root: root}
	err := filepath.WalkDir(root, c.visit)
	return c.count, err
}

// counter holds one count's state; visit is its WalkDir callback.
type counter struct {
	ctx   context.Context
	root  string
	count int
}

// visit counts one entry. A folder below the root that cannot be read is
// skipped, as the scanner skips it (feature 0110: one unreadable backup folder
// failed the whole source); an error on the root itself still fails the walk.
// The context is checked at every entry: one non-blocking select per file.
func (c *counter) visit(path string, d os.DirEntry, err error) error {
	if err != nil {
		return c.walkError(path, err)
	}
	if cerr := c.ctx.Err(); cerr != nil {
		return cerr
	}
	return c.entry(d)
}

func (c *counter) walkError(path string, err error) error {
	if path != c.root && errors.Is(err, fs.ErrPermission) {
		return filepath.SkipDir
	}
	return err
}

func (c *counter) entry(d os.DirEntry) error {
	if !d.IsDir() {
		c.count++
		return nil
	}
	if skipped(d.Name()) {
		return filepath.SkipDir
	}
	return nil
}

// skipped reports whether a directory called name is left out of the count:
// a version-control store, or a folder of the default ignore file.
func skipped(name string) bool {
	return scanignore.VCS(name) || scanignore.Default(name)
}
