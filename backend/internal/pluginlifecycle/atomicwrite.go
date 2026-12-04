package pluginlifecycle

import (
	"os"

	"github.com/vulture/backend/pkg/fileutil"
)

// writeFileAtomic writes data to path through fileutil.WriteFileAtomic: a
// temp file in the same directory, mode set before the write (whatever the
// umask), fsync, then rename. marker.go and install.go both go through it.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return fileutil.WriteFileAtomic(path, data, mode)
}
