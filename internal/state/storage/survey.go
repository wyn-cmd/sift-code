// Package storage measures what the runtime keeps on disk: how much each
// declared root holds, and what the volume under it has left. It reads the root
// table rather than a list of its own, so a root declared in internal/contract/config is
// accounted for here without this package being told about it.
package storage

import (
	"os"
)

// Volume is the free/total pair for the filesystem under a path, plus the
// mount point (a drive on Windows) so a reader recognises which disk it is.
type Volume struct {
	Path  string
	Free  int64
	Total int64
}

func isDirAt(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
