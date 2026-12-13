package backups

import (
	"errors"
	"os"
	"runtime"
)

const (
	archivesDir     = "archives"
	lockName        = ".backup-owner"
	restoreSpoolDir = ".restore-spool"
	privateDir      = 0700
	privateFile     = 0600
)

var errUnsafeFile = errors.New("unsafe archive storage entry")

func private(info os.FileInfo, directory bool) bool {
	validType := info.Mode().IsRegular()
	if directory {
		validType = info.IsDir()
	}
	// Windows permission bits do not represent inherited per-user ACLs.
	return validType && !isReparse(info) && (runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}
