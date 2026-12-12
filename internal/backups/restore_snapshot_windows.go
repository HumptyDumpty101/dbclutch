package backups

import (
	"errors"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

func openRestoreSpool(root *storageDir, requiredBytes int64) (spool *os.File, result error) {
	dir, err := openPrivateDir(root, restoreSpoolDir, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, dir.Close())
		if result != nil && spool != nil {
			result = errors.Join(result, spool.Close())
			spool = nil
		}
	}()

	available, err := dir.DiskAvailable()
	if err != nil {
		return nil, err
	}
	if available < uint64(requiredBytes) {
		return nil, restoreSpaceError(requiredBytes)
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	// The exclusive handle is the only reader and writer. Delete-on-close is
	// established before writing bytes and applies on both cancellation and exit.
	spool, err = dir.OpenFile(id.String(), privatefs.FileOptions{
		Access:        windows.GENERIC_READ | windows.GENERIC_WRITE | windows.DELETE,
		Create:        true,
		DeleteOnClose: true,
	})
	if err != nil {
		return nil, storageError(err)
	}
	return spool, nil
}

func isRestoreDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, windows.ERROR_DISK_FULL) ||
		errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}
