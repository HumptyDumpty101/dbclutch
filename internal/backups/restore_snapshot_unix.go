//go:build darwin || linux

package backups

import (
	"errors"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

func openRestoreSpool(root *os.Root, requiredBytes int64) (*os.File, error) {
	dir, err := openPrivateDir(root, restoreSpoolDir, true)
	if err != nil {
		return nil, err
	}
	spool, openErr := createRestoreSpool(dir, requiredBytes, checkRestoreSpace)
	if err := errors.Join(openErr, dir.Close()); err != nil {
		if spool != nil {
			err = errors.Join(err, spool.Close())
		}
		return nil, err
	}
	return spool, nil
}

func createRestoreSpool(dir *os.Root, requiredBytes int64, checkSpace func(*os.File, int64) error) (_ *os.File, result error) {
	dirHandle, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(checkSpoolHandle(dirHandle, true), dirHandle.Close()); err != nil {
		return nil, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	name := id.String()
	spool, err := dir.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, privateFile)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			result = errors.Join(result, spool.Close())
		}
	}()
	opened, err := spool.Stat()
	if err != nil {
		return nil, err
	}
	named, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(opened, named) || !named.Mode().IsRegular() {
		return nil, errUnsafeFile
	}
	// Unlink before storing any bytes so exits and cancellation leave no archive copy.
	if err := dir.Remove(name); err != nil {
		return nil, err
	}
	if err := checkSpoolHandle(spool, false); err != nil {
		return nil, err
	}
	if err := checkSpace(spool, requiredBytes); err != nil {
		return nil, err
	}
	keep = true
	return spool, nil
}

func checkSpoolHandle(file *os.File, directory bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := os.FileMode(privateFile)
	if directory {
		mode = privateDir
	}
	if !ok || stat.Uid != uint32(os.Geteuid()) || !private(info, directory) ||
		info.Mode().Perm() != mode || (!directory && (info.Size() != 0 || stat.Nlink != 0)) {
		return errUnsafeFile
	}
	isPrivate, err := privatefs.HasPrivateACL(file)
	if err != nil || !isPrivate {
		return errors.Join(errUnsafeFile, err)
	}
	return nil
}

func checkRestoreSpace(file *os.File, requiredBytes int64) error {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Bsize <= 0 {
		return errUnsafeFile
	}
	// Round up without overflowing and use only blocks available to the app user.
	requiredBlocks := 1 + (uint64(requiredBytes)-1)/uint64(stat.Bsize)
	if stat.Bavail < requiredBlocks {
		return restoreSpaceError(requiredBytes)
	}
	return nil
}

func isRestoreDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}
