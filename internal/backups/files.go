package backups

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

const (
	archivesDir = "archives"
	lockName    = ".backup-owner"
	privateDir  = 0700
	privateFile = 0600
)

var errUnsafeFile = errors.New("unsafe archive storage entry")

func openDataRoot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) {
		return nil, errUnsafeFile
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !private(info, true) {
		return nil, errUnsafeFile
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if err := checkRoot(root, info); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

func checkRoot(root *os.Root, expected os.FileInfo) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	info, statErr := file.Stat()
	if statErr != nil {
		return errors.Join(statErr, file.Close())
	}
	if !private(info, true) || !os.SameFile(info, expected) {
		return errors.Join(errUnsafeFile, file.Close())
	}
	return errors.Join(checkLocal(file), file.Close())
}

func openPrivateDir(root *os.Root, name string, create bool) (*os.Root, error) {
	if create {
		if err := root.Mkdir(name, privateDir); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !private(info, true) {
		return nil, errUnsafeFile
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if err := checkRoot(dir, info); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}

func private(info os.FileInfo, directory bool) bool {
	validType := info.Mode().IsRegular()
	if directory {
		validType = info.IsDir()
	}
	// Windows permission bits do not represent inherited per-user ACLs.
	return validType && !isReparse(info) && (runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}

func openPrivateFile(root *os.Root, name string) (*os.File, error) {
	expected, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !private(expected, false) {
		return nil, errUnsafeFile
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if !os.SameFile(expected, actual) || !private(actual, false) {
		return nil, errors.Join(errUnsafeFile, file.Close())
	}
	return file, nil
}

func takeOwnership(root *os.Root) (*os.File, error) {
	lock, err := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR, privateFile)
	if errors.Is(err, os.ErrExist) {
		return openOwner(root)
	}
	if err != nil {
		return nil, err
	}
	return lockOwner(lock, nil)
}

func openOwner(root *os.Root) (*os.File, error) {
	info, err := root.Lstat(lockName)
	if err != nil {
		return nil, err
	}
	if !private(info, false) {
		return nil, errUnsafeFile
	}
	lock, err := root.OpenFile(lockName, os.O_RDWR, privateFile)
	if err != nil {
		return nil, err
	}
	return lockOwner(lock, info)
}

func lockOwner(lock *os.File, expected os.FileInfo) (*os.File, error) {
	info, err := lock.Stat()
	if err == nil && (!private(info, false) || (expected != nil && !os.SameFile(expected, info))) {
		err = errUnsafeFile
	}
	if err == nil {
		err = lockFile(lock)
	}
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	// Unlinking a live lock would let another process lock a different inode.
	return lock, nil
}
