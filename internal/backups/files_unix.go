//go:build darwin || linux

package backups

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"golang.org/x/sys/unix"
)

type storageDir = os.Root

func openCredentials(root *storageDir) (*postgres.CredentialStore, error) {
	return postgres.OpenCredentialStore(root)
}

func createPartial(dir *storageDir, name string) (*os.File, error) {
	return dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, privateFile)
}

func openPartial(dir *storageDir, name string) (*os.File, error) {
	return openPrivateFile(dir, name)
}

func publishPartial(ctx context.Context, dir *storageDir, _ *os.File, entry profiles.ArchiveRecovery) error {
	entry.SizeBytes = 0
	_, matches, err := inspectFile(ctx, dir, entry.PartialName, entry.PartialKey, entry)
	if err != nil || !matches {
		return errors.Join(errUnsafeFile, err)
	}
	return dir.Link(entry.PartialName, entry.Basename)
}

func removePartial(_ *os.File, dir *storageDir, name string) error {
	return dir.Remove(name)
}

func expectedPublishedKey(_ profiles.ArchiveRecovery) string { return "" }

func removeLegacyPartial(_ context.Context, _ *storageDir, _ profiles.ArchiveRecovery) (bool, error) {
	return false, nil
}

func isReparse(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }

func lockFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func syncDir(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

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
