package backups

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"golang.org/x/sys/windows"
)

type storageDir = privatefs.Directory

func openDataRoot(path string) (*storageDir, error) {
	dir, err := privatefs.OpenDirectory(path, false)
	return dir, storageError(err)
}

func openPrivateDir(root *storageDir, name string, create bool) (*storageDir, error) {
	dir, err := root.OpenDirectory(name, create)
	return dir, storageError(err)
}

func openPrivateFile(root *storageDir, name string) (*os.File, error) {
	file, err := root.OpenFile(name, privatefs.FileOptions{
		Access: windows.GENERIC_READ,
		Share:  windows.FILE_SHARE_READ,
	})
	return file, storageError(err)
}

func openCredentials(root *storageDir) (*postgres.CredentialStore, error) {
	adapter, err := root.OpenRoot()
	if err != nil {
		return nil, err
	}
	credentials, err := postgres.OpenCredentialStore(adapter)
	if err = errors.Join(err, adapter.Close()); err != nil {
		if credentials != nil {
			err = errors.Join(err, credentials.Close())
		}
		return nil, err
	}
	return credentials, nil
}

func takeOwnership(root *storageDir) (*os.File, error) {
	options := privatefs.FileOptions{Access: windows.GENERIC_READ | windows.GENERIC_WRITE, Create: true}
	lock, err := root.OpenFile(lockName, options)
	if errors.Is(err, os.ErrExist) {
		options.Create = false
		lock, err = root.OpenFile(lockName, options)
	}
	// This exclusive, non-inheritable NTFS handle also prevents renaming or
	// removing the owner file while the manager owns the archive catalog.
	return lock, storageError(err)
}

func createPartial(dir *storageDir, name string) (*os.File, error) {
	return partialHandle(dir, name, true)
}

func openPartial(dir *storageDir, name string) (*os.File, error) {
	return partialHandle(dir, name, false)
}

func partialHandle(dir *storageDir, name string, create bool) (*os.File, error) {
	access := uint32(windows.GENERIC_READ | windows.DELETE)
	if create {
		access |= windows.GENERIC_WRITE
	}
	file, err := dir.OpenFile(name, privatefs.FileOptions{Access: access, Create: create})
	return file, storageError(err)
}

func publishPartial(_ context.Context, dir *storageDir, file *os.File, entry profiles.ArchiveRecovery) error {
	if err := privatefs.ValidateFile(file, 1, 1); err != nil {
		return storageError(err)
	}
	// A same-directory rename changes the name on this handle atomically and
	// keeps the published file single-linked. An existing name is preserved.
	return storageError(dir.Rename(file, entry.Basename, false))
}

func removePartial(file *os.File, dir *storageDir, _ string) error {
	return storageError(dir.Remove(file))
}

func expectedPublishedKey(entry profiles.ArchiveRecovery) string {
	// A rename retains identity. Reject a distinct file at the final name
	// even if a separate copy happens to have the expected contents.
	return entry.PartialKey
}

func removeLegacyPartial(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery) (_ bool, result error) {
	if entry.PartialKey == "" || entry.SizeBytes <= 0 {
		return false, nil
	}
	final, err := openLegacyLink(dir, entry.Basename, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE)
	if err != nil || final == nil {
		return false, err
	}
	defer func() { result = errors.Join(result, final.Close()) }()
	partial, err := openLegacyLink(dir, entry.PartialName, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ)
	if err != nil || partial == nil {
		return false, err
	}
	defer func() { result = errors.Join(result, partial.Close()) }()
	finalID, err := privatefs.FileIdentity(final)
	if err != nil {
		return false, err
	}
	partialID, err := privatefs.FileIdentity(partial)
	if err != nil || finalID != partialID {
		return false, err
	}
	// An older publication may have linked the two managed names. The two
	// handles, recorded identity and full digest must describe the same file
	// before removing the partial name. Only these two links are permitted.
	matches, err := fileMatches(ctx, final, entry.PartialKey, entry)
	if err != nil || !matches {
		return false, err
	}
	if err := removePartial(partial, dir, entry.PartialName); err != nil {
		return false, err
	}
	return true, nil
}

func openLegacyLink(dir *storageDir, name string, access, share uint32) (*os.File, error) {
	file, err := dir.OpenFile(name, privatefs.FileOptions{Access: access, Share: share, MinLinks: 2, MaxLinks: 2})
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, privatefs.ErrUnsafe) {
		return nil, nil
	}
	return file, err
}

func storageError(err error) error {
	if errors.Is(err, privatefs.ErrUnsafe) {
		return errors.Join(errUnsafeFile, err)
	}
	return err
}

func isReparse(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func checkLocal(file *os.File) error {
	// OpenFile already confined this handle to the checked fixed NTFS volume.
	return storageError(privatefs.ValidateFile(file, 1, 1))
}

func fileKey(file *os.File) (string, error) {
	id, err := privatefs.FileIdentity(file)
	if err != nil {
		return "", err
	}
	// Preserve the existing serialized Windows journal key.
	return fmt.Sprintf("%x:%x:%x:%x:%x", id.Volume, id.Index>>32, uint32(id.Index), id.Created>>32, uint32(id.Created)), nil
}

func syncDir(dir *storageDir) error {
	return dir.Sync()
}
