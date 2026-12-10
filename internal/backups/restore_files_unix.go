//go:build darwin || linux

package backups

import (
	"errors"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"golang.org/x/sys/unix"
)

func openRestoreArchive(root *os.Root, profileID, basename string) (source *os.File, result error) {
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, parent.Close())
		if result != nil && source != nil {
			result = errors.Join(result, source.Close())
			source = nil
		}
	}()

	dir, err := openRestoreAt(parent, profileID, true)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	return openRestoreAt(dir, basename, false)
}

func openRestoreAt(parent *os.File, name string, directory bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	// os.Root follows in-root symlinks. Open the single validated component
	// relative to the held directory and avoid blocking on a swapped FIFO.
	fd, err := unix.Openat(int(parent.Fd()), name, flags, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.Join(errUnsafeFile, err)
		}
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	if err := checkRestoreArchiveHandle(file, directory); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

func checkRestoreArchiveHandle(file *os.File, directory bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !private(info, directory) {
		return errUnsafeFile
	}
	isPrivate, err := privatefs.HasPrivateACL(file)
	if err != nil || !isPrivate {
		return errors.Join(errUnsafeFile, err)
	}
	return checkLocal(file)
}
