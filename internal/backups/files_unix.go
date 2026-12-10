//go:build darwin || linux

package backups

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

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
