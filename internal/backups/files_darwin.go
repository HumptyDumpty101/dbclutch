package backups

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func checkLocal(file *os.File) error {
	var info unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &info); err != nil {
		return err
	}
	if info.Flags&unix.MNT_LOCAL == 0 {
		return errUnsafeFile
	}
	return nil
}

func fileKey(file *os.File) (string, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return "", err
	}
	if stat.Btim.Sec == 0 {
		return "", errUnsafeFile
	}
	return fmt.Sprintf("%x:%x:%x:%x", stat.Dev, stat.Ino, stat.Btim.Sec, stat.Btim.Nsec), nil
}
