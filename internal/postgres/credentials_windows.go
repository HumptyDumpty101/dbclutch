package postgres

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
)

func makeCredentialRoot(root *os.Root) error {
	dir, err := privatefs.OpenDirectory(root.Name(), false)
	if err != nil {
		return err
	}
	if err := dir.MatchRoot(root); err != nil {
		return errors.Join(err, dir.Close())
	}
	staging, err := dir.OpenDirectory(credentialDir, true)
	if err == nil {
		err = staging.Close()
	}
	return errors.Join(err, dir.Close())
}

func credentialReparse(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func privateCredentialHandle(file *os.File, info os.FileInfo) (bool, error) {
	var err error
	if info.IsDir() {
		err = privatefs.ValidateDirectory(file)
	} else {
		err = privatefs.ValidateFile(file, 1, 1)
	}
	if errors.Is(err, privatefs.ErrUnsafe) {
		return false, nil
	}
	return err == nil, err
}
