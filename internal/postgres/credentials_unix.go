//go:build !windows

package postgres

import (
	"errors"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
)

func makeCredentialRoot(root *os.Root) error {
	return root.Mkdir(credentialDir, 0o700)
}

func credentialReparse(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}

func privateCredentialHandle(file *os.File, info os.FileInfo) (bool, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 ||
		(!info.IsDir() && stat.Nlink != 1) {
		return false, nil
	}
	private, err := privatefs.HasPrivateACL(file)
	if errors.Is(err, privatefs.ErrACL) {
		return false, ErrCredentials
	}
	return private, err
}
