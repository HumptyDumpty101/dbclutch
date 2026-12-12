//go:build !windows

package profiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const catalogTempPragma = ""

func prepareCatalog(path string) (string, func() error, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", nil, fmt.Errorf("create catalog directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", nil, errors.New("invalid catalog directory")
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", nil, errors.New("insecure catalog directory permissions")
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if createErr != nil && !errors.Is(createErr, os.ErrExist) {
			return "", nil, fmt.Errorf("create catalog file: %w", createErr)
		}
		if file != nil {
			if err := file.Close(); err != nil {
				return "", nil, fmt.Errorf("close new catalog file: %w", err)
			}
		}
		info, err = os.Lstat(path)
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, errors.New("invalid catalog file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", nil, errors.New("insecure catalog file permissions")
	}
	return path, func() error { return nil }, nil
}
