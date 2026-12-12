//go:build darwin || linux

package backups

import "os"

func createTestDataRoot(path string) error {
	return os.Mkdir(path, privateDir)
}
