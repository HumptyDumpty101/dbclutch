//go:build !windows

package postgres

import (
	"os"
	"testing"
)

func openTestCredentialRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}
