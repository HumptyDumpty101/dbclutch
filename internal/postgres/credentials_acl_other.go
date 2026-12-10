//go:build !darwin && !windows

package postgres

import "os"

func privateCredentialACL(_ *os.File) (bool, error) {
	return true, nil
}
