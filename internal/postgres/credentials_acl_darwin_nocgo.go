//go:build darwin && !cgo

package postgres

import "os"

func privateCredentialACL(_ *os.File) (bool, error) {
	// Mode checks alone cannot establish privacy on Darwin.
	return false, ErrCredentials
}
