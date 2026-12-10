//go:build darwin && !cgo

package privatefs

import "os"

// HasPrivateACL fails closed when the Darwin ACL inspection API is unavailable.
func HasPrivateACL(_ *os.File) (bool, error) {
	// Mode checks alone cannot establish privacy on Darwin.
	return false, ErrACL
}
