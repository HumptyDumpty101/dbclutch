//go:build !darwin && !windows

package privatefs

import "os"

// HasPrivateACL relies on the caller's POSIX mode check on other supported Unix targets.
func HasPrivateACL(_ *os.File) (bool, error) {
	return true, nil
}
