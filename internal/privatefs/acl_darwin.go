//go:build cgo

package privatefs

/*
#include <fcntl.h>
#include <sys/stat.h>

static int acl_present(int fd) {
	filesec_t security = filesec_init();
	if (security == NULL) {
		return -1;
	}
	struct stat metadata;
	int present;
	int result = fstatx_np(fd, &metadata, security);
	if (result == 0) {
		result = filesec_query_property(security, FILESEC_ACL, &present);
	}
	filesec_free(security);
	return result == 0 ? present : -1;
}
*/
import "C"

import "os"

// HasPrivateACL reports whether ACL entries leave the mode-based privacy check valid.
func HasPrivateACL(file *os.File) (bool, error) {
	handle, err := file.SyscallConn()
	if err != nil {
		return false, err
	}
	var present C.int
	if err := handle.Control(func(fd uintptr) {
		present = C.acl_present(C.int(fd))
	}); err != nil {
		return false, err
	}
	if present < 0 {
		return false, ErrACL
	}
	// Darwin ACL entries can grant or inherit access independently of POSIX mode.
	return present == 0, nil
}
