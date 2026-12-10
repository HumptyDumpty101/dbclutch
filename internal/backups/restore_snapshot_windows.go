package backups

import "os"

func openRestoreSpool(_ *os.Root, _ int64) (*os.File, error) {
	// A mode check cannot establish Windows ACL privacy or delete-on-close behavior.
	return nil, errRestoreSnapshotUnsupported
}
