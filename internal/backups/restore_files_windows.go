package backups

import "os"

func openRestoreArchive(_ *os.Root, _, _ string) (*os.File, error) {
	return nil, errRestoreSnapshotUnsupported
}
