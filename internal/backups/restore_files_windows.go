package backups

import (
	"errors"
	"os"
)

func openRestoreArchive(root *storageDir, profileID, basename string) (*os.File, error) {
	dir, err := openPrivateDir(root, profileID, false)
	if err != nil {
		return nil, err
	}
	source, err := openPrivateFile(dir, basename)
	if err = errors.Join(err, dir.Close()); err != nil {
		if source != nil {
			err = errors.Join(err, source.Close())
		}
		return nil, err
	}
	return source, nil
}
