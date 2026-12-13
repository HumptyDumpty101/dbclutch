package profiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"golang.org/x/sys/windows"
)

const catalogOwnerName = ".catalog-owner"

// Keep SQLite's temporary tables, sorters and statement journals out of the
// Windows process temp directory. Main database rollback and WAL stay on disk.
const catalogTempPragma = "&_pragma=temp_store(MEMORY)"

func prepareCatalog(path string) (string, func() error, error) {
	name := filepath.Base(path)
	if strings.EqualFold(name, catalogOwnerName) {
		return "", nil, errors.New("invalid catalog filename")
	}
	dir, err := privatefs.OpenDirectory(filepath.Dir(path), true)
	if err != nil {
		return "", nil, fmt.Errorf("validate catalog directory: %w", err)
	}

	// SQLite opens files by name. Keep this directory and the exclusive app
	// lock held through all connection opens, migrations, and final shutdown.
	owner, err := openOrCreateCatalogFile(dir, catalogOwnerName, privatefs.FileOptions{
		Access: windows.GENERIC_READ | windows.GENERIC_WRITE,
	})
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("take catalog ownership: %w", err), dir.Close())
	}
	if err := validateCatalogSidecars(dir, name); err != nil {
		return "", nil, errors.Join(err, owner.Close(), dir.Close())
	}
	// Data read access participates in Windows share checks. This pins the
	// database without interfering with SQLite's reads, writes, or byte locks.
	file, err := openOrCreateCatalogFile(dir, name, privatefs.FileOptions{
		Access: windows.GENERIC_READ,
		Share:  windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE,
	})
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("validate catalog file: %w", err), owner.Close(), dir.Close())
	}
	release := func() error { return errors.Join(file.Close(), owner.Close(), dir.Close()) }
	filename, err := dir.Filename(name)
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("resolve held catalog path: %w", err), release())
	}
	return filename, release, nil
}

func openOrCreateCatalogFile(dir *privatefs.Directory, name string, options privatefs.FileOptions) (*os.File, error) {
	file, err := dir.OpenFile(name, options)
	if !errors.Is(err, os.ErrNotExist) {
		return file, err
	}
	options.Create = true
	file, err = dir.OpenFile(name, options)
	if errors.Is(err, os.ErrExist) {
		options.Create = false
		return dir.OpenFile(name, options)
	}
	return file, err
}

func validateCatalogSidecars(dir *privatefs.Directory, name string) error {
	for _, suffix := range [...]string{"-journal", "-wal", "-shm"} {
		sidecar, err := dir.OpenFile(name+suffix, privatefs.FileOptions{
			Access: windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL,
			Share:  windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE,
		})
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("validate SQLite %s sidecar: %w", suffix, err)
		}
		// SQLite may remove recovery files as it opens. The protected,
		// inheritable directory DACL and owner lock secure their lifecycle.
		if err := sidecar.Close(); err != nil {
			return fmt.Errorf("close SQLite %s sidecar: %w", suffix, err)
		}
	}
	return nil
}
