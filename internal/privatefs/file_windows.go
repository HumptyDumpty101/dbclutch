package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FileOptions controls a guarded open of a direct child. Create is exclusive.
// A zero Access requests GENERIC_READ. A zero Share denies all sharing of data
// and deletion. By default the file must have exactly one link.
type FileOptions struct {
	Access, Share         uint32
	Create, DeleteOnClose bool
	MinLinks, MaxLinks    uint32
}

// OpenFile opens a single non-reparse, current-user private regular file.
// DeleteOnClose is reserved for exclusively created files such as replay spools.
func (dir *Directory) OpenFile(name string, options FileOptions) (*os.File, error) {
	if err := dir.checkCurrent(); err != nil {
		return nil, err
	}
	access := options.Access | metadataAccess
	if options.Access == 0 {
		access |= windows.GENERIC_READ
	}
	disposition := uint32(windows.FILE_OPEN)
	var sd *windows.SECURITY_DESCRIPTOR
	if options.Create {
		var err error
		sd, err = privateDescriptor(dir.user, false)
		if err != nil {
			return nil, err
		}
		disposition = windows.FILE_CREATE
	}
	flags := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if options.DeleteOnClose {
		if !options.Create || options.Share != 0 {
			return nil, ErrUnsafe
		}
		access |= windows.DELETE
		flags |= windows.FILE_DELETE_ON_CLOSE
	}
	handle, err := openRelative(dir.handle(), name, sd, access, options.Share, disposition, flags)
	if err != nil {
		return nil, err
	}
	info, err := metadata(handle, false, options.MinLinks, options.MaxLinks)
	if err == nil && info.VolumeSerialNumber != dir.chain[0].identity.Volume {
		err = ErrUnsafe
	}
	if err == nil {
		err = checkPrivateACL(handle, dir.user, false, options.Create)
	}
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), filepath.Join(dir.path, name)), nil
}

func metadata(handle windows.Handle, directory bool, minLinks, maxLinks uint32) (windows.ByHandleFileInformation, error) {
	typ, err := windows.GetFileType(handle)
	if err != nil {
		return windows.ByHandleFileInformation{}, err
	}
	if typ != windows.FILE_TYPE_DISK {
		return windows.ByHandleFileInformation{}, ErrUnsafe
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return info, err
	}
	if (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return info, ErrUnsafe
	}
	if !directory {
		if minLinks == 0 {
			minLinks = 1
		}
		if maxLinks == 0 {
			maxLinks = minLinks
		}
		if info.NumberOfLinks < minLinks || info.NumberOfLinks > maxLinks {
			return info, ErrUnsafe
		}
	}
	return info, nil
}

func onFileHandle(file *os.File, f func(windows.Handle) error) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var operation error
	if err := conn.Control(func(fd uintptr) { operation = f(windows.Handle(fd)) }); err != nil {
		return err
	}
	return operation
}

// FileIdentity returns the identity of an already-held file instance.
func FileIdentity(file *os.File) (result Identity, err error) {
	err = onFileHandle(file, func(handle windows.Handle) error {
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
			return err
		}
		result = identity(info)
		return nil
	})
	return result, err
}

// ValidateFile rechecks type, privacy, links and fixed NTFS storage on a held file.
func ValidateFile(file *os.File, minLinks, maxLinks uint32) error {
	return validateHeldFile(file, false, minLinks, maxLinks)
}

// ValidateDirectory checks a held directory, including its inheritable private ACL.
func ValidateDirectory(file *os.File) error {
	return validateHeldFile(file, true, 0, 0)
}

func validateHeldFile(file *os.File, directory bool, minLinks, maxLinks uint32) error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	return onFileHandle(file, func(handle windows.Handle) error {
		if _, err := metadata(handle, directory, minLinks, maxLinks); err != nil {
			return err
		}
		if _, err := fixedNTFS(handle); err != nil {
			return err
		}
		return checkPrivateACL(handle, user, directory, false)
	})
}

// DiskAvailable returns the bytes available to the current user on the held directory's volume.
func (dir *Directory) DiskAvailable() (uint64, error) {
	if err := dir.checkCurrent(); err != nil {
		return 0, err
	}
	volume, err := windows.UTF16PtrFromString(dir.volume)
	if err != nil {
		return 0, err
	}
	var available uint64
	err = windows.GetDiskFreeSpaceEx(volume, &available, nil, nil)
	return available, err
}

// Sync flushes the directory using a write handle to the same held instance.
func (dir *Directory) Sync() error {
	if err := dir.checkCurrent(); err != nil {
		return err
	}
	parent := dir.chain[len(dir.chain)-2].handle
	handle, err := openRelative(parent, filepath.Base(dir.path), nil, directoryAccess|windows.GENERIC_WRITE,
		directoryShare, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	info, err := metadata(handle, true, 0, 0)
	if err == nil && identity(info) != dir.chain[len(dir.chain)-1].identity {
		err = ErrUnsafe
	}
	if err == nil {
		err = windows.FlushFileBuffers(handle)
	}
	return errors.Join(err, windows.CloseHandle(handle))
}

func (dir *Directory) checkFileLocation(handle windows.Handle, maxLinks uint32) error {
	if err := dir.checkCurrent(); err != nil {
		return err
	}
	if _, err := metadata(handle, false, 1, maxLinks); err != nil {
		return err
	}
	if err := checkPrivateACL(handle, dir.user, false, false); err != nil {
		return err
	}
	path, err := fixedNTFS(handle)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Dir(path), dir.volumePath) {
		return ErrUnsafe
	}
	return nil
}

// Rename renames the supplied direct child in the same held directory. File
// must have been opened with DELETE access. The target must be absent.
func (dir *Directory) Rename(file *os.File, newBasename string, replace bool) error {
	if replace || !validBasename(newBasename) {
		return ErrUnsafe
	}
	name, err := windows.UTF16FromString(newBasename)
	if err != nil {
		return err
	}
	return onFileHandle(file, func(handle windows.Handle) error {
		if err := dir.checkFileLocation(handle, 1); err != nil {
			return err
		}
		type renameInformation struct {
			replaceIfExists uint32
			rootDirectory   windows.Handle
			fileNameLength  uint32
			fileName        [1]uint16
		}
		// A single-component name and NULL RootDirectory address the file's
		// held parent without looking it up from a drive letter or pathname.
		length := len(name) - 1
		size := max(int(unsafe.Sizeof(renameInformation{})), int(unsafe.Offsetof(renameInformation{}.fileName))+2*length)
		buffer := make([]byte, size)
		request := (*renameInformation)(unsafe.Pointer(&buffer[0]))
		request.fileNameLength = uint32(length * 2)
		copy(unsafe.Slice(&request.fileName[0], length), name[:length])
		return nativeError(windows.NtSetInformationFile(handle, &windows.IO_STATUS_BLOCK{}, &buffer[0], uint32(len(buffer)), windows.FileRenameInformation))
	})
}

// Remove marks the supplied direct child link for deletion on close. File
// must have been opened with DELETE access. Recovery permits the expected two
// links of a staged/final pair and independently checks both before removing one.
func (dir *Directory) Remove(file *os.File) error {
	return onFileHandle(file, func(handle windows.Handle) error {
		if err := dir.checkFileLocation(handle, 2); err != nil {
			return err
		}
		deleteFile := byte(1)
		return nativeError(windows.NtSetInformationFile(handle, &windows.IO_STATUS_BLOCK{}, &deleteFile, 1, windows.FileDispositionInformation))
	})
}
