package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUnsafe reports that a filesystem entry failed the local private storage policy.
var ErrUnsafe = errors.New("unsafe Windows storage entry")

const (
	metadataAccess  = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	directoryAccess = metadataAccess | windows.FILE_TRAVERSE
	directoryShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	volumeNameGUID  = 1 // GetFinalPathNameByHandle's VOLUME_NAME_GUID flag.
)

// Identity identifies a held NTFS object, including its creation time to detect ID reuse.
type Identity struct {
	Volume  uint32
	Index   uint64
	Created uint64
}

func identity(info windows.ByHandleFileInformation) Identity {
	return Identity{
		Volume:  info.VolumeSerialNumber,
		Index:   uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
		Created: uint64(info.CreationTime.HighDateTime)<<32 | uint64(info.CreationTime.LowDateTime),
	}
}

type heldDirectory struct {
	handle             windows.Handle
	identity           Identity
	private, protected bool
}

// Directory holds a verified NTFS directory and its ancestors. The handles pin
// entry names against removal or rename and are never inherited by a child process.
// Close must run after the caller's operations using the directory have stopped.
type Directory struct {
	path, volume, volumePath string
	user                     *windows.SID
	chain                    []heldDirectory
}

// OpenDirectory opens an absolute drive path, requiring a protected current-user
// ACL on the final directory. If create is true it creates missing directories
// with protected ACLs and validates existing directories without changing them.
func OpenDirectory(path string, create bool) (_ *Directory, result error) {
	path = filepath.Clean(path)
	drive := filepath.VolumeName(path)
	if len(drive) != 2 || drive[1] != ':' || !filepath.IsAbs(path) || len(path) <= len(drive)+1 ||
		!strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", rune(drive[0])) {
		return nil, ErrUnsafe
	}
	components := strings.Split(path[len(drive)+1:], `\`)
	for _, name := range components {
		if !validBasename(name) {
			return nil, ErrUnsafe
		}
	}
	user, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	root, volume, err := openVolume(drive + `\`)
	if err != nil {
		return nil, err
	}
	dir := &Directory{path: path, volume: volume, user: user, chain: []heldDirectory{root}}
	defer func() {
		if result != nil {
			result = errors.Join(result, dir.Close())
		}
	}()
	if err := checkAncestorACL(root.handle, user); err != nil {
		return nil, err
	}
	for index, name := range components {
		managed := index == len(components)-1
		child, err := dir.openChild(name, create, managed, managed)
		if err != nil {
			return nil, err
		}
		dir.chain = append(dir.chain, child)
	}
	dir.volumePath, err = fixedNTFS(dir.handle())
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(dir.volumePath, dir.volume) {
		return nil, ErrUnsafe
	}
	return dir, nil
}

func openVolume(drive string) (_ heldDirectory, _ string, result error) {
	driveName, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return heldDirectory{}, "", err
	}
	if windows.GetDriveType(driveName) != windows.DRIVE_FIXED {
		return heldDirectory{}, "", ErrUnsafe
	}
	name, err := windows.UTF16PtrFromString(`\\?\` + drive)
	if err != nil {
		return heldDirectory{}, "", err
	}
	handle, err := windows.CreateFile(name, directoryAccess, directoryShare, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return heldDirectory{}, "", err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, windows.CloseHandle(handle))
		}
	}()
	info, err := metadata(handle, true, 0, 0)
	if err != nil {
		return heldDirectory{}, "", err
	}
	volume, err := fixedNTFS(handle)
	if err != nil {
		return heldDirectory{}, "", err
	}
	if len(volume) != volumeRootLen {
		// A drive-letter alias to a subdirectory isn't a volume root.
		return heldDirectory{}, "", ErrUnsafe
	}
	return heldDirectory{handle: handle, identity: identity(info)}, volume, nil
}

const volumeRootLen = len(`\\?\Volume{00000000-0000-0000-0000-000000000000}\`)

func fixedNTFS(handle windows.Handle) (string, error) {
	var name [16]uint16
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, &name[0], uint32(len(name))); err != nil {
		return "", err
	}
	if windows.UTF16ToString(name[:]) != "NTFS" || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return "", ErrUnsafe
	}
	buffer := make([]uint16, windows.MAX_PATH+1)
	length, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), volumeNameGUID)
	if err != nil {
		return "", err
	}
	if length >= uint32(len(buffer)) {
		if length > windows.MAX_LONG_PATH {
			return "", ErrUnsafe
		}
		buffer = make([]uint16, length)
		length, err = windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), volumeNameGUID)
		if err != nil {
			return "", err
		}
		if length >= uint32(len(buffer)) {
			return "", ErrUnsafe
		}
	}
	path := windows.UTF16ToString(buffer[:length])
	if len(path) < volumeRootLen || !strings.HasPrefix(path, `\\?\Volume{`) || path[volumeRootLen-1] != '\\' {
		return "", ErrUnsafe
	}
	if _, err := windows.GUIDFromString(path[len(`\\?\Volume`) : volumeRootLen-1]); err != nil {
		return "", ErrUnsafe
	}
	root, err := windows.UTF16PtrFromString(path[:volumeRootLen])
	if err != nil {
		return "", err
	}
	if windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", ErrUnsafe
	}
	return path, nil
}

func (dir *Directory) handle() windows.Handle {
	return dir.chain[len(dir.chain)-1].handle
}

// Name returns the absolute DOS name used to open the directory.
func (dir *Directory) Name() string { return dir.path }

// Close releases the directory and the ancestors it pins.
func (dir *Directory) Close() error {
	var err error
	for index := len(dir.chain) - 1; index >= 0; index-- {
		err = errors.Join(err, windows.CloseHandle(dir.chain[index].handle))
	}
	dir.chain = nil
	return err
}

// OpenDirectory opens a direct child and independently retains the held ancestry.
func (dir *Directory) OpenDirectory(name string, create bool) (*Directory, error) {
	if err := dir.checkCurrent(); err != nil {
		return nil, err
	}
	child, err := dir.openChild(name, create, true, false)
	if err != nil {
		return nil, err
	}
	volumePath, err := fixedNTFS(child.handle)
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(child.handle))
	}
	if !strings.EqualFold(filepath.Dir(volumePath), dir.volumePath) {
		return nil, errors.Join(ErrUnsafe, windows.CloseHandle(child.handle))
	}
	result := &Directory{
		path: filepath.Join(dir.path, name), volume: dir.volume, volumePath: volumePath,
		user: dir.user, chain: make([]heldDirectory, 0, len(dir.chain)+1),
	}
	process := windows.CurrentProcess()
	for _, parent := range dir.chain {
		var handle windows.Handle
		if err := windows.DuplicateHandle(process, parent.handle, process, &handle, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, errors.Join(err, windows.CloseHandle(child.handle), result.Close())
		}
		parent.handle = handle
		result.chain = append(result.chain, parent)
	}
	result.chain = append(result.chain, child)
	return result, nil
}

func (dir *Directory) openChild(name string, create, private, protected bool) (heldDirectory, error) {
	handle, err := openRelative(dir.handle(), name, nil, directoryAccess, directoryShare, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if create && errors.Is(err, os.ErrNotExist) {
		sd, sdErr := privateDescriptor(dir.user, true)
		if sdErr != nil {
			return heldDirectory{}, sdErr
		}
		handle, err = openRelative(dir.handle(), name, sd, directoryAccess, directoryShare, windows.FILE_OPEN_IF, windows.FILE_DIRECTORY_FILE)
	}
	if err != nil {
		return heldDirectory{}, err
	}
	info, err := metadata(handle, true, 0, 0)
	if err == nil && info.VolumeSerialNumber != dir.chain[0].identity.Volume {
		err = ErrUnsafe
	}
	if err == nil {
		if private {
			err = checkPrivateACL(handle, dir.user, true, protected)
		} else {
			err = checkAncestorACL(handle, dir.user)
		}
	}
	if err != nil {
		return heldDirectory{}, errors.Join(err, windows.CloseHandle(handle))
	}
	return heldDirectory{handle: handle, identity: identity(info), private: private, protected: protected}, nil
}

func (dir *Directory) checkCurrent() error {
	if len(dir.chain) == 0 {
		return os.ErrClosed
	}
	return dir.checkHeld(dir.chain[len(dir.chain)-1])
}

func (dir *Directory) checkHeld(entry heldDirectory) error {
	info, err := metadata(entry.handle, true, 0, 0)
	if err != nil {
		return err
	}
	if identity(info) != entry.identity {
		return ErrUnsafe
	}
	if entry.private {
		return checkPrivateACL(entry.handle, dir.user, true, entry.protected)
	}
	return checkAncestorACL(entry.handle, dir.user)
}

// CheckPath verifies the held ancestry and its mapping from the original drive
// letter before a trusted library needs to access a pathname.
func (dir *Directory) CheckPath() error {
	if len(dir.chain) == 0 {
		return os.ErrClosed
	}
	drive := filepath.VolumeName(dir.path)
	root, volume, err := openVolume(drive + `\`)
	if err != nil {
		return err
	}
	closeErr := windows.CloseHandle(root.handle)
	if root.identity != dir.chain[0].identity || volume != dir.volume {
		return errors.Join(ErrUnsafe, closeErr)
	}
	if closeErr != nil {
		return closeErr
	}
	for _, entry := range dir.chain {
		if err := dir.checkHeld(entry); err != nil {
			return err
		}
	}
	for index, name := range strings.Split(dir.path[len(drive)+1:], `\`) {
		handle, err := openRelative(dir.chain[index].handle, name, nil, directoryAccess, directoryShare, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
		if err != nil {
			return err
		}
		info, err := metadata(handle, true, 0, 0)
		if err == nil && identity(info) != dir.chain[index+1].identity {
			err = ErrUnsafe
		}
		if err := errors.Join(err, windows.CloseHandle(handle)); err != nil {
			return err
		}
	}
	return nil
}

// Filename returns a volume GUID pathname for a direct child. The directory
// must remain held while the caller uses this path with a path-only API.
func (dir *Directory) Filename(name string) (string, error) {
	if !validBasename(name) {
		return "", ErrUnsafe
	}
	if err := dir.CheckPath(); err != nil {
		return "", err
	}
	return dir.volumePath + `\` + name, nil
}

// OpenRoot adapts a held directory to libraries that use os.Root. Its identity
// is checked while both handles are held. Keep the Directory open during use.
func (dir *Directory) OpenRoot() (*os.Root, error) {
	if err := dir.CheckPath(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir.path)
	if err != nil {
		return nil, err
	}
	if err := dir.MatchRoot(root); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

// MatchRoot checks that an os.Root refers to this held private directory.
func (dir *Directory) MatchRoot(root *os.Root) error {
	if err := dir.checkCurrent(); err != nil {
		return err
	}
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	err = onFileHandle(file, func(handle windows.Handle) error {
		info, err := metadata(handle, true, 0, 0)
		if err != nil {
			return err
		}
		if identity(info) != dir.chain[len(dir.chain)-1].identity {
			return ErrUnsafe
		}
		return nil
	})
	return errors.Join(err, file.Close())
}

func validBasename(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") || strings.ContainsAny(name, `\/:*?"<>|`) {
		return false
	}
	for _, char := range name {
		if char < 32 {
			return false
		}
	}
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT") {
		switch stem[3:] {
		case "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}

func openRelative(parent windows.Handle, name string, sd *windows.SECURITY_DESCRIPTOR, access, share, disposition, options uint32) (windows.Handle, error) {
	if !validBasename(name) {
		return 0, ErrUnsafe
	}
	object, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory: parent, ObjectName: object, Attributes: windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: sd,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	// Only one component is accepted. Open the reparse point itself and reject
	// its attributes on the returned handle before handing it to the caller.
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	return handle, nativeError(err)
}

func nativeError(err error) error {
	if status, found := err.(windows.NTStatus); found {
		switch status {
		case windows.STATUS_FILE_IS_A_DIRECTORY, windows.STATUS_NOT_A_DIRECTORY:
			return ErrUnsafe
		default:
			return status.Errno()
		}
	}
	return err
}
