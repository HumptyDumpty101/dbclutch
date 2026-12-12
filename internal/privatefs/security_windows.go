package privatefs

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileFullAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff

func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func privateDescriptor(user *windows.SID, directory bool) (*windows.SECURITY_DESCRIPTOR, error) {
	flags := ""
	if directory {
		flags = "OICI"
	}
	sid := user.String()
	// Protect the DACL at creation. Directories give child files and directories
	// the same current-user access, including files created by SQLite itself.
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")")
}

func securityInfo(handle windows.Handle) (*windows.SECURITY_DESCRIPTOR, *windows.SID, *windows.ACL, error) {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, nil, err
	}
	if owner == nil || dacl == nil || dacl.AceCount == 0 {
		return nil, nil, nil, ErrUnsafe
	}
	return sd, owner, dacl, nil
}

func allowedSID(ace *windows.ACCESS_ALLOWED_ACE) (*windows.SID, error) {
	// An ACCESS_ALLOWED_ACE ends in a variable-size SID. Check its extent before
	// passing the pointer in the security descriptor to SID APIs.
	sidOffset := int(unsafe.Offsetof(ace.SidStart))
	const sidHeader = 8
	if int(ace.Header.AceSize) < sidOffset+sidHeader {
		return nil, ErrUnsafe
	}
	start := unsafe.Pointer(&ace.SidStart)
	subAuthorities := *(*uint8)(unsafe.Add(start, 1))
	sid := (*windows.SID)(start)
	if int(ace.Header.AceSize) < sidOffset+sidHeader+4*int(subAuthorities) || !sid.IsValid() {
		return nil, ErrUnsafe
	}
	return sid, nil
}

func checkPrivateACL(handle windows.Handle, user *windows.SID, directory, protected bool) error {
	sd, owner, dacl, err := securityInfo(handle)
	if err != nil {
		return err
	}
	if !owner.Equals(user) {
		return ErrUnsafe
	}
	if protected {
		control, _, err := sd.Control()
		if err != nil {
			return err
		}
		if control&windows.SE_DACL_PROTECTED == 0 {
			return ErrUnsafe
		}
	}
	var currentAccess, inheritedAccess windows.ACCESS_MASK
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ErrUnsafe
		}
		sid, err := allowedSID(ace)
		if err != nil || !sid.Equals(user) {
			return ErrUnsafe
		}
		flags := ace.Header.AceFlags
		if flags&windows.INHERIT_ONLY_ACE == 0 {
			currentAccess |= ace.Mask
		}
		if flags&(inherit|windows.NO_PROPAGATE_INHERIT_ACE) == inherit {
			inheritedAccess |= ace.Mask
		}
	}
	if currentAccess == 0 || (directory && (currentAccess&fileFullAccess != fileFullAccess || inheritedAccess&fileFullAccess != fileFullAccess)) {
		return ErrUnsafe
	}
	return nil
}

func trustedAncestorSID(sid, user *windows.SID) bool {
	// System administrators already control the process and filesystem. The
	// Windows Modules Installer service can own default Windows directories.
	return sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}

func checkAncestorACL(handle windows.Handle, user *windows.SID) error {
	_, owner, dacl, err := securityInfo(handle)
	if err != nil {
		return err
	}
	if !trustedAncestorSID(owner, user) {
		return ErrUnsafe
	}
	// Directory handles deny delete sharing. Also rule out an outside principal
	// changing the directory attributes or permissions while path consumers use it.
	const modify = windows.FILE_WRITE_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.WRITE_DAC |
		windows.WRITE_OWNER | windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.MAXIMUM_ALLOWED
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ErrUnsafe
		}
		if ace.Mask&modify != 0 {
			sid, err := allowedSID(ace)
			if err != nil || !trustedAncestorSID(sid, user) {
				return ErrUnsafe
			}
		}
	}
	return nil
}
