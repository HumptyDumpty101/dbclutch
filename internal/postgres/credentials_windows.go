package postgres

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func makeCredentialRoot(root *os.Root) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	// Set a protected, inheritable DACL at creation so no staging entry starts with an inherited public grant.
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), credentialDir))
	if err != nil {
		return err
	}
	attr := windows.SecurityAttributes{SecurityDescriptor: sd}
	attr.Length = uint32(unsafe.Sizeof(attr))
	err = windows.CreateDirectory(path, &attr)
	if err == windows.ERROR_ALREADY_EXISTS {
		return os.ErrExist
	}
	return err
}

func credentialReparse(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func privateCredentialHandle(file *os.File, info os.FileInfo) (bool, error) {
	handle := windows.Handle(file.Fd())
	if !info.IsDir() {
		var details windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &details); err != nil || details.NumberOfLinks != 1 {
			return false, err
		}
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	sid := user.User.Sid
	if owner == nil || !owner.Equals(sid) {
		return false, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return false, err
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			return false, nil
		}
	}
	return true, nil
}
