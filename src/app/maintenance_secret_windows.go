//go:build windows

package app

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivateTokenFile(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open operator token file")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("operator token file must be a regular file")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		_ = file.Close()
		return nil, errors.New("could not inspect operator token file permissions")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		_ = file.Close()
		return nil, errors.New("could not inspect operator token file owner")
	}
	caller, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !owner.Equals(caller.User.Sid) {
		_ = file.Close()
		return nil, errors.New("operator token file must be owned by the caller")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		_ = file.Close()
		return nil, errors.New("operator token file must have a restrictive access list")
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("resolve system account for token-file ACL: %w", err)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			_ = file.Close()
			return nil, errors.New("operator token file ACL contains unsupported permissions")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(owner) && !sid.Equals(systemSID) {
			_ = file.Close()
			return nil, errors.New("operator token file must grant access only to the caller and SYSTEM")
		}
	}
	return file, nil
}
