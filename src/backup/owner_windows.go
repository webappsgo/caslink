//go:build windows

package backup

import (
	"os"

	"golang.org/x/sys/windows"
)

func backupFileOwner(path string, _ os.FileInfo) string {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return "unknown"
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return "unknown"
	}
	return owner.String()
}

func backupCurrentUID() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return "unknown"
	}
	return user.User.Sid.String()
}
