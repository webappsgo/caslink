//go:build windows

package updater

import "os"

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func preserveBinaryOwner(candidatePath string, currentInfo os.FileInfo) error {
	currentPath := filepath.Join(filepath.Dir(candidatePath), currentInfo.Name())
	descriptor, err := windows.GetNamedSecurityInfo(currentPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read installed binary owner: %w", err)
	}
	if descriptor == nil {
		return fmt.Errorf("read installed binary owner: security descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("read installed binary owner SID: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(candidatePath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		return fmt.Errorf("preserve installed binary owner: %w", err)
	}
	return nil
}
