//go:build windows

package config

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func securePrivateFile(path string) error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("read current Windows user: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current Windows user: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return fmt.Errorf("build private Windows ACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read private Windows ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return validatePrivateFile(path, info)
}

func securePrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path is not a real directory")
	}
	if err := securePrivateFile(path); err != nil {
		return err
	}
	return validatePrivateFile(path, info)
}

func validatePrivateFile(path string, _ os.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect ACL for %s: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("file %s has no Windows security descriptor", path)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read ACL owner for %s: %w", path, err)
	}
	if owner == nil {
		return fmt.Errorf("file %s has no Windows owner", path)
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("read current Windows user: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current Windows user: %w", err)
	}
	if !owner.Equals(user.User.Sid) {
		return fmt.Errorf("file %s is not owned by the current Windows user", path)
	}
	sddl := sd.String()
	daclStart := strings.Index(sddl, "D:")
	if daclStart < 0 {
		return fmt.Errorf("file %s has no restrictive Windows ACL", path)
	}
	dacl := sddl[daclStart+2:]
	if saclStart := strings.Index(dacl, "S:"); saclStart >= 0 {
		dacl = dacl[:saclStart]
	}
	if !strings.Contains(dacl, "(") {
		return fmt.Errorf("file %s has an empty Windows DACL", path)
	}
	for _, ace := range strings.Split(dacl, "(")[1:] {
		fields := strings.SplitN(strings.TrimSuffix(ace, ")"), ";", 6)
		if len(fields) != 6 || fields[0] != "A" {
			continue
		}
		sid := fields[5]
		if sid == "S-1-1-0" || sid == "S-1-5-11" || sid == "S-1-5-32-545" {
			return fmt.Errorf("file %s grants access to Everyone, Authenticated Users, or Users", path)
		}
	}
	return nil
}
