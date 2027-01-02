//go:build windows

package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CurrentUpdateUserID is unused for Windows ACL-backed per-user markers.
func CurrentUpdateUserID() uint32 { return 0 }

// WriteUpdateAttemptMarker creates the per-user handoff with the caller's
// default Windows security descriptor. The service-install path uses the
// explicitly service-owned Windows marker instead.
func WriteUpdateAttemptMarker(dataDir, version string, _ uint32) error {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create per-user update attempt marker: %w", err)
	}
	if _, err := file.WriteString(version + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write per-user update attempt marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync per-user update attempt marker: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close per-user update attempt marker: %w", err)
	}
	return nil
}

// ConsumeUpdateAttemptMarker claims the service-start handoff exactly once.
func ConsumeUpdateAttemptMarker(dataDir, version string, _ uint32) (bool, error) {
	return ConsumeWindowsUpdateAttemptMarker(dataDir, version)
}

// WriteWindowsUpdateAttemptMarker writes the service-writable one-shot
// handoff used when the SCM starts the updated binary.
func WriteWindowsUpdateAttemptMarker(dataDir, version, serviceName string) error {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create Windows update attempt marker: %w", err)
	}
	if _, err := file.WriteString(version + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write Windows update attempt marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync Windows update attempt marker: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close Windows update attempt marker: %w", err)
	}
	serviceSID, err := windowsServiceSID(serviceName)
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("resolve Windows service account SID: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("assign Windows update attempt marker to the service account: %w", err)
	}
	return nil
}

// WriteWindowsRollbackMarker creates the service-owned notification handoff.
func WriteWindowsRollbackMarker(dataDir, version, serviceName string, result RollbackUpdateResult) error {
	if result.AttemptedVersion != version {
		return errors.New("windows rollback marker version does not match its record")
	}
	path, err := WindowsRollbackMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	if !validUpdateVersion(result.PreviousVersion) || result.FailureStage == "" || result.Reason == "" || len(result.Reason) > 256 {
		return errors.New("rollback update result is incomplete")
	}
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode Windows rollback marker: %w", err)
	}
	if err := writeWindowsServiceOwnedMarker(path, serviceName, data); err != nil {
		return err
	}
	return nil
}

func writeWindowsServiceOwnedMarker(path, serviceName string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create Windows update marker: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write Windows update marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync Windows update marker: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close Windows update marker: %w", err)
	}
	serviceSID, err := windowsServiceSID(serviceName)
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("resolve Windows service account SID: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("assign Windows update marker to the service account: %w", err)
	}
	return nil
}

// ReadWindowsRollbackMarker returns a validated one-time notification record.
func ReadWindowsRollbackMarker(dataDir, version string) (RollbackUpdateResult, error) {
	var result RollbackUpdateResult
	path, err := WindowsRollbackMarkerPath(dataDir, version)
	if err != nil {
		return result, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() {
		return result, errors.New("windows rollback marker is not a regular file")
	}
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		return result, err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return result, errors.New("windows rollback marker cannot be a reparse point")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("decode Windows rollback marker: %w", err)
	}
	if result.AttemptedVersion != version || !validUpdateVersion(result.PreviousVersion) || result.FailureStage == "" || result.Reason == "" || len(result.Reason) > 256 {
		return result, errors.New("windows rollback marker is incomplete or mismatched")
	}
	return result, nil
}

// ReadWindowsRollbackMarkers returns pending notification handoffs in stable
// filename order so service startup can retry delivery after transient errors.
func ReadWindowsRollbackMarkers(dataDir string) ([]RollbackUpdateResult, error) {
	entries, err := os.ReadDir(filepath.Join(dataDir, "update"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list Windows rollback markers: %w", err)
	}
	results := make([]RollbackUpdateResult, 0)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".rolled_back") {
			continue
		}
		version := strings.TrimSuffix(name, ".rolled_back")
		result, err := ReadWindowsRollbackMarker(dataDir, version)
		if err != nil {
			return nil, fmt.Errorf("read Windows rollback marker %q: %w", name, err)
		}
		results = append(results, result)
	}
	return results, nil
}

func windowsServiceSID(serviceName string) (*windows.SID, error) {
	if strings.TrimSpace(serviceName) == "" || strings.ContainsAny(serviceName, `\\/:`) {
		return nil, errors.New("windows service name is invalid")
	}
	accountName, err := windows.UTF16PtrFromString(`NT SERVICE\` + serviceName)
	if err != nil {
		return nil, fmt.Errorf("encode Windows service account name: %w", err)
	}
	var sidLength, domainLength, accountType uint32
	err = windows.LookupAccountName(nil, accountName, nil, &sidLength, nil, &domainLength, &accountType)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, fmt.Errorf("size Windows service account SID: %w", err)
	}
	sidBytes := make([]byte, sidLength)
	domain := make([]uint16, max(int(domainLength), 1))
	sid := (*windows.SID)(unsafe.Pointer(&sidBytes[0]))
	if err := windows.LookupAccountName(nil, accountName, sid, &sidLength, &domain[0], &domainLength, &accountType); err != nil {
		return nil, fmt.Errorf("look up Windows service account SID: %w", err)
	}
	return sid, nil
}

// ConsumeWindowsUpdateAttemptMarker atomically renames a matching marker so
// only one service start can claim the candidate attempt.
func ConsumeWindowsUpdateAttemptMarker(dataDir, version string) (bool, error) {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("windows update attempt marker is not a regular file")
	}
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		return false, err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, errors.New("windows update attempt marker cannot be a reparse point")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(contents)) != version {
		return false, errors.New("windows update attempt marker does not match the pending candidate")
	}
	consumed, err := WindowsConsumedAttemptMarkerPath(dataDir, version)
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(consumed); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(path, consumed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// CanUpdateUserBinary allows an in-place update only for a user-owned install.
func CanUpdateUserBinary() error {
	executable, err := currentExecutable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	return canUpdateUserBinaryPath(executable)
}

func canUpdateUserBinaryPath(executable string) error {
	if !filepath.IsAbs(executable) {
		return errors.New("executable path is not absolute")
	}
	fileInfo, err := os.Lstat(executable)
	if err != nil {
		return fmt.Errorf("inspect executable: %w", err)
	}
	if !fileInfo.Mode().IsRegular() {
		return errors.New("executable must be a regular, non-symlink file")
	}
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(executable))
	if err != nil {
		return fmt.Errorf("inspect executable attributes: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("executable must be a regular, non-symlink file")
	}
	if err := requireCurrentUserOwner(executable); err != nil {
		return fmt.Errorf("effective user must own the executable: %w", err)
	}
	directory := filepath.Dir(executable)
	dirInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect executable directory: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("executable directory must be a real directory")
	}
	if err := requireDirectoryUpdateAccess(directory); err != nil {
		return fmt.Errorf("executable directory must be owner-writable: %w", err)
	}
	return nil
}

func requireCurrentUserOwner(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if descriptor == nil {
		return errors.New("file security descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !owner.Equals(tokenUser.User.Sid) {
		return errors.New("file owner does not match the current user")
	}
	return nil
}

func requireDirectoryUpdateAccess(directory string) error {
	const fileDeleteChild = 0x0040
	handle, err := windows.CreateFile(
		windows.StringToUTF16Ptr(directory),
		windows.FILE_WRITE_DATA|fileDeleteChild,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return err
	}
	return windows.CloseHandle(handle)
}
