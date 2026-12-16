//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// WriteWindowsUpdateAttemptMarker is unused on Unix platforms.
func WriteWindowsUpdateAttemptMarker(_, _, _ string) error {
	return errors.New("windows update markers are unavailable on Unix")
}

// ConsumeWindowsUpdateAttemptMarker is unused on Unix platforms.
func ConsumeWindowsUpdateAttemptMarker(_, _ string) (bool, error) { return false, nil }

// WriteWindowsRollbackMarker is unused on Unix platforms.
func WriteWindowsRollbackMarker(_, _, _ string, _ RollbackUpdateResult) error {
	return errors.New("windows rollback markers are unavailable on Unix")
}

// ReadWindowsRollbackMarker is unused on Unix platforms.
func ReadWindowsRollbackMarker(_, _ string) (RollbackUpdateResult, error) {
	return RollbackUpdateResult{}, os.ErrNotExist
}

// ReadWindowsRollbackMarkers is unused on Unix platforms.
func ReadWindowsRollbackMarkers(string) ([]RollbackUpdateResult, error) { return nil, nil }

// CanUpdateUserBinary verifies that the running binary is owned by this user
// and can be replaced from its owner-writable installation directory.
func CanUpdateUserBinary() error {
	executable, err := currentExecutable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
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
	fileOwner, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || int(fileOwner.Uid) != os.Geteuid() {
		return errors.New("effective user must own the executable")
	}
	dirInfo, err := os.Lstat(filepath.Dir(executable))
	if err != nil {
		return fmt.Errorf("inspect executable directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return errors.New("executable directory must be a real directory")
	}
	dirOwner, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || int(dirOwner.Uid) != os.Geteuid() {
		return errors.New("effective user must own the executable directory")
	}
	if dirInfo.Mode().Perm()&0300 != 0300 {
		return errors.New("executable directory must be owner-writable and searchable")
	}
	return nil
}
