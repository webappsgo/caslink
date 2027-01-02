//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// CurrentUpdateUserID returns the effective identity used by per-user updates.
func CurrentUpdateUserID() uint32 { return uint32(os.Geteuid()) }

// WriteUpdateAttemptMarker creates the one-shot service handoff owned by the
// identity that must consume it before privilege drop.
func WriteUpdateAttemptMarker(dataDir, version string, ownerUID uint32) error {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	dirFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open update marker directory without following symlinks: %w", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	fd, err := unix.Openat(dirFD, filepath.Base(path), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create update attempt marker: %w", err)
	}
	file := os.NewFile(uintptr(fd), filepath.Base(path))
	if err := unix.Fchown(fd, int(ownerUID), -1); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(dirFD, filepath.Base(path), 0)
		return fmt.Errorf("assign update attempt marker owner: %w", err)
	}
	if _, err := file.WriteString(version + "\n"); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(dirFD, filepath.Base(path), 0)
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(dirFD, filepath.Base(path), 0)
		return fmt.Errorf("sync update attempt marker: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = unix.Unlinkat(dirFD, filepath.Base(path), 0)
		return fmt.Errorf("close update attempt marker: %w", err)
	}
	return nil
}

// ConsumeUpdateAttemptMarker atomically claims the service handoff for one
// start; a consumed marker cannot be replayed.
func ConsumeUpdateAttemptMarker(dataDir, version string, expectedUID uint32) (bool, error) {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return false, err
	}
	file, err := openStagedFile(filepath.Dir(path), filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := validateStagedFileOwner(file, expectedUID); err != nil {
		_ = file.Close()
		return false, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 65))
	closeErr := file.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if strings.TrimSpace(string(data)) != version {
		return false, errors.New("update attempt marker does not match pending version")
	}
	consumed := filepath.Base(path) + ".consumed"
	consumedPath := filepath.Join(filepath.Dir(path), consumed)
	if _, err := os.Lstat(consumedPath); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	dirFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, fmt.Errorf("open update marker directory: %w", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	if err := unix.Renameat(dirFD, filepath.Base(path), dirFD, consumed); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("consume update attempt marker: %w", err)
	}
	return true, nil
}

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
