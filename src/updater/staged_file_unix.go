//go:build !windows

package updater

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openStagedFile(directory, name string) (*os.File, error) {
	dirFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged update directory without following symlinks: %w", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged file without following symlinks: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect opened staged file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("staged file is not regular")
	}
	return file, nil
}

func validateStagedFileOwner(file *os.File, expectedUID uint32) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("staged file owner metadata is unavailable")
	}
	if stat.Uid != expectedUID {
		return fmt.Errorf("staged file is not owned by the expected service user")
	}
	return nil
}

// ValidateAuditAppend confirms the configured audit file already exists as a
// regular file and can be opened for append without following a symlink.
func ValidateAuditAppend(path string) error {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_APPEND|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open audit file for append without following symlinks: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return fmt.Errorf("inspect opened audit file: %w", err)
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("audit file is not regular")
	}
	return nil
}
