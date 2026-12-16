//go:build windows

package updater

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// replaceBinary replaces the running binary (Windows).
func replaceBinary(currentPath, newBinaryPath string) error {
	currentInfo, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("failed to inspect current binary: %w", err)
	}
	if !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("current binary is not a regular file")
	}
	candidate, err := os.CreateTemp(filepath.Dir(currentPath), ".update-candidate-*")
	if err != nil {
		return fmt.Errorf("failed to create same-filesystem update candidate: %w", err)
	}
	candidatePath := candidate.Name()
	defer func() { _ = os.Remove(candidatePath) }()
	source, err := os.Open(newBinaryPath)
	if err != nil {
		_ = candidate.Close()
		return fmt.Errorf("failed to open downloaded update: %w", err)
	}
	if _, err := io.Copy(candidate, source); err != nil {
		_ = source.Close()
		_ = candidate.Close()
		return fmt.Errorf("failed to copy downloaded update: %w", err)
	}
	if err := source.Close(); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("failed to close downloaded update: %w", err)
	}
	if err := preserveBinaryOwner(candidatePath, currentInfo); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("failed to preserve installed binary owner: %w", err)
	}
	if err := candidate.Sync(); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("failed to sync update candidate: %w", err)
	}
	if err := candidate.Close(); err != nil {
		return fmt.Errorf("failed to close update candidate: %w", err)
	}
	oldPath := currentPath + ".old"
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove previous update backup: %w", err)
	}

	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("failed to rename current binary: %w", err)
	}

	if err := os.Rename(candidatePath, currentPath); err != nil {
		if restoreErr := os.Rename(oldPath, currentPath); restoreErr != nil {
			return fmt.Errorf("failed to move new binary (%v), and original restore failed (%v)", err, restoreErr)
		}
		return fmt.Errorf("failed to move new binary: %w", err)
	}

	oldPathPtr, _ := windows.UTF16PtrFromString(oldPath)
	windows.MoveFileEx(oldPathPtr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)

	return nil
}

// RestartSelf starts a new instance and exits (Windows).
func RestartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start new process: %w", err)
	}

	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}
