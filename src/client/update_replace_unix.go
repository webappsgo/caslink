//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

func replaceClientBinary(currentPath, downloadedPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("stat current binary: %w", err)
	}
	if err := os.Chmod(downloadedPath, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(downloadedPath, currentPath); err != nil {
		return err
	}
	return nil
}

func restartClient(argv []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, argv, os.Environ())
}
