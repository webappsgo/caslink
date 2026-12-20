//go:build !windows

package main

import (
	"os"
	"syscall"
)

func replaceClientBinary(currentPath, downloadedPath string) error {
	stagedPath, err := stageClientBinary(currentPath, downloadedPath)
	if err != nil {
		return err
	}
	if err := os.Rename(stagedPath, currentPath); err != nil {
		_ = os.Remove(stagedPath)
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
