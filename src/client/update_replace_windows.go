//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

func replaceClientBinary(currentPath, downloadedPath string) error {
	oldPath := currentPath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(currentPath, oldPath); err != nil {
		return err
	}
	if err := os.Rename(downloadedPath, currentPath); err != nil {
		_ = os.Rename(oldPath, currentPath)
		return err
	}
	_ = os.Remove(oldPath)
	return nil
}

func restartClient(argv []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, argv[1:]...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start updated CLI: %w", err)
	}
	os.Exit(0)
	return nil
}
