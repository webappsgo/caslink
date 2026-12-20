//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

func replaceClientBinary(currentPath, downloadedPath string) error {
	stagedPath, err := stageClientBinary(currentPath, downloadedPath)
	if err != nil {
		return err
	}
	oldPath := currentPath + ".old"
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(stagedPath)
		return err
	}
	if err := os.Rename(currentPath, oldPath); err != nil {
		_ = os.Remove(stagedPath)
		return err
	}
	if err := os.Rename(stagedPath, currentPath); err != nil {
		if restoreErr := os.Rename(oldPath, currentPath); restoreErr != nil {
			_ = os.Remove(stagedPath)
			return fmt.Errorf("install replacement: %v; restore previous binary: %w", err, restoreErr)
		}
		_ = os.Remove(stagedPath)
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
