//go:build !windows

package i2p

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func stopProcess(command *exec.Cmd, exited <-chan struct{}) {
	if command == nil || command.Process == nil {
		return
	}
	_ = command.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		_ = command.Process.Kill()
		<-exited
	}
}

func reapStaleI2PD(pidPath, binary, confPath string) error {
	contents, err := os.ReadFile(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read previous i2pd pid file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(contents)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("invalid previous i2pd pid file")
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := process.Signal(syscall.Signal(0)); err != nil {
		if removeErr := os.Remove(pidPath); removeErr != nil && !os.IsNotExist(removeErr) {
			return removeErr
		}
		return nil
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	if err != nil {
		return fmt.Errorf("cannot verify previous i2pd process %d", pid)
	}
	args := string(output)
	if !strings.Contains(args, filepath.Base(binary)) || !strings.Contains(args, "--conf") || !strings.Contains(args, confPath) {
		return fmt.Errorf("previous i2pd pid file references an unrelated process; refusing to terminate it")
	}
	if err := process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := process.Signal(syscall.Signal(0)); err != nil {
			return os.Remove(pidPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := process.Kill(); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if err := process.Signal(syscall.Signal(0)); err != nil {
			return os.Remove(pidPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("previous i2pd process %d did not exit", pid)
}
