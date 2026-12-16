//go:build windows

package i2p

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func stopProcess(command *exec.Cmd, exited <-chan struct{}) {
	if command == nil || command.Process == nil {
		return
	}
	_ = command.Process.Kill()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
	}
}

func reapStaleI2PD(pidPath, binary, confPath string) error {
	contents, err := os.ReadFile(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(contents)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("invalid previous i2pd pid file")
	}
	query := fmt.Sprintf("$p=Get-CimInstance Win32_Process -Filter 'ProcessId = %d'; if ($p) { $p.ExecutablePath; $p.CommandLine }", pid)
	output, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", query).Output()
	if err != nil {
		return fmt.Errorf("cannot verify previous i2pd process %d", pid)
	}
	args := strings.TrimSpace(string(output))
	if args == "" {
		return os.Remove(pidPath)
	}
	if !strings.Contains(strings.ToLower(args), strings.ToLower(filepath.Base(binary))) || !strings.Contains(args, "--conf") || !strings.Contains(strings.ToLower(args), strings.ToLower(confPath)) {
		return fmt.Errorf("previous i2pd pid file references an unrelated process; refusing to terminate it")
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := process.Kill(); err != nil {
		return err
	}
	_ = process.Release()
	return os.Remove(pidPath)
}
