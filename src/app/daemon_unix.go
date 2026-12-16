//go:build !windows

package app

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func daemonize(args []string) (bool, error) {
	if os.Getenv("_DAEMON_CHILD") != "" || os.Getppid() == 1 {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable: %w", err)
	}
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg != "--daemon" {
			filtered = append(filtered, arg)
		}
	}
	command := exec.Command(executable, filtered...)
	command.Env = append(os.Environ(), "_DAEMON_CHILD=1")
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.Stdin, command.Stdout, command.Stderr = nil, nil, nil
	if err := command.Start(); err != nil {
		return false, fmt.Errorf("start detached process: %w", err)
	}
	fmt.Printf("Server started in background (PID %d)\n", command.Process.Pid)
	_ = command.Process.Release()
	return true, nil
}
