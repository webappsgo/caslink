//go:build windows

package app

import (
	"fmt"
	"os"
)

func daemonize(_ []string) (bool, error) {
	if os.Getenv("_DAEMON_CHILD") == "" {
		fmt.Fprintln(os.Stderr, "Warning: --daemon is not supported on Windows")
		fmt.Fprintln(os.Stderr, "Use --service --install for Windows Service")
	}
	return false, nil
}
