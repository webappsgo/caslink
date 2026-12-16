//go:build !windows

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/webappsgo/caslink/src/logger"
)

func TestRuntimeSignalHandlersReopenLogsAndDumpStatus(t *testing.T) {
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	serverLog := filepath.Join(logDir, "server.log")
	if err := os.Rename(serverLog, serverLog+".1"); err != nil {
		t.Fatal(err)
	}
	if err := handleRuntimeSignal(syscall.SIGUSR1, appLogger); err != nil {
		t.Fatalf("SIGUSR1 handler: %v", err)
	}
	if err := handleRuntimeSignal(syscall.SIGUSR2, appLogger); err != nil {
		t.Fatalf("SIGUSR2 handler: %v", err)
	}
	contents, err := os.ReadFile(serverLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "log files reopened") || !strings.Contains(string(contents), "status dump:") {
		t.Fatalf("reopened server.log = %q", contents)
	}
}

func TestMonitorRuntimeSignalsStopsOnContextCancellation(t *testing.T) {
	appLogger, err := logger.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	ctx, cancel := context.WithCancel(context.Background())
	stop := monitorRuntimeSignals(ctx, appLogger)
	cancel()
	stop()
}
