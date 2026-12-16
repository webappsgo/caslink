//go:build !windows

package app

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/webappsgo/caslink/src/logger"
)

func monitorRuntimeSignals(ctx context.Context, appLogger *logger.Logger) func() {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGUSR1, syscall.SIGUSR2)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case received := <-signals:
				if err := handleRuntimeSignal(received, appLogger); err != nil {
					appLogger.Error.Printf("signal %s handling failed: %v", received, err)
				}
			}
		}
	}()
	return func() {
		signal.Stop(signals)
		close(stop)
		<-done
	}
}

func handleRuntimeSignal(received os.Signal, appLogger *logger.Logger) error {
	switch received {
	case syscall.SIGUSR1:
		if err := appLogger.Reopen(); err != nil {
			return err
		}
		appLogger.Server.Print("log files reopened")
	case syscall.SIGUSR2:
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		appLogger.Server.Printf("status dump: pid=%d goroutines=%d heap_alloc=%d heap_objects=%d", os.Getpid(), runtime.NumGoroutine(), memory.HeapAlloc, memory.HeapObjects)
	default:
		return fmt.Errorf("unsupported runtime signal %s", received)
	}
	return nil
}
