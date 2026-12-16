//go:build !windows

package app

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func contextWithSignals(parent context.Context) (context.Context, context.CancelFunc) {
	signal.Ignore(syscall.SIGHUP)
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
}
