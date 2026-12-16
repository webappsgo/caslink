//go:build windows

package app

import (
	"context"

	"github.com/webappsgo/caslink/src/logger"
)

func monitorRuntimeSignals(context.Context, *logger.Logger) func() {
	return func() {}
}
