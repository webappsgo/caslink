package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"github.com/webappsgo/caslink/src/paths"
)

type instanceLockContextKey struct{}

type instanceLock struct {
	lock      *flock.Flock
	ctx       context.Context
	exclusive bool
}

func acquireInstanceLock(ctx context.Context, configDir string) (*instanceLock, error) {
	if ctx == nil {
		return nil, fmt.Errorf("instance lock requires a context")
	}
	resolvedDir, err := paths.EnsureDirectory(configDir)
	if err != nil {
		return nil, fmt.Errorf("prepare instance lock directory: %w", err)
	}
	lockPath, err := paths.ResolveRegularFile(filepath.Join(resolvedDir, "instance.lock"))
	if err != nil {
		return nil, fmt.Errorf("resolve instance lock: %w", err)
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("create instance lock: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure instance lock: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close instance lock: %w", err)
	}
	lock := flock.New(lockPath)
	locked, err := lock.TryRLockContext(ctx, 100*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("acquire instance lock: %w", err)
	}
	if !locked {
		return nil, fmt.Errorf("acquire instance lock: context ended before the lock was available")
	}
	return &instanceLock{lock: lock, ctx: ctx}, nil
}

func (lock *instanceLock) upgrade() error {
	if lock == nil || lock.exclusive {
		return nil
	}
	if err := lock.lock.Unlock(); err != nil {
		return fmt.Errorf("release shared instance lock: %w", err)
	}
	locked, err := lock.lock.TryLock()
	if err != nil {
		return fmt.Errorf("acquire exclusive instance lock: %w", err)
	}
	if !locked {
		return fmt.Errorf("already running: another instance holds the shared instance lock")
	}
	lock.exclusive = true
	return nil
}

func (lock *instanceLock) downgrade() error {
	if lock == nil || !lock.exclusive {
		return nil
	}
	if err := lock.lock.Unlock(); err != nil {
		return fmt.Errorf("release exclusive instance lock: %w", err)
	}
	locked, err := lock.lock.TryRLockContext(lock.ctx, 100*time.Millisecond)
	if err != nil {
		return fmt.Errorf("reacquire shared instance lock: %w", err)
	}
	if !locked {
		return fmt.Errorf("reacquire shared instance lock: context ended before the lock was available")
	}
	lock.exclusive = false
	return nil
}

func (lock *instanceLock) close() {
	if lock == nil {
		return
	}
	_ = lock.lock.Unlock()
	_ = lock.lock.Close()
}
