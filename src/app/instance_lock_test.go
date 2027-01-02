package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gofrs/flock"
)

func TestAcquireInstanceLockSharesThroughConfigDirectorySymlink(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "config-target")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(parent, "config")
	if err := os.Symlink(target, configDir); err != nil {
		t.Skipf("create config directory symlink: %v", err)
	}
	lock, err := acquireInstanceLock(context.Background(), configDir)
	if err != nil {
		t.Fatalf("acquire instance lock: %v", err)
	}
	lockPath := filepath.Join(target, "instance.lock")
	if info, err := os.Stat(lockPath); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("instance lock target is unavailable: info=%v err=%v", info, err)
	}
	probe := flock.New(lockPath)
	locked, err := probe.TryLock()
	if err != nil {
		t.Fatalf("probe held instance lock: %v", err)
	}
	if locked {
		_ = probe.Unlock()
		t.Fatal("a second instance acquired the held lock")
	}
	lock.close()
	locked, err = probe.TryLock()
	if err != nil {
		t.Fatalf("probe released instance lock: %v", err)
	}
	if !locked {
		t.Fatal("instance lock remained held after release")
	}
	if err := probe.Unlock(); err != nil {
		t.Fatalf("release probe lock: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(configDir)
	if err != nil || resolved != target {
		t.Fatalf("config directory symlink changed: resolved=%q err=%v", resolved, err)
	}
}

func TestInstanceLockUpgradeAndDowngrade(t *testing.T) {
	configDir := t.TempDir()
	first, err := acquireInstanceLock(context.Background(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	second, err := acquireInstanceLock(context.Background(), configDir)
	if err != nil {
		t.Fatalf("shared lock should allow another normal start: %v", err)
	}
	defer second.close()
	if err := first.upgrade(); err == nil {
		t.Fatal("exclusive upgrade succeeded while another shared lock was held")
	}
	second.close()
	if err := first.upgrade(); err != nil {
		t.Fatalf("upgrade after other start left: %v", err)
	}
	if err := first.downgrade(); err != nil {
		t.Fatalf("downgrade after reset: %v", err)
	}
}

func TestAcquireInstanceLockHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lock, err := acquireInstanceLock(ctx, filepath.Join(t.TempDir(), "config")); err == nil {
		lock.close()
		t.Fatal("acquire instance lock succeeded with a canceled context")
	}
}
