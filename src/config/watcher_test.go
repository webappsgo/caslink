package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFileWatcherDetectsConfigurationAndAssetChanges(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	assetsDir := filepath.Join(root, "assets")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(assetsDir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	assetPath := filepath.Join(assetsDir, "brand.css")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, []byte("body { color: black; }"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 2)
	watcher := NewFileWatcher(configDir, assetsDir, 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := watcher.Start(ctx); err == nil {
		t.Fatal("expected duplicate start to fail")
	}
	for _, item := range []struct {
		path string
		data string
	}{{configPath, "server:\n  port: 8081\n"}, {assetPath, "body { color: white; }"}} {
		if err := os.WriteFile(item.path, []byte(item.data), 0600); err != nil {
			t.Fatal(err)
		}
		select {
		case paths := <-changed:
			if len(paths) != 1 || paths[0] != item.path {
				t.Fatalf("reported changed paths = %v, want [%s]", paths, item.path)
			}
		case <-time.After(time.Second):
			t.Fatalf("watcher did not report change to %s", filepath.Base(item.path))
		}
	}
}

func TestFileWatcherDetectsDropInAdditionAndRemoval(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 2)
	watcher := NewFileWatcher(configDir, "", 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-branding.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  branding:\n    title: Example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assertWatchedChange(t, changed, dropInPath)
	if err := os.Remove(dropInPath); err != nil {
		t.Fatal(err)
	}
	assertWatchedChange(t, changed, dropInPath)
}

func TestFileWatcherDetectsDropInDirectoryReplacedByFile(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 1)
	watcher := NewFileWatcher(configDir, "", 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dropInDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInDir, []byte("invalid directory replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	assertWatchedChange(t, changed, dropInDir)
}

func TestFileWatcherDoesNotModifyDropInTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	localDropIn := filepath.Join(dropInDir, "10-local.yml")
	externalDropIn := filepath.Join(root, "external.yml")
	for _, path := range []string{localDropIn, externalDropIn} {
		if err := os.WriteFile(path, []byte("server:\n  port: 8081\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	linkedDropIn := filepath.Join(dropInDir, "20-external.yml")
	if err := os.Symlink(externalDropIn, linkedDropIn); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 1)
	watcher := NewFileWatcher(configDir, "", 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(30 * time.Millisecond)
	defer timer.Stop()
	<-timer.C
	for _, path := range []string{localDropIn, externalDropIn} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0644 {
			t.Errorf("watcher changed %s mode to %04o, want 0644", filepath.Base(path), got)
		}
	}
	if err := os.WriteFile(externalDropIn, []byte("server:\n  port: 8082\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertWatchedChange(t, changed, linkedDropIn)
}

func TestFileWatcherDetectsAtomicConfigReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("atomic replacement of an existing file is platform-specific on Windows")
	}
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 1)
	watcher := NewFileWatcher(configDir, "", 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(configDir, ".server.yml.new")
	if err := os.WriteFile(replacement, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, configPath); err != nil {
		t.Fatal(err)
	}
	assertWatchedChange(t, changed, configPath)
}

func TestFileWatcherRetriesFailedReloadUntilItSucceeds(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	calls := 0
	watcher := NewFileWatcher(configDir, "", 10*time.Millisecond, func(context.Context, []string) error {
		calls++
		if calls == 1 {
			results <- errors.New("retry")
			return errors.New("reload failed")
		}
		results <- nil
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		select {
		case err := <-results:
			if attempt == 0 && err == nil {
				t.Fatal("first reload unexpectedly succeeded")
			}
			if attempt == 1 && err != nil {
				t.Fatalf("second reload failed: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatalf("watcher did not make reload attempt %d", attempt+1)
		}
	}
}

func TestFileWatcherRechecksWhenFailedChangeIsReverted(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	valid := []byte("server:\n  port: 8080\n")
	if err := os.WriteFile(configPath, valid, 0600); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	calls := 0
	watcher := NewFileWatcher(configDir, "", 50*time.Millisecond, func(context.Context, []string) error {
		calls++
		if calls == 1 {
			err := errors.New("reload failed")
			results <- err
			return err
		}
		results <- nil
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-results:
		if err == nil {
			t.Fatal("changed file unexpectedly reloaded")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not attempt changed file reload")
	}
	if err := os.WriteFile(configPath, valid, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("reverted file reload failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not recheck a reverted file")
	}
}

func stopFileWatcher(t *testing.T, watcher *FileWatcher, cancel context.CancelFunc) {
	t.Helper()
	cancel()
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := watcher.Wait(ctx); err != nil {
		t.Errorf("wait for configuration watcher: %v", err)
	}
}

func assertWatchedChange(t *testing.T, changed <-chan []string, wantPath string) {
	t.Helper()
	select {
	case paths := <-changed:
		if len(paths) != 1 || paths[0] != wantPath {
			t.Fatalf("reported changed paths = %v, want [%s]", paths, wantPath)
		}
	case <-time.After(time.Second):
		t.Fatalf("watcher did not report change to %s", wantPath)
	}
}

func TestFileWatcherFollowsAssetDirectoryAndFileSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	assetTarget := filepath.Join(root, "asset-target")
	assetsDir := filepath.Join(root, "assets")
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(assetTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	assetPath := filepath.Join(assetTarget, "logo.svg")
	if err := os.WriteFile(assetPath, []byte("<svg />"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(assetTarget, assetsDir); err != nil {
		t.Fatal(err)
	}
	linkedAsset := filepath.Join(assetTarget, "logo-link.svg")
	if err := os.Symlink(assetPath, linkedAsset); err != nil {
		t.Fatal(err)
	}
	changed := make(chan []string, 1)
	watcher := NewFileWatcher(configDir, assetsDir, 10*time.Millisecond, func(_ context.Context, paths []string) error {
		changed <- paths
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopFileWatcher(t, watcher, cancel)
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, []byte("<svg><title>updated</title></svg>"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case paths := <-changed:
		if len(paths) != 2 || paths[0] != linkedAsset || paths[1] != assetPath {
			t.Fatalf("reported changed paths = %v, want linked target paths", paths)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not report content change behind asset symlinks")
	}
}

func TestFileWatcherRequiresContextAndCallback(t *testing.T) {
	if err := NewFileWatcher("", "", time.Second, nil).Start(context.Background()); err == nil {
		t.Fatal("expected missing callback to fail")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NewFileWatcher("", "", time.Second, func(context.Context, []string) error { return nil }).Start(cancelled); err == nil {
		t.Fatal("expected cancelled context to fail")
	}
}
