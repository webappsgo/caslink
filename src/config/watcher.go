package config

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultConfigWatchInterval = 5 * time.Second

// FileWatcher polls configuration and asset trees so atomic renames and
// directory replacement are observed consistently on every supported OS.
type FileWatcher struct {
	configDir string
	assetsDir string
	interval  time.Duration
	onChange  func(context.Context, []string) error
	mu        sync.Mutex
	started   bool
	done      chan struct{}
}

// NewFileWatcher creates a watcher for the server configuration and assets.
func NewFileWatcher(configDir, assetsDir string, interval time.Duration, onChange func(context.Context, []string) error) *FileWatcher {
	if interval <= 0 {
		interval = defaultConfigWatchInterval
	}
	return &FileWatcher{configDir: configDir, assetsDir: assetsDir, interval: interval, onChange: onChange}
}

// Start polls watched files until ctx is cancelled. The initial snapshot does
// not invoke onChange because startup already loaded the configuration.
func (w *FileWatcher) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("configuration watcher context is required")
	}
	if w == nil || w.onChange == nil {
		return errors.New("configuration watcher callback is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous, err := w.snapshot()
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return errors.New("configuration watcher is already started")
	}
	w.started = true
	w.done = make(chan struct{})
	go w.run(ctx, previous, w.done)
	return nil
}

// Wait waits until the polling goroutine exits or ctx is cancelled.
func (w *FileWatcher) Wait(ctx context.Context) error {
	if ctx == nil {
		return errors.New("configuration watcher wait context is required")
	}
	w.mu.Lock()
	done := w.done
	w.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *FileWatcher) run(ctx context.Context, previous map[string][sha256.Size]byte, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	reloadFailed := false
	var retryPaths []string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		current, err := w.snapshot()
		if err != nil {
			log.Printf("configuration watcher could not read watched files")
			continue
		}
		if equalFileSnapshots(previous, current) && len(retryPaths) == 0 {
			continue
		}
		changed := changedFilePaths(previous, current)
		if len(retryPaths) > 0 {
			changed = mergeChangedFilePaths(changed, retryPaths)
		}
		if ctx.Err() != nil {
			return
		}
		if err := w.onChange(ctx, changed); err != nil {
			if !reloadFailed {
				log.Printf("configuration watcher reload failed")
				reloadFailed = true
			}
			retryPaths = changed
			previous = current
			continue
		}
		reloadFailed = false
		retryPaths = nil
		previous = current
	}
}

func (w *FileWatcher) snapshot() (map[string][sha256.Size]byte, error) {
	files := make(map[string]struct{})
	var configDirectories []string
	if w.configDir != "" {
		files[filepath.Join(w.configDir, "server.yml")] = struct{}{}
		files[filepath.Join(w.configDir, "secrets.yml")] = struct{}{}
		configDirectories = append(configDirectories, filepath.Join(w.configDir, "server.d"))
		dropIns, err := watchDropInFiles(w.configDir)
		if err != nil {
			return nil, err
		}
		for _, path := range dropIns {
			files[path] = struct{}{}
		}
	}
	if w.assetsDir != "" {
		assetsRoot := w.assetsDir
		if resolved, err := filepath.EvalSymlinks(assetsRoot); err == nil {
			assetsRoot = resolved
		}
		if err := filepath.WalkDir(assetsRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				info, err := os.Stat(path)
				if err == nil && info.IsDir() {
					return filepath.SkipDir
				}
				files[path] = struct{}{}
				return nil
			}
			if !entry.IsDir() {
				files[path] = struct{}{}
			}
			return nil
		}); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	snapshot := make(map[string][sha256.Size]byte, len(paths))
	for _, path := range paths {
		file, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err != nil {
			_ = file.Close()
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		var digest [sha256.Size]byte
		copy(digest[:], hash.Sum(nil))
		snapshot[path] = digest
	}
	for _, path := range configDirectories {
		digest, exists, err := configDirectorySnapshot(path)
		if err != nil {
			return nil, err
		}
		if exists {
			snapshot[path] = digest
		}
	}
	return snapshot, nil
}

func configDirectorySnapshot(path string) ([sha256.Size]byte, bool, error) {
	var digest [sha256.Size]byte
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return digest, false, nil
	}
	if err != nil {
		return digest, false, err
	}
	target := ""
	targetMode := os.FileMode(0)
	if info.Mode()&os.ModeSymlink != 0 {
		target, err = os.Readlink(path)
		if err != nil {
			return digest, false, err
		}
		resolved, statErr := os.Stat(path)
		if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
			return digest, false, statErr
		}
		if statErr == nil {
			targetMode = resolved.Mode()
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%o:%s:%o", info.Mode().Type(), info.Mode().Perm(), target, targetMode)))
	copy(digest[:], sum[:])
	return digest, true, nil
}

func watchDropInFiles(configDir string) ([]string, error) {
	dir := filepath.Join(configDir, "server.d")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		info, statErr := os.Stat(dir)
		if statErr == nil && !info.IsDir() {
			return nil, nil
		}
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths, nil
}

func equalFileSnapshots(a, b map[string][sha256.Size]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for path, digest := range a {
		if b[path] != digest {
			return false
		}
	}
	return true
}

func changedFilePaths(a, b map[string][sha256.Size]byte) []string {
	paths := make(map[string]struct{}, len(a)+len(b))
	for path := range a {
		paths[path] = struct{}{}
	}
	for path := range b {
		paths[path] = struct{}{}
	}
	changed := make([]string, 0)
	for path := range paths {
		if before, existsBefore := a[path]; !existsBefore {
			changed = append(changed, path)
		} else if after, existsAfter := b[path]; !existsAfter || before != after {
			changed = append(changed, path)
		}
	}
	sort.Strings(changed)
	return changed
}

func mergeChangedFilePaths(a, b []string) []string {
	paths := make(map[string]struct{}, len(a)+len(b))
	for _, path := range a {
		paths[path] = struct{}{}
	}
	for _, path := range b {
		paths[path] = struct{}{}
	}
	merged := make([]string, 0, len(paths))
	for path := range paths {
		merged = append(merged, path)
	}
	sort.Strings(merged)
	return merged
}
