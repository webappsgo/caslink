package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/paths"
)

const backupDirectoryMarker = ".caslink-backup"
const backupDirectoryProbeTimeout = 30 * time.Second

type backupDirectoryState struct {
	Primary     string   `json:"primary,omitempty"`
	Directories []string `json:"directories,omitempty"`
}

func backupFallbackDirectory(dataDir string) string {
	return filepath.Join(dataDir, "backup")
}

func backupStatePath(dataDir string) string {
	return filepath.Join(dataDir, "backup.state")
}

func readBackupDirectoryState(dataDir string) (backupDirectoryState, error) {
	var state backupDirectoryState
	data, err := os.ReadFile(backupStatePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, fmt.Errorf("read backup directory state: %w", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return backupDirectoryState{}, fmt.Errorf("parse backup directory state: %w", err)
	}
	return state, nil
}

func backupDirectoryWasUsed(state backupDirectoryState, dir string) bool {
	clean := filepath.Clean(dir)
	for _, recorded := range state.Directories {
		if filepath.Clean(recorded) == clean {
			return true
		}
	}
	return false
}

func backupDirectoryAvailable(dir string, state backupDirectoryState) (string, error) {
	type directoryResult struct {
		path string
		err  error
	}
	result := make(chan directoryResult, 1)
	go func() {
		resolved, err := paths.EnsureDirectory(dir)
		if err == nil && backupDirectoryWasUsed(state, resolved) {
			marker := filepath.Join(resolved, backupDirectoryMarker)
			info, statErr := os.Lstat(marker)
			if statErr != nil {
				err = fmt.Errorf("backup directory marker %s is unavailable: %w", marker, statErr)
			} else if !info.Mode().IsRegular() {
				err = fmt.Errorf("backup directory marker %s is not a regular file", marker)
			}
		}
		result <- directoryResult{path: resolved, err: err}
	}()
	timer := time.NewTimer(backupDirectoryProbeTimeout)
	defer timer.Stop()
	select {
	case check := <-result:
		return check.path, check.err
	case <-timer.C:
		return "", fmt.Errorf("backup directory %s did not pass its write probe within %s", dir, backupDirectoryProbeTimeout)
	}
}

func selectBackupDirectory(primaryDir, dataDir string) (string, string, error) {
	if strings.TrimSpace(primaryDir) == "" || strings.TrimSpace(dataDir) == "" {
		return "", backupFallbackDirectory(dataDir), fmt.Errorf("primary backup directory %q and data directory %q are required", primaryDir, dataDir)
	}
	fallbackDir := backupFallbackDirectory(dataDir)
	state, err := readBackupDirectoryState(dataDir)
	if err != nil {
		return "", fallbackDir, err
	}
	primary, primaryErr := backupDirectoryAvailable(primaryDir, state)
	if primaryErr == nil {
		fallback, fallbackErr := paths.ResolveDirectory(fallbackDir)
		if fallbackErr == nil && filepath.Clean(primary) == filepath.Clean(fallback) {
			return primary, fallbackDir, nil
		}
		if fallbackErr == nil && backupDirectoryWasUsed(state, fallback) {
			fallback, fallbackErr = backupDirectoryAvailable(fallback, state)
			if fallbackErr == nil {
				if syncErr := syncFallbackBackups(primary, fallback, dataDir, &state); syncErr != nil {
					fmt.Fprintf(os.Stderr, "WARN: backup fallback sync from %s to %s failed; local backups are retained: %v\n", fallback, primary, syncErr)
				}
			} else {
				fmt.Fprintf(os.Stderr, "WARN: backup fallback directory %s is unavailable; its backups remain there: %v\n", fallbackDir, fallbackErr)
			}
		}
		return primary, fallbackDir, nil
	}
	fallback, fallbackErr := backupDirectoryAvailable(fallbackDir, state)
	if fallbackErr != nil {
		return "", fallbackDir, fmt.Errorf("primary backup directory %s is unavailable: %v; fallback %s is unavailable: %w", primaryDir, primaryErr, fallbackDir, fallbackErr)
	}
	fmt.Fprintf(os.Stderr, "WARN: primary backup directory %s is unavailable; backups use fallback %s: %v\n", primaryDir, fallback, primaryErr)
	return fallback, fallback, nil
}

func SyncFallbackBackups(primaryDir, dataDir string) error {
	if strings.TrimSpace(primaryDir) == "" || strings.TrimSpace(dataDir) == "" {
		return nil
	}
	state, err := readBackupDirectoryState(dataDir)
	if err != nil {
		return err
	}
	fallbackPath, err := paths.ResolveDirectory(backupFallbackDirectory(dataDir))
	if err != nil || !backupDirectoryWasUsed(state, fallbackPath) {
		return nil
	}
	primary, err := backupDirectoryAvailable(primaryDir, state)
	if err != nil {
		return nil
	}
	fallback, err := backupDirectoryAvailable(fallbackPath, state)
	if err != nil {
		return err
	}
	return syncFallbackBackups(primary, fallback, dataDir, &state)
}

func markBackupDirectoryUsed(dataDir, primaryDir, targetDir string, recordPrimary bool) error {
	marker := filepath.Join(targetDir, backupDirectoryMarker)
	info, err := os.Lstat(marker)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("backup directory marker %s is not a regular file", marker)
	}
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(createErr, os.ErrExist) {
			info, createErr = os.Lstat(marker)
			if createErr == nil && !info.Mode().IsRegular() {
				return fmt.Errorf("backup directory marker %s is not a regular file", marker)
			}
		} else if createErr != nil {
			return fmt.Errorf("create backup directory marker %s: %w", marker, createErr)
		} else if closeErr := file.Close(); closeErr != nil {
			return fmt.Errorf("close backup directory marker %s: %w", marker, closeErr)
		}
	} else if err != nil {
		return fmt.Errorf("inspect backup directory marker %s: %w", marker, err)
	}
	if err := os.Chmod(marker, 0600); err != nil {
		return fmt.Errorf("protect backup directory marker %s: %w", marker, err)
	}
	state, err := readBackupDirectoryState(dataDir)
	if err != nil {
		return err
	}
	if recordPrimary && state.Primary == "" {
		state.Primary = filepath.Clean(primaryDir)
	}
	targetDir = filepath.Clean(targetDir)
	if !backupDirectoryWasUsed(state, targetDir) {
		state.Directories = append(state.Directories, targetDir)
		sort.Strings(state.Directories)
	}
	return writeBackupDirectoryState(dataDir, state)
}

func writeBackupDirectoryState(dataDir string, state backupDirectoryState) error {
	resolvedDataDir, err := paths.ResolveDirectory(dataDir)
	if err != nil {
		return fmt.Errorf("resolve backup state directory: %w", err)
	}
	if err := os.MkdirAll(resolvedDataDir, 0750); err != nil {
		return fmt.Errorf("create backup state directory %s: %w", resolvedDataDir, err)
	}
	statePath, err := paths.ResolveRegularFile(backupStatePath(resolvedDataDir))
	if err != nil {
		return fmt.Errorf("resolve backup directory state: %w", err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode backup directory state: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(statePath), ".backup-state-*")
	if err != nil {
		return fmt.Errorf("stage backup directory state %s: %w", statePath, err)
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect staged backup directory state %s: %w", tempPath, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write staged backup directory state %s: %w", tempPath, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync staged backup directory state %s: %w", tempPath, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close staged backup directory state %s: %w", tempPath, err)
	}
	if err := os.Rename(tempPath, statePath); err != nil {
		return fmt.Errorf("install backup directory state %s: %w", statePath, err)
	}
	directory, err := os.Open(filepath.Dir(statePath))
	if err != nil {
		return fmt.Errorf("open backup directory state parent: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync backup directory state parent: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close backup directory state parent: %w", err)
	}
	return nil
}

func syncFallbackBackups(primaryDir, fallbackDir, dataDir string, state *backupDirectoryState) error {
	entries, err := os.ReadDir(fallbackDir)
	if err != nil {
		return fmt.Errorf("read fallback directory: %w", err)
	}
	archives := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !isBackupArchiveName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect fallback archive %s: %w", entry.Name(), err)
		}
		if info.Mode().IsRegular() {
			archives = append(archives, filepath.Join(fallbackDir, entry.Name()))
		}
	}
	sort.Slice(archives, func(i, j int) bool {
		return backupSyncOrder(filepath.Base(archives[i])) < backupSyncOrder(filepath.Base(archives[j]))
	})
	for _, source := range archives {
		destination := filepath.Join(primaryDir, filepath.Base(source))
		if err := syncBackupFile(source, destination); err != nil {
			return err
		}
		if err := os.Remove(source); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove synced fallback archive %s: %w", source, err)
		}
	}
	if len(archives) == 0 {
		return nil
	}
	if err := markBackupDirectoryUsed(dataDir, primaryDir, primaryDir, false); err != nil {
		return fmt.Errorf("record primary backup directory after sync: %w", err)
	}
	updated, err := readBackupDirectoryState(dataDir)
	if err != nil {
		return err
	}
	*state = updated
	return nil
}

func backupSyncOrder(name string) int {
	if strings.Contains(name, "-daily.") || strings.Contains(name, "-hourly.") {
		return 1
	}
	return 0
}

func syncBackupFile(source, destination string) error {
	sourceInfo, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("inspect fallback archive %s: %w", source, err)
	}
	if !sourceInfo.Mode().IsRegular() {
		return fmt.Errorf("fallback archive %s is not a regular file", source)
	}
	if destinationInfo, statErr := os.Stat(destination); statErr == nil && destinationInfo.ModTime().After(sourceInfo.ModTime()) {
		return nil
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("inspect primary archive %s: %w", destination, statErr)
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open fallback archive %s: %w", source, err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.CreateTemp(filepath.Dir(destination), ".backup-sync-*")
	if err != nil {
		return fmt.Errorf("stage primary archive %s: %w", destination, err)
	}
	tempPath := output.Name()
	defer func() { _ = os.Remove(tempPath) }()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(output, hash), input); err != nil {
		_ = output.Close()
		return fmt.Errorf("copy fallback archive %s: %w", source, err)
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return fmt.Errorf("sync staged primary archive %s: %w", tempPath, err)
	}
	if err := output.Chmod(0600); err != nil {
		_ = output.Close()
		return fmt.Errorf("protect staged primary archive %s: %w", tempPath, err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("close staged primary archive %s: %w", tempPath, err)
	}
	checksum := hex.EncodeToString(hash.Sum(nil))
	stagedChecksum, err := backupFileSHA256(tempPath)
	if err != nil || checksum != stagedChecksum {
		return fmt.Errorf("verify staged primary archive %s: checksum mismatch", tempPath)
	}
	if err := os.Chtimes(tempPath, sourceInfo.ModTime(), sourceInfo.ModTime()); err != nil {
		return fmt.Errorf("preserve fallback archive timestamp %s: %w", tempPath, err)
	}
	if err := os.Rename(tempPath, destination); err != nil {
		return fmt.Errorf("install primary archive %s: %w", destination, err)
	}
	directory, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return fmt.Errorf("open primary backup directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync primary backup directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close primary backup directory: %w", err)
	}
	return nil
}

func backupFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func ArchivePaths(primaryDir, dataDir string) ([]string, error) {
	directories := []string{primaryDir, backupFallbackDirectory(dataDir)}
	byName := make(map[string]string)
	readable := false
	var firstErr error
	for _, dir := range directories {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		resolved, err := paths.ResolveDirectory(dir)
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		entries, err := os.ReadDir(resolved)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		readable = true
		for _, entry := range entries {
			if entry.IsDir() || !isBackupArchiveName(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			path := filepath.Join(resolved, entry.Name())
			previous := byName[entry.Name()]
			if previous == "" {
				byName[entry.Name()] = path
				continue
			}
			previousInfo, statErr := os.Stat(previous)
			if statErr != nil || info.ModTime().After(previousInfo.ModTime()) {
				byName[entry.Name()] = path
			}
		}
	}
	if !readable && firstErr != nil {
		return nil, fmt.Errorf("no backup directory could be read: %w", firstErr)
	}
	result := make([]string, 0, len(byName))
	for _, path := range byName {
		result = append(result, path)
	}
	sort.Slice(result, func(i, j int) bool { return filepath.Base(result[i]) > filepath.Base(result[j]) })
	return result, nil
}

func ArchiveDirectories(primaryDir, dataDir string) ([]string, error) {
	directories := []string{primaryDir, backupFallbackDirectory(dataDir)}
	result := make([]string, 0, len(directories))
	seen := make(map[string]struct{}, len(directories))
	var firstErr error
	for _, dir := range directories {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		resolved, err := paths.ResolveDirectory(dir)
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		if _, ok := seen[resolved]; ok {
			continue
		}
		entries, err := os.ReadDir(resolved)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !isBackupArchiveName(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err == nil && info.Mode().IsRegular() {
				seen[resolved] = struct{}{}
				result = append(result, resolved)
				break
			}
		}
	}
	if len(result) == 0 && firstErr != nil {
		return nil, fmt.Errorf("no backup directory could be read: %w", firstErr)
	}
	sort.Strings(result)
	return result, nil
}

func FindArchive(primaryDir, dataDir, name string) (string, error) {
	if !isBackupArchiveName(name) || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") {
		return "", os.ErrNotExist
	}
	archives, err := ArchivePaths(primaryDir, dataDir)
	if err != nil {
		return "", err
	}
	for _, archive := range archives {
		if filepath.Base(archive) == name {
			return archive, nil
		}
	}
	return "", os.ErrNotExist
}

func isBackupArchiveName(name string) bool {
	return strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc")
}
