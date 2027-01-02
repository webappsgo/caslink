package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

func wipeResetDirectories(paths config.ServerPaths, databaseWasReset bool) error {
	return wipeResetDirectoriesWithOwnership(paths, databaseWasReset, isAppOwnedResetPath)
}

func wipeResetDirectoriesWithOwnership(paths config.ServerPaths, databaseWasReset bool, isOwned func(string) bool) error {
	configKeep := map[string]struct{}{
		"server.yml": {}, "secrets.yml": {}, "ssl": {}, "tor": {}, "i2p": {},
		"instance.lock": {}, "cli.yml": {}, "cli.lock": {}, "agent.yml": {}, "agent.lock": {}, "token": {},
	}
	dataKeep := resetDataDirectoryKeep()
	logKeep := map[string]struct{}{"audit.log": {}, "audit.log.anchor": {}, "audit": {}, "cli.log": {}, "agent.log": {}}
	configPath := firstPath(paths.ConfigInput, paths.Config)
	type resetDirectory struct {
		path         string
		keep         map[string]struct{}
		linkedDelete map[string]struct{}
		label        string
		owned        bool
	}
	ordered := []resetDirectory{
		{configPath, configKeep, resetConfigDirectoryEntries(), "configuration", false},
		{firstPath(paths.DataInput, paths.Data), dataKeep, resetDataDirectoryEntries(), "data", true},
		{firstPath(paths.CacheInput, paths.Cache), nil, map[string]struct{}{"http": {}, "tmp": {}}, "cache", true},
		{firstPath(paths.LogInput, paths.Log), logKeep, resetLogDirectoryEntries(), "log", true},
		{firstPath(paths.BackupInput, paths.Backup), nil, map[string]struct{}{}, "backup", true},
	}
	if databaseWasReset {
		ordered = append(ordered[:2], append([]resetDirectory{{firstPath(paths.DatabaseInput, paths.Database), nil, resetDatabaseDirectoryEntries(), "database", true}}, ordered[2:]...)...)
	}
	var external []string
	var linkedUnknown []string
	for _, target := range ordered {
		if target.owned && !isOwned(target.path) {
			external = append(external, target.path)
			continue
		}
		var err error
		switch target.label {
		case "database":
			var unknown []string
			unknown, err = wipeResetDatabaseDirectoryWithLinks(target.path, target.linkedDelete)
			linkedUnknown = append(linkedUnknown, unknown...)
		case "backup":
			var unknown []string
			unknown, err = wipeResetBackupDirectoryWithLinks(target.path)
			linkedUnknown = append(linkedUnknown, unknown...)
		default:
			var unknown []string
			unknown, err = wipeResetDirectoryWithLinks(target.path, target.keep, target.linkedDelete)
			linkedUnknown = append(linkedUnknown, unknown...)
		}
		if err != nil {
			return fmt.Errorf("wipe %s directory: %w", target.label, err)
		}
	}
	if len(external) > 0 {
		fmt.Fprintf(os.Stderr, "WARN reset left configured paths outside the app-owned tree untouched: %s\n", strings.Join(external, ", "))
	}
	if len(linkedUnknown) > 0 {
		fmt.Fprintf(os.Stderr, "WARN reset left unspecified entries in linked app directories untouched: %s\n", strings.Join(linkedUnknown, ", "))
	}
	return nil
}

func resetDataDirectoryKeep() map[string]struct{} {
	return map[string]struct{}{"db": {}, "tor": {}, "i2p": {}}
}

func resetConfigDirectoryEntries() map[string]struct{} {
	return map[string]struct{}{"server.d": {}, "security": {}, "setup_token.txt": {}, "server.yml.bak": {}, "secrets.yml.bak": {}}
}

func resetDataDirectoryEntries() map[string]struct{} {
	return map[string]struct{}{
		"agent": {}, "assets": {}, "backup": {}, "builds": {}, "cli": {}, "exports": {},
		"maintenance-state.json": {}, "restore-skipped": {}, "security": {}, "tasks": {}, "update": {}, "web": {},
	}
}

func resetLogDirectoryEntries() map[string]struct{} {
	return map[string]struct{}{"i2pd.log": {}, "old": {}, "security.log": {}, "server.log": {}, "tor.log": {}}
}

func resetDatabaseDirectoryEntries() map[string]struct{} {
	entries := map[string]struct{}{"agent.db": {}, "cache.db": {}, "previous-connection": {}, "server.db": {}, "users.db": {}}
	for _, name := range []string{"agent.db", "cache.db", "server.db", "users.db"} {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			entries[name+suffix] = struct{}{}
		}
	}
	return entries
}

func firstPath(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func isAppOwnedResetPath(path string) bool {
	return paths.IsAppOwnedPath(path)
}

func wipeResetDirectory(path string, keep map[string]struct{}) error {
	_, err := wipeResetDirectoryWithLinks(path, keep, nil)
	return err
}

func wipeResetDirectoryWithLinks(path string, keep, linkedDelete map[string]struct{}) ([]string, error) {
	return wipeResetDirectoryWithLinkedMatcher(path, keep, linkedDelete, nil)
}

func wipeResetBackupDirectoryWithLinks(path string) ([]string, error) {
	return wipeResetDirectoryWithLinkedMatcher(path, nil, nil, isResetBackupArchiveName)
}

func wipeResetDirectoryWithLinkedMatcher(path string, keep, linkedDelete map[string]struct{}, linkedMatch func(string) bool) ([]string, error) {
	if path == "" {
		return nil, errors.New("directory path is empty")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	linked := info.Mode()&os.ModeSymlink != 0
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("resolve app directory link %s: %w", path, err)
		}
		info, err = os.Stat(resolved)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("app directory link target is not a directory: %s", path)
		}
		path = resolved
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("path is not a directory: %s", path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var unknown []string
	for _, entry := range entries {
		if _, preserved := keep[entry.Name()]; preserved {
			continue
		}
		if linked {
			_, explicitlyNamed := linkedDelete[entry.Name()]
			if !explicitlyNamed && (linkedMatch == nil || !linkedMatch(entry.Name())) {
				unknown = append(unknown, filepath.Join(path, entry.Name()))
				continue
			}
		}
		childPath := filepath.Join(path, entry.Name())
		if err := os.RemoveAll(childPath); err != nil {
			return unknown, fmt.Errorf("remove %s: %w", childPath, err)
		}
	}
	return unknown, nil
}

func isResetBackupArchiveName(name string) bool {
	if name == "caslink-daily.tar.gz" || name == "caslink-daily.tar.gz.enc" {
		return true
	}
	if !strings.HasPrefix(name, "caslink_backup_") {
		return false
	}
	base := strings.TrimSuffix(name, ".enc")
	if !strings.HasSuffix(base, ".tar.gz") {
		return false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(base, "caslink_backup_"), ".tar.gz")
	for _, layout := range []string{"2006-01-02", "2006-01-02_150405"} {
		if _, err := time.Parse(layout, stamp); err == nil {
			return true
		}
	}
	return false
}

func wipeResetDatabaseDirectory(path string) error {
	_, err := wipeResetDatabaseDirectoryWithLinks(path, resetDatabaseDirectoryEntries())
	return err
}

func wipeResetDatabaseDirectoryWithLinks(path string, linkedDelete map[string]struct{}) ([]string, error) {
	if path == "" {
		return nil, errors.New("directory path is empty")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	linked := info.Mode()&os.ModeSymlink != 0
	if linked {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("resolve database directory link %s: %w", path, err)
		}
		info, err = os.Stat(resolved)
		if err != nil {
			return nil, err
		}
		path = resolved
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("path is not a directory: %s", path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var unknown []string
	for _, entry := range entries {
		if _, explicitlyNamed := linkedDelete[entry.Name()]; linked && !explicitlyNamed {
			unknown = append(unknown, filepath.Join(path, entry.Name()))
			continue
		}
		childPath := filepath.Join(path, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 && strings.HasSuffix(strings.ToLower(entry.Name()), ".db") {
			if err := removeLinkedDatabaseTarget(childPath); err != nil {
				return unknown, fmt.Errorf("remove linked database target %s: %w", childPath, err)
			}
			continue
		}
		if err := os.RemoveAll(childPath); err != nil {
			return unknown, fmt.Errorf("remove %s: %w", childPath, err)
		}
	}
	return unknown, nil
}

func removeLinkedDatabaseTarget(link string) error {
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			value, readErr := os.Readlink(link)
			if readErr != nil {
				return readErr
			}
			if filepath.IsAbs(value) {
				target = filepath.Clean(value)
			} else {
				target = filepath.Clean(filepath.Join(filepath.Dir(link), value))
			}
		} else {
			return err
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		path := target + suffix
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
