package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestWipeResetDirectoryPreservesNamedPathsAndRemovesSymlinks(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"server.yml", "secrets.yml", "ssl/ca.pem", "server.d/old.yml", "other/data"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create symlink: %v", err)
	}
	keep := map[string]struct{}{"server.yml": {}, "secrets.yml": {}, "ssl": {}}
	if err := wipeResetDirectory(root, keep); err != nil {
		t.Fatalf("wipe reset directory: %v", err)
	}
	for _, name := range []string{"server.yml", "secrets.yml", "ssl/ca.pem"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Errorf("preserved path %s: %v", name, err)
		}
	}
	for _, name := range []string{"server.d", "other", "link"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("reset path %s remains: stat error = %v", name, err)
		}
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("symlink target was changed: %v", err)
	}
}

func TestWipeResetDirectoryPreservesAppPathLinkAndCleansNamedTargetEntry(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "server.d"), []byte("remove"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create app path symlink: %v", err)
	}
	if _, err := wipeResetDirectoryWithLinks(link, map[string]struct{}{}, map[string]struct{}{"server.d": {}}); err != nil {
		t.Fatalf("wipe linked app directory: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil || resolved != target {
		t.Fatalf("app path link was not preserved: resolved %q, error %v", resolved, err)
	}
	if _, err := os.Lstat(filepath.Join(target, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("linked app directory target was not cleaned: %v", err)
	}
}

func TestResetDataDirectoryPreservesDatabaseFilesForCurrentDatabase(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"db/server.db", "db/server.db-wal", "tor/site/hostname", "i2p/site/hostname", "security/geoip/GeoLite2.mmdb"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := wipeResetDirectoryWithLinks(root, resetDataDirectoryKeep(), nil); err != nil {
		t.Fatalf("wipe reset data directory: %v", err)
	}
	for _, name := range []string{"db/server.db", "db/server.db-wal", "tor/site/hostname", "i2p/site/hostname"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Errorf("preserved path %s: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "security")); !os.IsNotExist(err) {
		t.Errorf("stale security data remains: %v", err)
	}
}

func TestResetLinkedDataDirectoryDeletesKnownEntriesAndPreservesOtherComponents(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	for _, name := range []string{"security/geoip/database.mmdb", "db/server.db", "tor/site/hostname", "cli-profile"} {
		path := filepath.Join(target, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(parent, "data")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create app data directory link: %v", err)
	}
	left, err := wipeResetDirectoryWithLinks(link, resetDataDirectoryKeep(), resetDataDirectoryEntries())
	if err != nil {
		t.Fatalf("wipe linked data directory: %v", err)
	}
	if len(left) != 1 || left[0] != filepath.Join(target, "cli-profile") {
		t.Fatalf("unspecified linked entries = %v", left)
	}
	for _, name := range []string{"db/server.db", "tor/site/hostname", "cli-profile"} {
		if _, err := os.Stat(filepath.Join(target, name)); err != nil {
			t.Errorf("preserved path %s: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(target, "security")); !os.IsNotExist(err) {
		t.Errorf("known stale data remains: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil || resolved != target {
		t.Errorf("app data link was not preserved: resolved %q, error %v", resolved, err)
	}
}

func TestWipeResetDirectoriesKeepsCurrentDatabaseAndDeletesResetDatabase(t *testing.T) {
	root := t.TempDir()
	paths := config.ServerPaths{
		Config:   filepath.Join(root, "config"),
		Data:     filepath.Join(root, "data"),
		Database: filepath.Join(root, "data", "db"),
		Cache:    filepath.Join(root, "cache"),
		Log:      filepath.Join(root, "log"),
		Backup:   filepath.Join(root, "backup"),
	}
	for _, name := range []string{
		"config/server.yml", "config/secrets.yml", "config/cli.yml", "config/instance.lock", "config/stale.yml",
		"data/db/server.db", "data/db/server.db-wal", "data/security/geoip/database.mmdb", "data/tor/site/hostname",
		"cache/stale", "log/audit.log", "log/cli.log", "log/server.log", "backup/archive.tar.gz",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	owned := func(string) bool { return true }
	if err := wipeResetDirectoriesWithOwnership(paths, false, owned); err != nil {
		t.Fatalf("wipe while database is current: %v", err)
	}
	for _, name := range []string{"config/server.yml", "config/secrets.yml", "config/cli.yml", "config/instance.lock", "data/db/server.db", "data/db/server.db-wal", "data/tor/site/hostname", "log/audit.log", "log/cli.log"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Errorf("preserved path %s: %v", name, err)
		}
	}
	for _, name := range []string{"config/stale.yml", "data/security", "cache/stale", "log/server.log", "backup/archive.tar.gz"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("stale path %s remains: %v", name, err)
		}
	}
	if err := wipeResetDirectoriesWithOwnership(paths, true, owned); err != nil {
		t.Fatalf("wipe after database reset: %v", err)
	}
	for _, name := range []string{"data/db/server.db", "data/db/server.db-wal"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("reset database path %s remains: %v", name, err)
		}
	}
}

func TestWipeResetLinkedDirectoryKeepsUnspecifiedEntries(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.MkdirAll(filepath.Join(target, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	known := filepath.Join(target, "server.d", "old.yml")
	unknown := filepath.Join(target, "operator-owned")
	if err := os.WriteFile(known, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unknown, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create app path symlink: %v", err)
	}
	left, err := wipeResetDirectoryWithLinks(link, map[string]struct{}{"server.yml": {}}, map[string]struct{}{"server.d": {}})
	if err != nil {
		t.Fatalf("wipe linked app directory: %v", err)
	}
	if len(left) != 1 || left[0] != unknown {
		t.Fatalf("unspecified linked entries = %v, want [%s]", left, unknown)
	}
	if _, err := os.Lstat(filepath.Join(target, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("specified drop-in directory remains: %v", err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("unspecified target entry was removed: %v", err)
	}
}

func TestWipeResetLinkedBackupDirectoryDeletesOnlyNamedArchiveFormats(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "backup-target")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"caslink_backup_2026-12-31.tar.gz",
		"caslink_backup_2026-12-31_235959.tar.gz.enc",
		"caslink-daily.tar.gz",
		"operator-notes.txt",
		"caslink_backup_latest.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(target, name), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(parent, "backup")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create app backup directory link: %v", err)
	}
	left, err := wipeResetBackupDirectoryWithLinks(link)
	if err != nil {
		t.Fatalf("wipe linked backup directory: %v", err)
	}
	if len(left) != 2 {
		t.Fatalf("unspecified linked entries = %v, want 2", left)
	}
	for _, name := range []string{"operator-notes.txt", "caslink_backup_latest.tar.gz"} {
		if _, err := os.Stat(filepath.Join(target, name)); err != nil {
			t.Errorf("unspecified linked entry %q was not preserved: %v", name, err)
		}
	}
	for _, name := range []string{"caslink_backup_2026-12-31.tar.gz", "caslink_backup_2026-12-31_235959.tar.gz.enc", "caslink-daily.tar.gz"} {
		if _, err := os.Lstat(filepath.Join(target, name)); !os.IsNotExist(err) {
			t.Errorf("specified linked backup %q remains: %v", name, err)
		}
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil || resolved != target {
		t.Errorf("app backup link was not preserved: resolved %q, error %v", resolved, err)
	}
}

func TestWipeResetDatabaseDirectoryDeletesLinkedFileTargetAndJournals(t *testing.T) {
	parent := t.TempDir()
	linkDir := filepath.Join(parent, "db")
	if err := os.MkdirAll(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "server.db")
	for _, path := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if err := os.WriteFile(path, []byte("database"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(linkDir, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create database symlink: %v", err)
	}
	if err := wipeResetDatabaseDirectory(linkDir); err != nil {
		t.Fatalf("wipe database directory: %v", err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("database file link was removed: %v", err)
	}
	for _, path := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("linked database target component %s remains: %v", path, err)
		}
	}
}
