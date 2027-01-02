package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunDailyBackupUsesFallbackAndSyncsWhenPrimaryReturns(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	primaryDir := filepath.Join(root, "primary")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(primaryDir, []byte("wrong type"), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{DiskThreshold: 100, RecordDefaultPrimary: true}
	if err := RunDailyBackup(configDir, dataDir, primaryDir, options); err != nil {
		t.Fatalf("RunDailyBackup with unavailable primary: %v", err)
	}
	fallbackDir := filepath.Join(dataDir, "backup")
	fallbackFiles, err := ArchivePaths(primaryDir, dataDir)
	if err != nil {
		t.Fatalf("ArchivePaths after fallback backup: %v", err)
	}
	if len(fallbackFiles) != 1 || filepath.Dir(fallbackFiles[0]) != fallbackDir {
		t.Fatalf("fallback archives = %v, want one archive in %s", fallbackFiles, fallbackDir)
	}
	state, err := readBackupDirectoryState(dataDir)
	if err != nil {
		t.Fatalf("read backup state: %v", err)
	}
	if len(state.Directories) != 1 || state.Directories[0] != fallbackDir {
		t.Fatalf("recorded directories = %v, want fallback %s", state.Directories, fallbackDir)
	}
	if state.Primary != primaryDir {
		t.Fatalf("recorded primary = %q, want %q", state.Primary, primaryDir)
	}
	if _, err := os.Stat(filepath.Join(fallbackDir, backupDirectoryMarker)); err != nil {
		t.Fatalf("fallback marker: %v", err)
	}

	if err := os.Remove(primaryDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(primaryDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := RunDailyBackup(configDir, dataDir, primaryDir, options); err != nil {
		t.Fatalf("RunDailyBackup after primary returns: %v", err)
	}
	for _, name := range []string{"caslink-daily.tar.gz"} {
		if _, err := os.Stat(filepath.Join(primaryDir, name)); err != nil {
			t.Errorf("synced/new primary archive %s: %v", name, err)
		}
	}
	if entries, err := os.ReadDir(fallbackDir); err != nil {
		t.Fatal(err)
	} else {
		for _, entry := range entries {
			if isBackupArchiveName(entry.Name()) {
				t.Errorf("fallback archive %s remained after successful sync", entry.Name())
			}
		}
	}
	state, err = readBackupDirectoryState(dataDir)
	if err != nil {
		t.Fatalf("read updated backup state: %v", err)
	}
	if !backupDirectoryWasUsed(state, primaryDir) {
		t.Fatalf("primary directory %s was not recorded after sync: %v", primaryDir, state.Directories)
	}
	if _, err := os.Stat(filepath.Join(primaryDir, backupDirectoryMarker)); err != nil {
		t.Fatalf("primary marker: %v", err)
	}
}

func TestRunDailyBackupReportsBothUnavailableDirectories(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	primaryDir := filepath.Join(root, "primary")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), primaryDir, filepath.Join(dataDir, "backup")} {
		if err := os.WriteFile(path, []byte("wrong type"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	err := RunDailyBackup(configDir, dataDir, primaryDir, Options{DiskThreshold: 100})
	if err == nil || !strings.Contains(err.Error(), primaryDir) || !strings.Contains(err.Error(), filepath.Join(dataDir, "backup")) {
		t.Fatalf("RunDailyBackup error = %v, want both unavailable paths", err)
	}
}

func TestFindArchiveIncludesFallbackDirectory(t *testing.T) {
	root := t.TempDir()
	primaryDir := filepath.Join(root, "primary")
	dataDir := filepath.Join(root, "data")
	fallbackDir := filepath.Join(dataDir, "backup")
	if err := os.MkdirAll(fallbackDir, 0700); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(fallbackDir, "caslink_backup_2026-12-27.tar.gz")
	if err := os.WriteFile(want, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := FindArchive(primaryDir, dataDir, filepath.Base(want))
	if err != nil {
		t.Fatalf("FindArchive: %v", err)
	}
	if got != want {
		t.Fatalf("archive path = %q, want %q", got, want)
	}
}
