package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSQLiteOpensResolvedDatabaseTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic link creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	targetDir := filepath.Join(root, "external")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDir, "server.db")
	link := filepath.Join(root, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	writeDB, readDB, err := openSQLiteHandles(link, &dbMetricsObserver{role: "server"})
	if err != nil {
		t.Fatalf("openSQLiteHandles: %v", err)
	}
	defer func() {
		_ = readDB.Close()
		_ = writeDB.Close()
	}()
	var openedPath string
	if err := writeDB.QueryRow(`PRAGMA database_list`).Scan(new(int), new(string), &openedPath); err != nil {
		t.Fatalf("PRAGMA database_list: %v", err)
	}
	if openedPath != target {
		t.Fatalf("SQLite opened %q, want resolved target %q", openedPath, target)
	}
	if _, err := writeDB.Exec(`CREATE TABLE sidecar_target_check (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("write through resolved SQLite database: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		sidecar := target + suffix
		if _, err := os.Stat(sidecar); err != nil {
			t.Errorf("SQLite sidecar %s is not beside the resolved database target: %v", sidecar, err)
		}
		if _, err := os.Lstat(link + suffix); !os.IsNotExist(err) {
			t.Errorf("SQLite sidecar was created beside the symlink path %s: %v", link+suffix, err)
		}
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatal("SQLite replaced the database file symlink")
	}
	targetInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !targetInfo.Mode().IsRegular() {
		t.Fatalf("SQLite target mode = %s, want regular file", targetInfo.Mode())
	}
}
