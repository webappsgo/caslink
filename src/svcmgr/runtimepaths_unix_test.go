//go:build !windows

package svcmgr

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathOwnerTreeEnforcesPrivateModesWithoutFollowingSymlinks(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(private, "secret")
	if err := os.WriteFile(file, []byte("private"), 0644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external")
	if err := os.WriteFile(target, []byte("external"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(private, "z-external-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	owner := pathOwner{uid: os.Getuid(), gid: os.Getgid()}
	if err := owner.tree(private, true); err == nil {
		t.Fatal("private tree accepted a symlink that escapes its root")
	}
	for path, want := range map[string]os.FileMode{private: 0700, file: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode(%s) = %04o, want %04o", path, got, want)
		}
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0644 {
		t.Fatalf("external symlink target mode = %04o, want 0644", got)
	}
}

func TestPathOwnerTreeAllowsInternalSymlinksAndProtectsTarget(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "secret")
	if err := os.WriteFile(file, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "secret-link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	owner := pathOwner{uid: os.Getuid(), gid: os.Getgid()}
	if err := owner.tree(root, true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("internal symlink target mode = %04o, want 0600", got)
	}
}

func TestPathOwnerTreeDoesNotTraverseBackupSubdirectory(t *testing.T) {
	root := t.TempDir()
	backup := filepath.Join(root, "backup")
	if err := os.Mkdir(backup, 0755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(backup, "archive")
	if err := os.WriteFile(archive, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	owner := pathOwner{uid: os.Getuid(), gid: os.Getgid()}
	if err := owner.tree(root, false, backup); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("backup archive mode = %04o, want preserved 0600", got)
	}
}

func TestEnforcePrivatePathsFixesExistingModesWithoutRoot(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	databaseDir := filepath.Join(root, "database")
	paths := []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "server.d"), filepath.Join(configDir, "assets"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor", "site"), filepath.Join(dataDir, "i2p"), databaseDir,
	}
	for _, path := range paths {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "private.yml"), []byte("secret"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	serverConfig := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverConfig, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivatePaths(configDir, dataDir, databaseDir, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(paths, filepath.Join(dataDir, "tor")) {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0700 {
			t.Errorf("directory mode(%s) = %04o, want 0700", path, got)
		}
		file := filepath.Join(path, "private.yml")
		if _, err := os.Stat(file); err == nil {
			info, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0600 {
				t.Errorf("file mode(%s) = %04o, want 0600", file, got)
			}
		}
	}
	info, err := os.Stat(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("server.yml mode = %04o, want 0600", got)
	}
}

func TestEnforcePrivatePathsRejectsSensitiveFileSymlinks(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.yml")
	if err := os.WriteFile(target, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivatePaths(configDir, dataDir, filepath.Join(dataDir, "db"), nil); err == nil {
		t.Fatal("sensitive server.yml symlink was accepted")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0644 {
		t.Errorf("external symlink target mode = %04o, want unchanged 0644", got)
	}
}

func TestCheckBackupWritable(t *testing.T) {
	path := t.TempDir()
	if err := CheckBackupWritable(path); err != nil {
		t.Fatalf("writable backup directory rejected: %v", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("write probe left %d entries behind", len(entries))
	}
}

func TestCheckBackupWritableReportsMissingDirectory(t *testing.T) {
	if err := CheckBackupWritable(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing backup directory unexpectedly passed write probe")
	}
}
