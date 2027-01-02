package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResetDataHasStoredFile(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if found, err := resetDataHasStoredFile(dataDir); err != nil || found {
		t.Fatalf("empty data directory = (%t, %v), want (false, nil)", found, err)
	}
	file := filepath.Join(dataDir, "assets", "branding.png")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("image"), 0600); err != nil {
		t.Fatal(err)
	}
	if found, err := resetDataHasStoredFile(dataDir); err != nil || !found {
		t.Fatalf("data directory with stored file = (%t, %v), want (true, nil)", found, err)
	}
}

func TestResetDataHasStoredFileDoesNotFollowNestedSymlinks(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	target := filepath.Join(root, "external")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "outside.dat"), []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dataDir, "linked")); err != nil {
		t.Skipf("create nested data symlink: %v", err)
	}
	if found, err := resetDataHasStoredFile(dataDir); err != nil || !found {
		t.Fatalf("data directory with symlink entry = (%t, %v), want (true, nil)", found, err)
	}
	if _, err := os.Stat(filepath.Join(target, "outside.dat")); err != nil {
		t.Fatalf("symlink target was modified: %v", err)
	}
}

func TestResetDataHasStoredFileFollowsAppDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "data-target")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "stored.dat"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "data")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create app data directory symlink: %v", err)
	}
	if found, err := resetDataHasStoredFile(link); err != nil || !found {
		t.Fatalf("symlinked data directory with stored file = (%t, %v), want (true, nil)", found, err)
	}
}
