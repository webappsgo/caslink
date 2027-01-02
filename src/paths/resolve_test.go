package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePathFollowsExternalDirectoryLinkAndMissingSuffix(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external", "data")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "app-data")
	if err := os.Symlink(filepath.Join(root, "external"), link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	got, err := ResolveDirectory(filepath.Join(link, "data", "new", "file"))
	if err != nil {
		t.Fatalf("ResolveDirectory: %v", err)
	}
	want := filepath.Join(target, "new", "file")
	if got != want {
		t.Fatalf("resolved path = %q, want %q", got, want)
	}
}

func TestResolveDirectoryFollowsDanglingLinkTarget(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "not-created", "directory")
	link := filepath.Join(root, "app-data")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	got, err := ResolveDirectory(link)
	if err != nil {
		t.Fatalf("ResolveDirectory: %v", err)
	}
	if got != target {
		t.Fatalf("resolved path = %q, want %q", got, target)
	}
}

func TestResolveRegularFileFollowsDanglingLinkTarget(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external", "server.yml")
	link := filepath.Join(root, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	got, err := ResolveRegularFile(link)
	if err != nil {
		t.Fatalf("ResolveRegularFile: %v", err)
	}
	if got != target {
		t.Fatalf("resolved file = %q, want link target %q", got, target)
	}
	if err := os.MkdirAll(filepath.Dir(got), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(got, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	linkInfo, err := os.Lstat(link)
	if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("app file symlink was replaced: info=%v err=%v", linkInfo, err)
	}
}

func TestResolvePathRejectsLinkLoop(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.Symlink(second, first); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if err := os.Symlink(first, second); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	if _, err := ResolvePath(first); err == nil || !strings.Contains(err.Error(), "symbolic links") {
		t.Fatalf("ResolvePath error = %v, want a symbolic-link loop error", err)
	}
}

func TestResolvePathTypeChecksFollowLinks(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDirectory(file); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("ResolveDirectory error = %v, want regular-file type error", err)
	}
	dir := filepath.Join(root, "directory")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked-directory")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if _, err := ResolveRegularFile(link); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("ResolveRegularFile error = %v, want directory type error", err)
	}
}

func TestEnsureDirectoryCreatesMissingPathAndRemovesProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "runtime")
	resolved, err := EnsureDirectory(path)
	if err != nil {
		t.Fatalf("EnsureDirectory: %v", err)
	}
	if resolved != path {
		t.Fatalf("resolved path = %q, want %q", resolved, path)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("created path mode = %s, want directory", info.Mode())
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("write probe left %d files behind", len(entries))
	}
}

func TestEnsureDirectoryLeavesWrongTypeOutsideAppTreeAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDirectory(path); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("EnsureDirectory error = %v, want regular-file type error", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "preserve" {
		t.Fatalf("wrong-type file changed to %q", data)
	}
}

func TestEnsureDirectoryRejectsSymlinkToFile(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external-file")
	link := filepath.Join(root, "app-directory")
	if err := os.WriteFile(target, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if _, err := EnsureDirectory(link); err == nil || !strings.Contains(err.Error(), "must be a directory") {
		t.Fatalf("EnsureDirectory error = %v, want directory type error", err)
	}
	linkInfo, err := os.Lstat(link)
	if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("directory symlink changed: info=%v err=%v", linkInfo, err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "preserve" {
		t.Fatalf("symlink target = %q, err=%v, want preserved file", data, err)
	}
}
