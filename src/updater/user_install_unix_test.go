//go:build !windows

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanUpdateUserBinaryRequiresOwnedRegularFileAndDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "caslink")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	withCurrentExecutable(t, func() (string, error) { return binary, nil })
	if err := CanUpdateUserBinary(); err != nil {
		t.Fatalf("owned user binary rejected: %v", err)
	}

	link := filepath.Join(dir, "caslink-link")
	if err := os.Symlink(binary, link); err != nil {
		t.Fatal(err)
	}
	withCurrentExecutable(t, func() (string, error) { return link, nil })
	if err := CanUpdateUserBinary(); err == nil {
		t.Fatal("symlink executable was accepted")
	}

	withCurrentExecutable(t, func() (string, error) { return binary, nil })
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	if err := CanUpdateUserBinary(); err == nil {
		t.Fatal("non-writable executable directory was accepted")
	}
}
