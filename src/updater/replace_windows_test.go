//go:build windows

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceBinaryCopiesCandidateBesideInstallPath(t *testing.T) {
	installDir := t.TempDir()
	sourceDir := t.TempDir()
	currentPath := filepath.Join(installDir, "caslink.exe")
	updatePath := filepath.Join(sourceDir, "caslink.new")
	if err := os.WriteFile(currentPath, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updatePath, []byte("new"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinary(currentPath, updatePath); err != nil {
		t.Fatalf("replaceBinary() error = %v", err)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("installed bytes = %q, want %q", got, "new")
	}
}
