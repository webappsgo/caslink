package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupReadErrorIncludesOwnerModeAndRunningIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected-secret.yml")
	if err := os.WriteFile(path, []byte("secret: value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	readErr := backupReadError(path, os.ErrPermission)
	message := readErr.Error()
	for _, expected := range []string{
		path,
		"permission denied",
		"owner " + backupFileOwner(path, info),
		"mode ",
		"running as uid " + backupCurrentUID(),
	} {
		if !strings.Contains(message, expected) {
			t.Errorf("backup read error %q is missing %q", message, expected)
		}
	}
	if !errors.Is(readErr, os.ErrPermission) {
		t.Fatalf("backup read error does not wrap the permission failure: %v", readErr)
	}
}
