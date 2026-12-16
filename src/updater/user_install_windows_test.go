//go:build windows

package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReadWindowsRollbackMarkersReturnsValidatedRecords(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := RollbackUpdateResult{PreviousVersion: "v1.2.2", AttemptedVersion: "v1.2.3", FailureStage: "readiness", Reason: "candidate did not reach local readiness"}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	path, err := WindowsRollbackMarkerPath(dataDir, want.AttemptedVersion)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadWindowsRollbackMarkers(dataDir)
	if err != nil {
		t.Fatalf("ReadWindowsRollbackMarkers() error = %v", err)
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("ReadWindowsRollbackMarkers() = %+v, want [%+v]", got, want)
	}
}

func TestConsumeWindowsUpdateAttemptMarkerIsSingleUse(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, err := WindowsAttemptMarkerPath(dataDir, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("v1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	consumed, err := ConsumeWindowsUpdateAttemptMarker(dataDir, "v1.2.3")
	if err != nil || !consumed {
		t.Fatalf("first consume = %v, %v; want true, nil", consumed, err)
	}
	consumed, err = ConsumeWindowsUpdateAttemptMarker(dataDir, "v1.2.3")
	if err != nil || consumed {
		t.Fatalf("replay consume = %v, %v; want false, nil", consumed, err)
	}
	consumedPath, err := WindowsConsumedAttemptMarkerPath(dataDir, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(consumedPath); err != nil {
		t.Fatalf("consumed marker was not preserved: %v", err)
	}
}

func TestCanUpdateUserBinaryPathRequiresOwnedRegularFileAndWritableDirectory(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "caslink.exe")
	if err := os.WriteFile(executable, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := canUpdateUserBinaryPath(executable); err != nil {
		t.Fatalf("user-owned executable in writable directory was rejected: %v", err)
	}
	if err := canUpdateUserBinaryPath(directory); err == nil {
		t.Fatal("directory was accepted as an executable")
	}
}
