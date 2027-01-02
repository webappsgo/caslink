package updater

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPendingUpdateRecordRoundTripIsPrivate(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "caslink")
	path := PendingUpdatePath(binary)
	record := PendingUpdateRecord{PreviousVersion: "1.2.2", AttemptedVersion: "1.2.3", Attempt: "1.2.3", InstallPath: binary, OriginalMode: 0o755}
	if err := WritePendingUpdate(path, record); err != nil {
		t.Fatalf("WritePendingUpdate() error = %v", err)
	}
	got, err := ReadPendingUpdate(path)
	if err != nil {
		t.Fatalf("ReadPendingUpdate() error = %v", err)
	}
	if got != record {
		t.Fatalf("ReadPendingUpdate() = %+v, want %+v", got, record)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("pending record mode = %o, want 600", info.Mode().Perm())
		}
	}
}

func TestStagedUpdateFailurePersistsAndValidatesVersion(t *testing.T) {
	dataDir := t.TempDir()
	want := StagedUpdateFailure{Version: "v1.2.3", FailureStage: "checksum", Reason: "staged update failed verification"}
	if err := WriteStagedUpdateFailure(dataDir, want); err != nil {
		t.Fatalf("WriteStagedUpdateFailure() error = %v", err)
	}
	got, err := ReadStagedUpdateFailure(dataDir)
	if err != nil {
		t.Fatalf("ReadStagedUpdateFailure() error = %v", err)
	}
	if got != want {
		t.Fatalf("ReadStagedUpdateFailure() = %+v, want %+v", got, want)
	}
	if err := WriteStagedUpdateFailure(dataDir, StagedUpdateFailure{Version: "../candidate", FailureStage: "checksum", Reason: "failed"}); err == nil {
		t.Fatal("WriteStagedUpdateFailure() accepted an unsafe release version")
	}
}

func TestRollbackRestoreFailureDeliveryPhasesPersist(t *testing.T) {
	dataDir := t.TempDir()
	want := RollbackRestoreFailure{
		PreviousVersion: "v1.2.2", AttemptedVersion: "v1.2.3",
		FailureStage: "restore_rename", Reason: "previous binary could not be restored",
	}
	if err := WriteRollbackRestoreFailure(dataDir, want); err != nil {
		t.Fatalf("WriteRollbackRestoreFailure() error = %v", err)
	}
	if err := UpdateRollbackRestoreFailureDelivery(dataDir, true, false, false); err != nil {
		t.Fatalf("persist rollback-started audit phase: %v", err)
	}
	if err := UpdateRollbackRestoreFailureDelivery(dataDir, false, true, true); err != nil {
		t.Fatalf("persist rollback-failed and notification phases: %v", err)
	}
	got, err := ReadRollbackRestoreFailure(dataDir)
	if err != nil {
		t.Fatalf("ReadRollbackRestoreFailure() error = %v", err)
	}
	if got.PreviousVersion != want.PreviousVersion || got.AttemptedVersion != want.AttemptedVersion || got.FailureStage != want.FailureStage || !got.RollbackStartedAudit || !got.RollbackFailedAudit || !got.NotificationSent {
		t.Fatalf("rollback failure state = %+v, want all delivery phases persisted", got)
	}
}

func TestPendingUpdateRejectsInvalidVersionAndMalformedRecord(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "pending.json")
	if err := WritePendingUpdate(path, PendingUpdateRecord{PreviousVersion: "old", AttemptedVersion: "../candidate", InstallPath: filepath.Join(root, "caslink")}); err == nil {
		t.Fatal("WritePendingUpdate() accepted a path traversal version")
	}
	if err := os.WriteFile(path, []byte(`{"previous_version":"old","attempted_version":"../candidate","install_path":"/bin/caslink"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPendingUpdate(path); err == nil {
		t.Fatal("ReadPendingUpdate() accepted a path traversal version")
	}
}

func TestReadyMarkerMustContainMatchingVersion(t *testing.T) {
	root := t.TempDir()
	if err := WriteReadyMarker(root, "1.2.3"); err != nil {
		t.Fatalf("WriteReadyMarker() error = %v", err)
	}
	if ready, err := HasReadyMarker(root, "1.2.3"); err != nil || !ready {
		t.Fatalf("HasReadyMarker() = %t, %v; want true, nil", ready, err)
	}
	path, _ := ReadyMarkerPath(root, "1.2.3")
	if err := os.WriteFile(path, []byte("1.2.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready, err := HasReadyMarker(root, "1.2.3"); err != nil || ready {
		t.Fatalf("mismatched HasReadyMarker() = %t, %v; want false, nil", ready, err)
	}
}

func TestUpdateAttemptMarkerCanBeConsumedOnlyOnce(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	uid := CurrentUpdateUserID()
	if err := WriteUpdateAttemptMarker(dataDir, "1.2.3", uid); err != nil {
		t.Fatalf("WriteUpdateAttemptMarker() error = %v", err)
	}
	consumed, err := ConsumeUpdateAttemptMarker(dataDir, "1.2.3", uid)
	if err != nil || !consumed {
		t.Fatalf("first ConsumeUpdateAttemptMarker() = %t, %v; want true, nil", consumed, err)
	}
	consumed, err = ConsumeUpdateAttemptMarker(dataDir, "1.2.3", uid)
	if err != nil || consumed {
		t.Fatalf("second ConsumeUpdateAttemptMarker() = %t, %v; want false, nil", consumed, err)
	}
}

func TestFinalizePendingUpdateRequiresMatchingReadyAndCleansState(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "caslink")
	previous := PreviousBinaryPath(binary)
	if err := os.WriteFile(previous, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(PendingUpdatePath(binary), PendingUpdateRecord{PreviousVersion: "1.2.2", AttemptedVersion: "1.2.3", InstallPath: binary}); err != nil {
		t.Fatal(err)
	}
	if err := FinalizePendingUpdate(binary, dataDir); err == nil {
		t.Fatal("FinalizePendingUpdate() succeeded without readiness")
	}
	if err := WriteReadyMarker(dataDir, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := FinalizePendingUpdate(binary, dataDir); err != nil {
		t.Fatalf("FinalizePendingUpdate() error = %v", err)
	}
	for _, path := range []string{PendingUpdatePath(binary), previous} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("transaction state %q remains (stat error %v)", path, err)
		}
	}
	marker, _ := ReadyMarkerPath(dataDir, "1.2.3")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("readiness marker remains (stat error %v)", err)
	}
}

func TestRollbackPendingUpdateRestoresPreviousAndRetainsOnInvalidState(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "caslink")
	previous := PreviousBinaryPath(binary)
	if err := os.WriteFile(binary, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previous, []byte("previous"), 0o751); err != nil {
		t.Fatal(err)
	}
	record := PendingUpdateRecord{PreviousVersion: "1.2.2", AttemptedVersion: "1.2.3", InstallPath: binary}
	if err := WritePendingUpdate(PendingUpdatePath(binary), record); err != nil {
		t.Fatal(err)
	}
	if err := WriteReadyMarker(dataDir, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackPendingUpdate(binary, dataDir); err == nil {
		t.Fatal("RollbackPendingUpdate() rolled back a ready candidate")
	}
	if _, err := os.Stat(PendingUpdatePath(binary)); err != nil {
		t.Fatalf("pending state was not retained after refusing ready rollback: %v", err)
	}
	marker, _ := ReadyMarkerPath(dataDir, "1.2.3")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackPendingUpdate(binary, dataDir); err != nil {
		t.Fatalf("RollbackPendingUpdate() error = %v", err)
	}
	got, err := os.ReadFile(binary)
	if err != nil || string(got) != "previous" {
		t.Fatalf("restored binary = %q, %v; want previous", got, err)
	}
	if _, err := os.Stat(PendingUpdatePath(binary)); !os.IsNotExist(err) {
		t.Errorf("pending record remains after rollback (stat error %v)", err)
	}
	if _, err := os.Stat(previous); !os.IsNotExist(err) {
		t.Errorf("previous path remains after rollback (stat error %v)", err)
	}
	result, err := ReadRollbackUpdateResult(dataDir)
	if err != nil {
		t.Fatalf("ReadRollbackUpdateResult() error = %v", err)
	}
	if result.PreviousVersion != "1.2.2" || result.AttemptedVersion != "1.2.3" || result.FailureStage != "readiness" || result.Reason == "" {
		t.Fatalf("rollback result = %+v, want version-scoped readiness failure", result)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(RollbackUpdateResultPath(dataDir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("rollback result mode = %o, want 600", info.Mode().Perm())
		}
	}
}

func TestApplyStagedUpdatePreservesPreviousAndStagesPendingRecord(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "bin", "caslink")
	staged := filepath.Join(dataDir, "update", "caslink.new")
	if err := os.MkdirAll(filepath.Dir(binary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("old"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedUpdate(binary, staged, dataDir, "1.2.2", "1.2.3"); err != nil {
		t.Fatalf("ApplyStagedUpdate() error = %v", err)
	}
	installed, err := os.ReadFile(binary)
	if err != nil || string(installed) != "new" {
		t.Fatalf("installed binary = %q, %v; want new candidate", installed, err)
	}
	previous, err := os.ReadFile(PreviousBinaryPath(binary))
	if err != nil || string(previous) != "old" {
		t.Fatalf("previous binary = %q, %v; want old candidate", previous, err)
	}
	info, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o750 {
		got := info.Mode().Perm()
		t.Errorf("candidate mode = %o, want original mode 750", got)
	}
	record, err := ReadPendingUpdate(PendingUpdatePath(binary))
	if err != nil {
		t.Fatalf("ReadPendingUpdate() error = %v", err)
	}
	if record.PreviousVersion != "1.2.2" || record.AttemptedVersion != "1.2.3" || record.Attempt != "1.2.3" || record.InstallPath != binary {
		t.Errorf("pending record = %+v, unexpected transaction metadata", record)
	}
	if ready, err := HasReadyMarker(dataDir, "1.2.3"); err != nil || ready {
		t.Errorf("stale readiness marker status = %t, %v; want false, nil", ready, err)
	}
}
