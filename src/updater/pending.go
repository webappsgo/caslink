package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// PendingUpdateRecord describes an elevated replacement that has not yet
// passed its first readiness check.
type PendingUpdateRecord struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	Attempt          string `json:"attempt,omitempty"`
	InstallPath      string `json:"install_path"`
	OriginalMode     uint32 `json:"original_mode"`
	OriginalUID      uint32 `json:"original_uid,omitempty"`
	OriginalGID      uint32 `json:"original_gid,omitempty"`
}

// StagedUpdateFailure records a failed attempt so the same release is not
// staged repeatedly before a newer release is published.
type StagedUpdateFailure struct {
	Version          string `json:"version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
	AuditRecorded    bool   `json:"audit_recorded,omitempty"`
	NotificationSent bool   `json:"notification_sent,omitempty"`
}

// RollbackUpdateResult records only version and failure information needed for
// post-recovery audit and notification; it never contains an install path.
type RollbackUpdateResult struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
}

// RollbackRestoreFailure holds retry-safe audit and notification state when a
// failed candidate cannot be replaced by its preserved previous binary.
type RollbackRestoreFailure struct {
	PreviousVersion      string `json:"previous_version"`
	AttemptedVersion     string `json:"attempted_version"`
	FailureStage         string `json:"failure_stage"`
	Reason               string `json:"reason"`
	RollbackStartedAudit bool   `json:"rollback_started_audit,omitempty"`
	RollbackFailedAudit  bool   `json:"rollback_failed_audit,omitempty"`
	NotificationSent     bool   `json:"notification_sent,omitempty"`
}

// PendingUpdatePath returns the sibling record path required by PART23.
func PendingUpdatePath(binaryPath string) string {
	return binaryPath + ".update-pending.json"
}

// PreviousBinaryPath returns the same-filesystem rollback binary path.
func PreviousBinaryPath(binaryPath string) string {
	return binaryPath + ".previous"
}

// ReadyMarkerPath returns a version-specific readiness marker path.
func ReadyMarkerPath(dataDir, version string) (string, error) {
	if !validUpdateVersion(version) {
		return "", fmt.Errorf("invalid update version %q", version)
	}
	return filepath.Join(dataDir, "update", version+".ready"), nil
}

// WindowsAttemptMarkerPath returns the service-writable one-shot Windows
// update handoff marker for a candidate version.
func WindowsAttemptMarkerPath(dataDir, version string) (string, error) {
	if !validUpdateVersion(version) {
		return "", fmt.Errorf("invalid update version %q", version)
	}
	return filepath.Join(dataDir, "update", version+".attempt"), nil
}

// WindowsConsumedAttemptMarkerPath returns the atomically consumed marker.
func WindowsConsumedAttemptMarkerPath(dataDir, version string) (string, error) {
	path, err := WindowsAttemptMarkerPath(dataDir, version)
	if err != nil {
		return "", err
	}
	return path + ".consumed", nil
}

// WindowsRollbackMarkerPath returns the one-time notification handoff path.
func WindowsRollbackMarkerPath(dataDir, version string) (string, error) {
	if !validUpdateVersion(version) {
		return "", fmt.Errorf("invalid update version %q", version)
	}
	return filepath.Join(dataDir, "update", version+".rolled_back"), nil
}

// RollbackUpdateResultPath returns the private post-recovery event record path.
func RollbackUpdateResultPath(dataDir string) string {
	return filepath.Join(dataDir, "update", "rollback-result.json")
}

// RollbackRestoreFailurePath returns the durable failed-restore handoff path.
func RollbackRestoreFailurePath(dataDir string) string {
	return filepath.Join(dataDir, "update", "rollback-failed.json")
}

// WriteRollbackRestoreFailure atomically records a failed restore while
// preserving the pending update transaction and its backup.
func WriteRollbackRestoreFailure(dataDir string, failure RollbackRestoreFailure) error {
	if !validUpdateVersion(failure.PreviousVersion) || !validUpdateVersion(failure.AttemptedVersion) || !validUpdateVersion(failure.FailureStage) || strings.TrimSpace(failure.Reason) == "" || len(failure.Reason) > 256 {
		return errors.New("rollback restore failure is incomplete")
	}
	path := RollbackRestoreFailurePath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create rollback failure directory: %w", err)
	}
	data, err := json.Marshal(failure)
	if err != nil {
		return fmt.Errorf("encode rollback restore failure: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rollback-failed-*")
	if err != nil {
		return fmt.Errorf("create rollback restore failure record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure rollback restore failure record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write rollback restore failure record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync rollback restore failure record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close rollback restore failure record: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install rollback restore failure record: %w", err)
	}
	return nil
}

// ReadRollbackRestoreFailure reads and validates a failed-restore handoff.
func ReadRollbackRestoreFailure(dataDir string) (RollbackRestoreFailure, error) {
	var failure RollbackRestoreFailure
	data, err := os.ReadFile(RollbackRestoreFailurePath(dataDir))
	if err != nil {
		return failure, err
	}
	if err := json.Unmarshal(data, &failure); err != nil {
		return failure, fmt.Errorf("decode rollback restore failure: %w", err)
	}
	if !validUpdateVersion(failure.PreviousVersion) || !validUpdateVersion(failure.AttemptedVersion) || !validUpdateVersion(failure.FailureStage) || strings.TrimSpace(failure.Reason) == "" || len(failure.Reason) > 256 {
		return failure, errors.New("rollback restore failure is incomplete")
	}
	return failure, nil
}

// UpdateRollbackRestoreFailureDelivery persists completed reporting phases.
func UpdateRollbackRestoreFailureDelivery(dataDir string, startedAudit, failedAudit, notification bool) error {
	failure, err := ReadRollbackRestoreFailure(dataDir)
	if err != nil {
		return fmt.Errorf("read rollback restore failure before delivery update: %w", err)
	}
	failure.RollbackStartedAudit = failure.RollbackStartedAudit || startedAudit
	failure.RollbackFailedAudit = failure.RollbackFailedAudit || failedAudit
	failure.NotificationSent = failure.NotificationSent || notification
	return WriteRollbackRestoreFailure(dataDir, failure)
}

// StagedUpdateFailurePath returns the durable failed-version state path.
func StagedUpdateFailurePath(dataDir string) string {
	return filepath.Join(dataDir, "update", "failed-version.json")
}

// WriteStagedUpdateFailure atomically records a release that failed startup
// verification or replacement.
func WriteStagedUpdateFailure(dataDir string, failure StagedUpdateFailure) error {
	if !validUpdateVersion(failure.Version) || strings.TrimSpace(failure.FailureStage) == "" || strings.TrimSpace(failure.Reason) == "" || len(failure.Reason) > 256 {
		return errors.New("staged update failure is incomplete")
	}
	path := StagedUpdateFailurePath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create staged update state directory: %w", err)
	}
	data, err := json.Marshal(failure)
	if err != nil {
		return fmt.Errorf("encode staged update failure: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".failed-version-*")
	if err != nil {
		return fmt.Errorf("create staged update failure record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure staged update failure record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write staged update failure record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync staged update failure record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged update failure record: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install staged update failure record: %w", err)
	}
	return nil
}

// ReadStagedUpdateFailure reads and validates a pending failed-version record.
func ReadStagedUpdateFailure(dataDir string) (StagedUpdateFailure, error) {
	var failure StagedUpdateFailure
	data, err := os.ReadFile(StagedUpdateFailurePath(dataDir))
	if err != nil {
		return failure, err
	}
	if err := json.Unmarshal(data, &failure); err != nil {
		return failure, fmt.Errorf("decode staged update failure: %w", err)
	}
	if !validUpdateVersion(failure.Version) || strings.TrimSpace(failure.FailureStage) == "" || strings.TrimSpace(failure.Reason) == "" || len(failure.Reason) > 256 {
		return failure, errors.New("staged update failure is incomplete")
	}
	return failure, nil
}

// UpdateStagedUpdateFailureDelivery persists each completed reporting step so
// startup can retry only work that did not finish before the process stopped.
func UpdateStagedUpdateFailureDelivery(dataDir string, auditRecorded, notificationSent bool) error {
	failure, err := ReadStagedUpdateFailure(dataDir)
	if err != nil {
		return fmt.Errorf("read staged update failure before delivery update: %w", err)
	}
	failure.AuditRecorded = failure.AuditRecorded || auditRecorded
	failure.NotificationSent = failure.NotificationSent || notificationSent
	return WriteStagedUpdateFailure(dataDir, failure)
}

// WriteRollbackUpdateResult atomically persists a non-sensitive rollback event.
func WriteRollbackUpdateResult(dataDir string, result RollbackUpdateResult) error {
	if !validUpdateVersion(result.PreviousVersion) || !validUpdateVersion(result.AttemptedVersion) || result.FailureStage == "" || result.Reason == "" || len(result.Reason) > 256 {
		return errors.New("rollback update result is incomplete")
	}
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode rollback update result: %w", err)
	}
	path := RollbackUpdateResultPath(dataDir)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create rollback update result directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".rollback-result-*")
	if err != nil {
		return fmt.Errorf("create rollback update result: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure rollback update result: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write rollback update result: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync rollback update result: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close rollback update result: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install rollback update result: %w", err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		defer func() { _ = dirFile.Close() }()
		if err := dirFile.Sync(); err != nil {
			return fmt.Errorf("sync rollback update result directory: %w", err)
		}
	}
	return nil
}

// ReadRollbackUpdateResult reads and validates a pending rollback event.
func ReadRollbackUpdateResult(dataDir string) (RollbackUpdateResult, error) {
	var result RollbackUpdateResult
	data, err := os.ReadFile(RollbackUpdateResultPath(dataDir))
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("decode rollback update result: %w", err)
	}
	if !validUpdateVersion(result.PreviousVersion) || !validUpdateVersion(result.AttemptedVersion) || result.FailureStage == "" || result.Reason == "" || len(result.Reason) > 256 {
		return result, errors.New("rollback update result is incomplete")
	}
	return result, nil
}

func validUpdateVersion(version string) bool {
	if version == "" || strings.ContainsAny(version, `/\\`) || version == "." || version == ".." {
		return false
	}
	for _, r := range version {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// WritePendingUpdate atomically persists a root-owned caller-supplied record
// with private permissions. The caller must invoke it from the elevated phase.
func WritePendingUpdate(path string, record PendingUpdateRecord) error {
	if record.PreviousVersion == "" || !validUpdateVersion(record.AttemptedVersion) || !filepath.IsAbs(record.InstallPath) {
		return errors.New("pending update record is incomplete")
	}
	if record.Attempt == "" {
		record.Attempt = record.AttemptedVersion
	}
	if record.Attempt != record.AttemptedVersion {
		return errors.New("pending update attempt does not match attempted version")
	}
	if filepath.Clean(record.InstallPath) == "." {
		return errors.New("pending update install path is invalid")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode pending update record: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pending update directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".update-pending-*")
	if err != nil {
		return fmt.Errorf("create pending update record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure pending update record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write pending update record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync pending update record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close pending update record: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install pending update record: %w", err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		defer func() { _ = dirFile.Close() }()
		if err := dirFile.Sync(); err != nil {
			return fmt.Errorf("sync pending update directory: %w", err)
		}
	}
	return nil
}

// ReadPendingUpdate parses and validates the transaction record before any
// recovery action is taken. Unknown or malformed records fail closed.
func ReadPendingUpdate(path string) (PendingUpdateRecord, error) {
	var record PendingUpdateRecord
	data, err := os.ReadFile(path)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, fmt.Errorf("decode pending update record: %w", err)
	}
	if record.PreviousVersion == "" || !validUpdateVersion(record.AttemptedVersion) || record.Attempt != record.AttemptedVersion || !filepath.IsAbs(record.InstallPath) || filepath.Clean(record.InstallPath) == "." {
		return record, errors.New("pending update record is incomplete")
	}
	return record, nil
}

// ApplyStagedUpdate verifies the existing transaction state, copies the
// already-verified staged candidate beside the installed binary, records the
// pending transaction, then atomically moves the old and new binaries. The
// caller must independently verify the release checksum before invoking this
// elevated-only operation.
func ApplyStagedUpdate(binaryPath, stagedPath, dataDir, previousVersion, attemptedVersion string) error {
	if !filepath.IsAbs(binaryPath) {
		return errors.New("installed binary path must be absolute")
	}
	if !filepath.IsAbs(stagedPath) || filepath.Clean(binaryPath) == filepath.Clean(stagedPath) {
		return errors.New("staged update path is invalid")
	}
	recordPath := PendingUpdatePath(binaryPath)
	if _, err := os.Lstat(recordPath); err == nil {
		return errors.New("a previous update is still pending")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect pending update state: %w", err)
	}
	currentInfo, err := os.Lstat(binaryPath)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	if !currentInfo.Mode().IsRegular() {
		return errors.New("installed binary is not a regular file")
	}
	stagedInfo, err := os.Lstat(stagedPath)
	if err != nil {
		return fmt.Errorf("inspect staged binary: %w", err)
	}
	if !stagedInfo.Mode().IsRegular() {
		return errors.New("staged update is not a regular file")
	}
	marker, err := ReadyMarkerPath(dataDir, attemptedVersion)
	if err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	previousPath := PreviousBinaryPath(binaryPath)
	if err := os.Remove(previousPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove finalized previous binary: %w", err)
	}
	candidate, err := os.CreateTemp(filepath.Dir(binaryPath), ".update-candidate-*")
	if err != nil {
		return fmt.Errorf("create same-filesystem update candidate: %w", err)
	}
	candidatePath := candidate.Name()
	defer func() { _ = os.Remove(candidatePath) }()
	if _, err := copyUpdateFile(candidate, stagedPath); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("copy staged update beside installed binary: %w", err)
	}
	if err := preserveBinaryOwner(candidatePath, currentInfo); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("preserve installed binary owner: %w", err)
	}
	if err := candidate.Chmod(currentInfo.Mode().Perm()); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("preserve installed binary mode: %w", err)
	}
	if err := candidate.Sync(); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("sync update candidate: %w", err)
	}
	if err := candidate.Close(); err != nil {
		return fmt.Errorf("close update candidate: %w", err)
	}
	record := PendingUpdateRecord{PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, Attempt: attemptedVersion, InstallPath: binaryPath, OriginalMode: uint32(currentInfo.Mode().Perm())}
	if err := WritePendingUpdate(recordPath, record); err != nil {
		return err
	}
	if err := os.Rename(binaryPath, previousPath); err != nil {
		_ = os.Remove(recordPath)
		return fmt.Errorf("preserve previous installed binary: %w", err)
	}
	if err := os.Rename(candidatePath, binaryPath); err != nil {
		if restoreErr := os.Rename(previousPath, binaryPath); restoreErr != nil {
			return fmt.Errorf("install candidate failed (%v), and previous binary restore failed (%v); pending state retained", err, restoreErr)
		}
		_ = os.Remove(recordPath)
		return fmt.Errorf("install update candidate: %w", err)
	}
	if err := os.Remove(stagedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove staged update after install: %w", err)
	}
	return nil
}

func copyUpdateFile(destination *os.File, sourcePath string) (int64, error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = source.Close() }()
	return io.Copy(destination, source)
}

// WriteReadyMarker records only that a candidate passed local readiness. It
// is not checksum evidence and must never authorize an update replacement.
func WriteReadyMarker(dataDir, version string) error {
	path, err := ReadyMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create update readiness directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ready-*")
	if err != nil {
		return fmt.Errorf("create update readiness marker: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure update readiness marker: %w", err)
	}
	if _, err := tmp.WriteString(version + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update readiness marker: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update readiness marker: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update readiness marker: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install update readiness marker: %w", err)
	}
	return nil
}

// HasReadyMarker returns true only when the marker contents match the pending
// version; a filename alone is not sufficient evidence.
func HasReadyMarker(dataDir, version string) (bool, error) {
	path, err := ReadyMarkerPath(dataDir, version)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read update readiness marker: %w", err)
	}
	return strings.TrimSpace(string(data)) == version, nil
}

// FinalizePendingUpdate removes transaction state only after readiness is
// proven. The pending record is removed before the backup so a crash can
// leave only an inert backup, never a pending transaction without recovery.
func FinalizePendingUpdate(binaryPath, dataDir string) error {
	recordPath := PendingUpdatePath(binaryPath)
	record, err := ReadPendingUpdate(recordPath)
	if err != nil {
		return fmt.Errorf("read pending update before finalization: %w", err)
	}
	if filepath.Clean(record.InstallPath) != filepath.Clean(binaryPath) {
		return errors.New("pending update install path does not match running binary")
	}
	ready, err := HasReadyMarker(dataDir, record.AttemptedVersion)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("pending update has no matching readiness marker")
	}
	if err := os.Remove(recordPath); err != nil {
		return fmt.Errorf("remove finalized pending update record: %w", err)
	}
	if err := os.Remove(PreviousBinaryPath(binaryPath)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove finalized previous binary: %w", err)
	}
	marker, err := ReadyMarkerPath(dataDir, record.AttemptedVersion)
	if err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove finalized readiness marker: %w", err)
	}
	if err := removeWindowsAttemptMarkers(dataDir, record.AttemptedVersion); err != nil {
		return fmt.Errorf("remove finalized Windows update markers: %w", err)
	}
	return nil
}

// RollbackPendingUpdate restores the preserved binary when the attempted
// version did not reach readiness. A failed restore retains the pending
// record and .previous so startup can fail closed for manual recovery.
func RollbackPendingUpdate(binaryPath, dataDir string) (PendingUpdateRecord, error) {
	recordPath := PendingUpdatePath(binaryPath)
	record, err := ReadPendingUpdate(recordPath)
	if err != nil {
		return record, fmt.Errorf("read pending update before rollback: %w", err)
	}
	if filepath.Clean(record.InstallPath) != filepath.Clean(binaryPath) {
		return record, errors.New("pending update install path does not match current binary")
	}
	ready, err := HasReadyMarker(dataDir, record.AttemptedVersion)
	if err != nil {
		return record, err
	}
	if ready {
		return record, errors.New("refusing rollback after matching readiness marker")
	}
	failed := func(stage, reason string, cause error) (PendingUpdateRecord, error) {
		if validUpdateVersion(record.PreviousVersion) && validUpdateVersion(record.AttemptedVersion) {
			if err := WriteRollbackRestoreFailure(dataDir, RollbackRestoreFailure{
				PreviousVersion: record.PreviousVersion, AttemptedVersion: record.AttemptedVersion,
				FailureStage: stage, Reason: reason,
			}); err != nil {
				return record, errors.Join(cause, fmt.Errorf("persist failed rollback report: %w", err))
			}
		}
		return record, cause
	}
	previousPath := PreviousBinaryPath(binaryPath)
	if _, err := os.Stat(previousPath); err != nil {
		return failed("backup_missing", "previous binary could not be restored", fmt.Errorf("previous binary is unavailable; retaining pending state: %w", err))
	}
	failedPath := binaryPath + ".failed"
	if err := os.Remove(failedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed("candidate_cleanup", "previous binary could not be restored", fmt.Errorf("remove stale failed candidate: %w", err))
	}
	if err := os.Rename(binaryPath, failedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed("candidate_rename", "previous binary could not be restored", fmt.Errorf("move unhealthy candidate aside: %w", err))
	}
	if err := os.Rename(previousPath, binaryPath); err != nil {
		if _, statErr := os.Stat(failedPath); statErr == nil {
			if restoreErr := os.Rename(failedPath, binaryPath); restoreErr != nil {
				return failed("restore_rename", "previous binary could not be restored", fmt.Errorf("restore previous binary failed (%v), and candidate could not be put back (%v); pending state retained", err, restoreErr))
			}
		}
		return failed("restore_rename", "previous binary could not be restored", fmt.Errorf("restore previous binary failed; pending state retained: %w", err))
	}
	if err := os.Remove(failedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed("candidate_cleanup", "previous binary was restored but failed candidate remains", fmt.Errorf("remove unhealthy candidate after rollback: %w", err))
	}
	if err := WriteRollbackUpdateResult(dataDir, RollbackUpdateResult{
		PreviousVersion:  record.PreviousVersion,
		AttemptedVersion: record.AttemptedVersion,
		FailureStage:     "readiness",
		Reason:           "candidate did not reach local readiness before rollback",
	}); err != nil {
		return record, err
	}
	if err := os.Remove(recordPath); err != nil {
		return record, fmt.Errorf("remove rolled back pending record: %w", err)
	}
	marker, err := ReadyMarkerPath(dataDir, record.AttemptedVersion)
	if err != nil {
		return record, err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return record, fmt.Errorf("remove failed readiness marker: %w", err)
	}
	if err := removeWindowsAttemptMarkers(dataDir, record.AttemptedVersion); err != nil {
		return record, fmt.Errorf("remove rolled back Windows update markers: %w", err)
	}
	return record, nil
}

func removeWindowsAttemptMarkers(dataDir, version string) error {
	for _, pathFunc := range []func(string, string) (string, error){WindowsAttemptMarkerPath, WindowsConsumedAttemptMarkerPath} {
		path, err := pathFunc(dataDir, version)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
