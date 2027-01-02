package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/caslink/src/server/store"
)

var ErrUserDataRequestNotFound = errors.New("user data request not found")

const userDataRequestColumns = `id,subject_ref,user_id,CASE kind WHEN 'delete' THEN 'deletion' ELSE kind END,status,created_at,updated_at,CASE WHEN kind='delete' AND status='queued' THEN run_after END,finished_at,CASE WHEN kind='export' AND status='ready' THEN run_after END,COALESCE(file_size,0),COALESCE(error_code,'')`

func (s *UserDataService) UserOwnsOrganizations(ctx context.Context, userID int64) (bool, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return false, errors.New("invalid user organization lookup")
	}
	count, err := NewOrgService(s.store).CountOwnedOrgs(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("check user organization ownership: %w", err)
	}
	return count > 0, nil
}

type UserDataRequest struct {
	ID           string     `json:"request_id"`
	SubjectID    string     `json:"-"`
	UserID       int64      `json:"-"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	CoolingUntil *time.Time `json:"cooling_until,omitempty"`
	TerminalAt   *time.Time `json:"terminal_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	ExportSize   int64      `json:"export_size,omitempty"`
	ErrorCode    string     `json:"error_code,omitempty"`
}

type UserDataService struct {
	store           *store.Store
	audit           *AuditService
	billing         *BillingService
	exportMu        sync.RWMutex
	exportDir       string
	profileAssetDir string
	encryptionKey   []byte
}

func NewUserDataService(st *store.Store) *UserDataService { return &UserDataService{store: st} }

func (s *UserDataService) SetAuditService(audit *AuditService) { s.audit = audit }

func (s *UserDataService) SetBillingService(billing *BillingService) { s.billing = billing }

func (s *UserDataService) DailyCleanup(ctx context.Context) error {
	if err := s.CleanupRetention(ctx); err != nil {
		return err
	}
	if err := s.ProcessPrivacyCleanupOutbox(ctx, ""); err != nil {
		return err
	}
	return s.ProcessMaturedModeratorDeletions(ctx)
}

func (s *UserDataService) ConfigureExportStorage(exportDir string, encryptionKey []byte) {
	s.exportMu.Lock()
	s.exportDir = exportDir
	s.encryptionKey = append([]byte(nil), encryptionKey...)
	s.exportMu.Unlock()
}

func (s *UserDataService) exportStorageSnapshot() (string, []byte) {
	if s == nil {
		return "", nil
	}
	s.exportMu.RLock()
	defer s.exportMu.RUnlock()
	return s.exportDir, append([]byte(nil), s.encryptionKey...)
}

func (s *UserDataService) ConfigureProfileAssetDirectory(directory string) {
	s.profileAssetDir = directory
}

func (s *UserDataService) IssueReauthenticationProof(ctx context.Context, userID int64, fingerprint string) (time.Time, error) {
	if s == nil || s.store == nil || userID <= 0 || len(fingerprint) != sha256.Size*2 {
		return time.Time{}, errors.New("invalid reauthentication context")
	}
	randomProof := make([]byte, 32)
	if _, err := rand.Read(randomProof); err != nil {
		return time.Time{}, fmt.Errorf("generate reauthentication proof: %w", err)
	}
	proofHash := sha256.Sum256(randomProof)
	now := time.Now().UTC()
	expires := now.Add(15 * time.Minute)
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user_reauthentication_proofs(user_id,credential_fingerprint,proof_hash,expires_at,created_at) VALUES(?,?,?,?,?) ON CONFLICT(user_id,credential_fingerprint) DO UPDATE SET proof_hash=excluded.proof_hash,expires_at=excluded.expires_at,created_at=excluded.created_at`, userID, fingerprint, hex.EncodeToString(proofHash[:]), expires.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		return err
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("store reauthentication proof: %w", err)
	}
	return expires, nil
}

func (s *UserDataService) ConsumeReauthenticationProof(ctx context.Context, userID int64, fingerprint string) error {
	if s == nil || s.store == nil || userID <= 0 || len(fingerprint) != sha256.Size*2 {
		return errors.New("reauthentication required")
	}
	expired := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var proofHash, expiry string
		err := tx.QueryRowContext(ctx, `SELECT proof_hash,expires_at FROM user_reauthentication_proofs WHERE user_id=? AND credential_fingerprint=?`, userID, fingerprint).Scan(&proofHash, &expiry)
		if err != nil {
			return errors.New("reauthentication required")
		}
		if _, err := hex.DecodeString(proofHash); err != nil {
			return fmt.Errorf("invalid stored reauthentication proof: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_reauthentication_proofs WHERE user_id=? AND credential_fingerprint=?`, userID, fingerprint); err != nil {
			return fmt.Errorf("consume reauthentication proof: %w", err)
		}
		expires, err := time.Parse(time.RFC3339Nano, expiry)
		if err != nil || !time.Now().UTC().Before(expires) {
			expired = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if expired {
		return errors.New("reauthentication required")
	}
	return nil
}

// CreateRequest reuses an active request for the same account and request kind.
func (s *UserDataService) CreateRequest(ctx context.Context, userID int64, kind string) (UserDataRequest, bool, error) {
	request, reused, err := s.createRequest(ctx, userID, kind, "")
	return request, reused, err
}

// CreateDeletionRequest returns a 256-bit status capability only when it
// creates a new request. The database stores only the SHA-256 digest.
func (s *UserDataService) CreateDeletionRequest(ctx context.Context, userID int64) (UserDataRequest, bool, string, error) {
	capabilityBytes := make([]byte, 32)
	if _, err := rand.Read(capabilityBytes); err != nil {
		return UserDataRequest{}, false, "", fmt.Errorf("generate deletion status capability: %w", err)
	}
	capability := base64.RawURLEncoding.EncodeToString(capabilityBytes)
	digest := sha256.Sum256([]byte(capability))
	request, reused, err := s.createRequest(ctx, userID, "deletion", hex.EncodeToString(digest[:]))
	if err != nil || reused {
		return request, reused, "", err
	}
	return request, false, capability, nil
}

func (s *UserDataService) createRequest(ctx context.Context, userID int64, kind, statusCapabilityHash string) (UserDataRequest, bool, error) {
	if s == nil || s.store == nil || userID <= 0 || (kind != "export" && kind != "deletion") {
		return UserDataRequest{}, false, errors.New("invalid user data request")
	}
	now := time.Now().UTC()
	dbKind := privacyRequestKind(kind)
	runAfter := now.Unix()
	if kind == "deletion" {
		runAfter = now.Add(24 * time.Hour).Unix()
	}
	var request UserDataRequest
	reused := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var subjectID string
		err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, userID).Scan(&subjectID)
		if errors.Is(err, sql.ErrNoRows) {
			subjectID = uuid.NewString()
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`, subjectID, userID, now.Unix()); err != nil {
				return fmt.Errorf("create user data subject mapping: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("load user data subject mapping: %w", err)
		}
		err = scanUserDataRequest(tx.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE user_id=? AND kind=? AND status IN ('queued','processing') ORDER BY created_at LIMIT 1`, userID, dbKind), &request)
		if err == nil {
			reused = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("find active user data request: %w", err)
		}
		request = UserDataRequest{ID: uuid.NewString(), SubjectID: subjectID, UserID: userID, Kind: kind, Status: "queued", CreatedAt: now, UpdatedAt: now}
		if kind == "deletion" {
			value := now.Add(24 * time.Hour)
			request.CoolingUntil = &value
		}
		activeKey := subjectID + ":" + dbKind
		_, err = tx.ExecContext(ctx, `INSERT INTO privacy_requests(id,subject_ref,user_id,kind,status,active_key,attempts,run_after,status_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?,?,?)`, request.ID, subjectID, userID, dbKind, request.Status, activeKey, runAfter, nullableStringValue(statusCapabilityHash), now.Unix(), now.Unix())
		if err != nil {
			return fmt.Errorf("create user data request: %w", err)
		}
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_"+kind+"_requested", "queued", 0)
	})
	return request, reused, err
}

func (s *UserDataService) GetRequest(ctx context.Context, userID int64, requestID string) (UserDataRequest, error) {
	if s == nil || s.store == nil || userID <= 0 || requestID == "" {
		return UserDataRequest{}, ErrUserDataRequestNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var request UserDataRequest
	err := scanUserDataRequest(s.store.UsersDB.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND user_id=?`, requestID, userID), &request)
	if errors.Is(err, sql.ErrNoRows) {
		return UserDataRequest{}, ErrUserDataRequestNotFound
	}
	if err != nil {
		return UserDataRequest{}, fmt.Errorf("get user data request: %w", err)
	}
	return request, nil
}

func (s *UserDataService) ListRequests(ctx context.Context, userID int64) ([]UserDataRequest, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return nil, errors.New("invalid user data request owner")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE user_id=? ORDER BY created_at DESC,id DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user data requests: %w", err)
	}
	requests := make([]UserDataRequest, 0)
	for rows.Next() {
		var request UserDataRequest
		if err := scanUserDataRequest(rows, &request); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan user data request: %w", err)
		}
		requests = append(requests, request)
	}
	rowErr := rows.Err()
	closeErr := rows.Close()
	if rowErr != nil || closeErr != nil {
		return nil, errors.Join(rowErr, closeErr)
	}
	return requests, nil
}

func privacyRequestKind(kind string) string {
	if kind == "deletion" {
		return "delete"
	}
	return kind
}

func nullableStringValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type PublicDeletionStatus struct {
	RequestID  string
	Status     string
	TerminalAt time.Time
}

// GetPublicDeletionStatus permits a capability form only after the account
// mapping has been removed and while the terminal request metadata is retained.
func (s *UserDataService) GetPublicDeletionStatus(ctx context.Context, requestID string) (PublicDeletionStatus, error) {
	if s == nil || s.store == nil || !validDataRequestID(requestID) {
		return PublicDeletionStatus{}, ErrUserDataRequestNotFound
	}
	var status PublicDeletionStatus
	var terminalAt, expiresAt sql.NullInt64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,status,finished_at,status_expires_at FROM privacy_requests WHERE id=? AND kind='delete' AND user_id IS NULL AND finished_at IS NOT NULL AND status_hash IS NOT NULL AND status_hash<>''`, requestID).Scan(&status.RequestID, &status.Status, &terminalAt, &expiresAt)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return PublicDeletionStatus{}, ErrUserDataRequestNotFound
	}
	if err != nil {
		return PublicDeletionStatus{}, fmt.Errorf("read public deletion status: %w", err)
	}
	if !expiresAt.Valid || !terminalAt.Valid {
		return PublicDeletionStatus{}, ErrUserDataRequestNotFound
	}
	status.TerminalAt = time.Unix(terminalAt.Int64, 0).UTC()
	if !time.Now().UTC().Before(time.Unix(expiresAt.Int64, 0).UTC()) {
		return PublicDeletionStatus{}, ErrUserDataRequestNotFound
	}
	return status, nil
}

// ConsumeDeletionStatus verifies and consumes the one-time capability.
func (s *UserDataService) ConsumeDeletionStatus(ctx context.Context, requestID, capability string) (string, error) {
	if s == nil || s.store == nil || !validDataRequestID(requestID) || len(capability) != 43 {
		return "", ErrUserDataRequestNotFound
	}
	decoded, err := base64.RawURLEncoding.DecodeString(capability)
	if err != nil || len(decoded) != 32 {
		return "", ErrUserDataRequestNotFound
	}
	digest := sha256.Sum256([]byte(capability))
	encodedDigest := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Unix()
	var status string
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var storedHash string
		var expiresAt sql.NullInt64
		var subjectID string
		if err := tx.QueryRowContext(ctx, `SELECT status,subject_ref,status_hash,status_expires_at FROM privacy_requests WHERE id=? AND kind='delete' AND user_id IS NULL AND finished_at IS NOT NULL AND status_used_at IS NULL`, requestID).Scan(&status, &subjectID, &storedHash, &expiresAt); err != nil {
			return ErrUserDataRequestNotFound
		}
		if !expiresAt.Valid || now >= expiresAt.Int64 || subtle.ConstantTimeCompare([]byte(storedHash), []byte(encodedDigest)) != 1 {
			return ErrUserDataRequestNotFound
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status_hash=NULL,status_used_at=?,updated_at=? WHERE id=? AND status_used_at IS NULL`, now, now, requestID)
		if err != nil {
			return fmt.Errorf("consume deletion status capability: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrUserDataRequestNotFound
		}
		request := UserDataRequest{ID: requestID, SubjectID: subjectID, Kind: "deletion", Status: status}
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_deletion_status_accessed", status, 0)
	})
	if err != nil {
		return "", err
	}
	return status, nil
}

func validDataRequestID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed.String() == value
}

func (s *UserDataService) CancelDeletion(ctx context.Context, userID int64, requestID string) error {
	if s == nil || s.store == nil || userID <= 0 || requestID == "" {
		return ErrUserDataRequestNotFound
	}
	now := time.Now().UTC().Unix()
	capabilityExpires := now + int64((30 * 24 * time.Hour).Seconds())
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var request UserDataRequest
		err := scanUserDataRequest(tx.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND user_id=? AND kind='delete' AND status='queued'`, requestID, userID), &request)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserDataRequestNotFound
		}
		if err != nil {
			return fmt.Errorf("read user data deletion: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='cancelled',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,status_expires_at=CASE WHEN status_hash IS NOT NULL AND status_hash<>'' THEN ? ELSE NULL END WHERE id=? AND user_id=? AND kind='delete' AND status='queued'`, now, now, now, capabilityExpires, requestID, userID); err != nil {
			return fmt.Errorf("cancel user data deletion: %w", err)
		}
		request.Status = "cancelled"
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_deletion_cancelled", "cancelled", 0)
	})
}

var ErrNoPendingUserDataRequest = errors.New("no pending user data request")

func (s *UserDataService) ClaimNextExport(ctx context.Context) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("user data service unavailable")
	}
	var requestID string
	noPending := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if err := requeueStalePrivacyRequests(ctx, tx, now); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT id FROM privacy_requests WHERE kind='export' AND status='queued' AND run_after<=? ORDER BY created_at,id LIMIT 1`, now).Scan(&requestID)
		if errors.Is(err, sql.ErrNoRows) {
			noPending = true
			return nil
		}
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',updated_at=?,attempts=attempts+1,claimed_at=?,claimed_by='privacy-worker' WHERE id=? AND kind='export' AND status='queued'`, now, now, requestID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			noPending = true
			return nil
		}
		var subjectID string
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_requests WHERE id=?`, requestID).Scan(&subjectID); err != nil {
			return err
		}
		return s.recordRequestAudit(ctx, tx, UserDataRequest{ID: requestID, SubjectID: subjectID, Kind: "export"}, "compliance.data_export_processing", "processing", 0)
	})
	if err == nil && noPending {
		return "", ErrNoPendingUserDataRequest
	}
	return requestID, err
}

func (s *UserDataService) ClaimNextDeletion(ctx context.Context) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("user data service unavailable")
	}
	var requestID string
	noPending := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if err := requeueStalePrivacyRequests(ctx, tx, now); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT request.id FROM privacy_requests request JOIN users ON users.id=request.user_id WHERE request.kind='delete' AND request.status='queued' AND users.deleted_at IS NULL AND request.run_after<=? ORDER BY request.created_at,request.id LIMIT 1`, now).Scan(&requestID)
		if errors.Is(err, sql.ErrNoRows) {
			noPending = true
			return nil
		}
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',updated_at=?,attempts=attempts+1,claimed_at=?,claimed_by='privacy-worker' WHERE id=? AND kind='delete' AND status='queued' AND run_after<=? AND EXISTS (SELECT 1 FROM users WHERE users.id=privacy_requests.user_id AND users.deleted_at IS NULL)`, now, now, requestID, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			noPending = true
			return nil
		}
		var subjectID string
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_requests WHERE id=?`, requestID).Scan(&subjectID); err != nil {
			return err
		}
		return s.recordRequestAudit(ctx, tx, UserDataRequest{ID: requestID, SubjectID: subjectID, Kind: "deletion"}, "compliance.data_deletion_processing", "processing", 0)
	})
	if err == nil && noPending {
		return "", ErrNoPendingUserDataRequest
	}
	return requestID, err
}

func (s *UserDataService) claimNextModeratorDeletion(ctx context.Context) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("user data service unavailable")
	}
	var requestID string
	noPending := false
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if err := requeueStalePrivacyRequests(ctx, tx, now); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT request.id FROM privacy_requests request JOIN users ON users.id=request.user_id
			WHERE request.kind='delete' AND request.status='queued' AND request.user_id IS NOT NULL AND users.deleted_at IS NOT NULL
			AND users.purge_after IS NOT NULL AND users.purge_after<=?
			AND NOT EXISTS (SELECT 1 FROM organizations WHERE owner_id=request.user_id)
			ORDER BY users.purge_after,request.created_at,request.id LIMIT 1`, now).Scan(&requestID)
		if errors.Is(err, sql.ErrNoRows) {
			noPending = true
			return nil
		}
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',updated_at=?,attempts=attempts+1,claimed_at=?,claimed_by='privacy-worker' WHERE id=? AND kind='delete' AND status='queued' AND run_after<=?`, now, now, requestID, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			noPending = true
			return nil
		}
		var subjectID string
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_requests WHERE id=?`, requestID).Scan(&subjectID); err != nil {
			return err
		}
		return s.recordRequestAudit(ctx, tx, UserDataRequest{ID: requestID, SubjectID: subjectID, Kind: "deletion"}, "compliance.data_deletion_processing", "processing", 0)
	})
	if err == nil && noPending {
		return "", ErrNoPendingUserDataRequest
	}
	return requestID, err
}

// RetryTransientRequest returns a processing request to the queue with persisted
// exponential backoff, capped at the PART 19 maximum of 24 hours.
func (s *UserDataService) RetryTransientRequest(ctx context.Context, requestID, kind string) error {
	if s == nil || s.store == nil || (kind != "export" && kind != "deletion") || !validDataRequestID(requestID) {
		return errors.New("invalid transient user data retry")
	}
	now := time.Now().UTC()
	dbKind := privacyRequestKind(kind)
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var retryCount int
		if err := tx.QueryRowContext(ctx, `SELECT attempts FROM privacy_requests WHERE id=? AND kind=? AND status='processing'`, requestID, dbKind).Scan(&retryCount); err != nil {
			return fmt.Errorf("read user data retry count: %w", err)
		}
		delay := time.Minute
		for i := 0; i < retryCount && delay < 24*time.Hour; i++ {
			delay *= 2
		}
		if delay > 24*time.Hour {
			delay = 24 * time.Hour
		}
		_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='queued',updated_at=?,run_after=?,error_code=NULL,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind=? AND status='processing'`, now.Unix(), now.Add(delay).Unix(), requestID, dbKind)
		if err != nil {
			return fmt.Errorf("schedule user data retry: %w", err)
		}
		return nil
	})
}

func transientPrivacyRequestError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"database is locked", "database is busy", "connection reset", "connection refused", "broken pipe", "i/o timeout", "deadlock detected", "serialization failure", "temporarily unavailable"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *UserDataService) finishRequestFailure(ctx context.Context, requestID, kind, code string, cause error) error {
	if transientPrivacyRequestError(cause) {
		return errors.Join(cause, s.RetryTransientRequest(ctx, requestID, kind))
	}
	return errors.Join(cause, s.FailRequest(ctx, requestID, kind, code))
}

func (s *UserDataService) FailRequest(ctx context.Context, requestID, kind, code string) error {
	if s == nil || s.store == nil || (kind != "export" && kind != "deletion") || (code != "EXPORT_GENERATION_FAILED" && code != "DELETION_FAILED") {
		return errors.New("invalid user data failure")
	}
	now := time.Now().UTC().Unix()
	capabilityExpires := now + int64((30 * 24 * time.Hour).Seconds())
	dbKind := privacyRequestKind(kind)
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var request UserDataRequest
		err := scanUserDataRequest(tx.QueryRowContext(ctx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND kind=? AND status='processing'`, requestID, dbKind), &request)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserDataRequestNotFound
		}
		if err != nil {
			return fmt.Errorf("read failed user data request: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='failed',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,error_code=?,status_expires_at=CASE WHEN kind='delete' AND status_hash IS NOT NULL AND status_hash<>'' THEN ? ELSE status_expires_at END,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind=? AND status='processing'`, now, now, now, code, capabilityExpires, requestID, dbKind); err != nil {
			return fmt.Errorf("mark user data request failed: %w", err)
		}
		request.Status, request.ErrorCode = "failed", code
		return s.recordRequestAudit(ctx, tx, request, "compliance.data_"+kind+"_failed", "failed", 0)
	})
}

func (s *UserDataService) recordRequestAudit(ctx context.Context, tx *sql.Tx, request UserDataRequest, action, state string, exportSize int64) error {
	if s.audit == nil {
		return nil
	}
	details := map[string]any{
		"request_id": request.ID,
		"subject_id": request.SubjectID,
		"state":      state,
		"timestamp":  time.Now().UTC().Format(time.RFC3339Nano),
	}
	if exportSize > 0 {
		details["export_size"] = exportSize
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("encode data request audit event: %w", err)
	}
	if err := s.audit.RecordEventTx(ctx, tx, nil, "subject", action, request.ID, string(encoded), "", ""); err != nil {
		return fmt.Errorf("record data request audit event: %w", err)
	}
	return nil
}

func scanUserDataRequest(row interface{ Scan(...any) error }, request *UserDataRequest) error {
	var userID sql.NullInt64
	var createdAt, updatedAt int64
	var coolingUntil, terminalAt, expiresAt sql.NullInt64
	err := row.Scan(&request.ID, &request.SubjectID, &userID, &request.Kind, &request.Status, &createdAt, &updatedAt, &coolingUntil, &terminalAt, &expiresAt, &request.ExportSize, &request.ErrorCode)
	if err != nil {
		return err
	}
	request.UserID = userID.Int64
	request.CreatedAt = time.Unix(createdAt, 0).UTC()
	request.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	for source, target := range map[sql.NullInt64]**time.Time{coolingUntil: &request.CoolingUntil, terminalAt: &request.TerminalAt, expiresAt: &request.ExpiresAt} {
		if source.Valid {
			parsed := time.Unix(source.Int64, 0).UTC()
			*target = &parsed
		}
	}
	return nil
}

func requeueStalePrivacyRequests(ctx context.Context, tx *sql.Tx, now int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'queued' END,
		updated_at=?,run_after=?,finished_at=CASE WHEN attempts>=3 THEN ? ELSE finished_at END,
		status_expires_at=CASE WHEN attempts>=3 AND kind='delete' AND status_hash IS NOT NULL AND status_hash<>'' THEN ? ELSE status_expires_at END,
		error_code=CASE WHEN attempts>=3 THEN 'worker_lost' ELSE error_code END,
		active_key=CASE WHEN attempts>=3 THEN subject_ref||':'||kind||':'||id ELSE active_key END,
		claimed_at=NULL,claimed_by=NULL
		WHERE status='processing' AND claimed_at IS NOT NULL AND claimed_at<=?`, now, now, now, now+int64((30*24*time.Hour).Seconds()), now-int64((15*time.Minute).Seconds())); err != nil {
		return fmt.Errorf("recover stale privacy requests: %w", err)
	}
	return nil
}
