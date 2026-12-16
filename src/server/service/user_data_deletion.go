package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type stagedUserFile struct {
	original string
	staged   string
	root     string
}

// ProcessNextPrivacyRequest handles one export and one deletion queue item.
func (s *UserDataService) ProcessNextPrivacyRequest(ctx context.Context) error {
	var errs []error
	if err := s.ProcessNextExport(ctx); err != nil && !errors.Is(err, ErrNoPendingUserDataRequest) {
		errs = append(errs, err)
	}
	if err := s.ProcessNextDeletion(ctx); err != nil && !errors.Is(err, ErrNoPendingUserDataRequest) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ProcessNextDeletion removes a queued account and its owned records after the
// cooling period. Database records are deleted in one transaction.
func (s *UserDataService) ProcessNextDeletion(ctx context.Context) error {
	requestID, err := s.ClaimNextDeletion(ctx)
	if err != nil {
		return err
	}
	return s.processClaimedDeletion(ctx, requestID, false)
}

func (s *UserDataService) ProcessMaturedModeratorDeletions(ctx context.Context) error {
	for processed := 0; processed < 100; processed++ {
		requestID, err := s.claimNextModeratorDeletion(ctx)
		if errors.Is(err, ErrNoPendingUserDataRequest) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.processClaimedDeletion(ctx, requestID, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *UserDataService) processClaimedDeletion(ctx context.Context, requestID string, moderator bool) error {
	var request UserDataRequest
	if err := scanUserDataRequest(s.store.UsersDB.QueryRowContext(ctx, `SELECT id,subject_id,user_id,kind,status,created_at,updated_at,cooling_until,terminal_at,expires_at,export_size,error_code FROM user_data_requests WHERE id=? AND kind='deletion' AND status='processing'`, requestID), &request); err != nil {
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", fmt.Errorf("load claimed account deletion: %w", err))
	}
	var deletionSource string
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT deletion_source FROM user_data_requests WHERE id=?`, requestID).Scan(&deletionSource); err != nil {
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", fmt.Errorf("read account deletion source: %w", err))
	}
	if (deletionSource == "moderation") != moderator {
		return fmt.Errorf("account deletion source changed before processing")
	}
	staged, err := s.stageUserFiles(ctx, requestID, request.UserID)
	if err != nil {
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", fmt.Errorf("stage account files for deletion: %w", err))
	}
	if err := s.deleteUserRecords(ctx, request, moderator); err != nil {
		restoreErr := restoreStagedUserFiles(staged)
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", errors.Join(fmt.Errorf("delete account records: %w", err), restoreErr))
	}
	if len(staged) > 0 {
		if err := os.RemoveAll(stagedDirectory(staged)); err != nil {
			return fmt.Errorf("remove staged account files after deletion: %w", err)
		}
	}
	return nil
}

func (s *UserDataService) deleteUserRecords(ctx context.Context, request UserDataRequest, moderator bool) error {
	if request.UserID <= 0 || request.ID == "" || request.SubjectID == "" {
		return errors.New("invalid claimed account deletion")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	capabilityExpires := time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	userIDText := strconv.FormatInt(request.UserID, 10)
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var requestStatus, deletionSource string
		if err := tx.QueryRowContext(ctx, `SELECT status,deletion_source FROM user_data_requests WHERE id=? AND kind='deletion'`, request.ID).Scan(&requestStatus, &deletionSource); err != nil {
			return fmt.Errorf("verify account deletion request: %w", err)
		}
		if requestStatus != "processing" || (deletionSource == "moderation") != moderator {
			return errors.New("account deletion request changed before removal")
		}
		var ownerCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM organizations WHERE owner_id=?`, request.UserID).Scan(&ownerCount); err != nil {
			return fmt.Errorf("recheck organization ownership: %w", err)
		}
		if ownerCount != 0 {
			return errors.New("account owns an organization")
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, request.UserID).Scan(&exists); err != nil {
			return fmt.Errorf("verify account exists: %w", err)
		}
		if exists != 1 {
			return errors.New("account no longer exists")
		}
		for _, item := range []struct {
			query string
			arg   any
		}{
			{`DELETE FROM clicks WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, request.UserID},
			{`DELETE FROM click_daily_stats WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, request.UserID},
			{`DELETE FROM qr_codes WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, request.UserID},
			{`DELETE FROM urls WHERE user_id=?`, request.UserID},
			{`DELETE FROM custom_domains WHERE owner_type='user' AND owner_id=?`, request.UserID},
			{`DELETE FROM tokens WHERE owner_type='user' AND owner_id=?`, request.UserID},
			{`DELETE FROM api_tokens WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM sessions WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM user_sessions WHERE user_id=?`, request.UserID},
			{`DELETE FROM password_resets WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM email_verifications WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM user_activations WHERE user_id=?`, request.UserID},
			{`DELETE FROM totp_secrets WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM totp_pending_acknowledgements WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM passkey_credentials WHERE user_id=?`, userIDText},
			{`DELETE FROM webauthn_sessions WHERE user_id=?`, userIDText},
			{`DELETE FROM passkey_pending_acknowledgements WHERE user_id=?`, userIDText},
			{`DELETE FROM recovery_keys WHERE user_id=?`, userIDText},
			{`DELETE FROM passkeys WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM trusted_devices WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM partial_sessions WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM account_auth_failures WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM account_auth_lockouts WHERE user_type='user' AND user_id=?`, request.UserID},
			{`DELETE FROM password_history WHERE account_kind='user' AND account_id=?`, request.UserID},
			{`DELETE FROM user_notifications WHERE user_id=?`, request.UserID},
			{`DELETE FROM user_preferences WHERE user_id=?`, request.UserID},
			{`DELETE FROM user_consents WHERE user_id=?`, request.UserID},
			{`DELETE FROM org_members WHERE user_id=?`, request.UserID},
			{`DELETE FROM user_reauthentication_proofs WHERE user_id=?`, request.UserID},
			{`DELETE FROM privacy_subjects WHERE user_id=?`, request.UserID},
		} {
			if _, err := tx.ExecContext(ctx, item.query, item.arg); err != nil {
				return fmt.Errorf("remove account-owned records: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='failed',updated_at=?,terminal_at=?,expires_at=?,file_path='',export_size=0,error_code='ACCOUNT_DELETED',retry_after=NULL WHERE user_id=? AND kind='export' AND status IN ('queued','processing')`, now, now, now, request.UserID); err != nil {
			return fmt.Errorf("close pending exports: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='expired',updated_at=?,terminal_at=?,file_path='',export_size=0 WHERE user_id=? AND kind='export' AND status='ready'`, now, now, request.UserID); err != nil {
			return fmt.Errorf("expire ready exports: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET user_id=NULL,updated_at=? WHERE user_id=?`, now, request.UserID); err != nil {
			return fmt.Errorf("remove account mapping from data requests: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='completed',updated_at=?,terminal_at=?,retry_after=NULL,status_capability_expires_at=CASE WHEN status_capability_hash<>'' THEN ? ELSE NULL END,error_code='' WHERE id=? AND kind='deletion' AND status='processing'`, now, now, capabilityExpires, request.ID); err != nil {
			return fmt.Errorf("complete account deletion request: %w", err)
		}
		if s.audit != nil && !moderator {
			if err := s.audit.RecordEventTx(ctx, tx, &request.UserID, "user", "user.deleted", "user:"+userIDText, "deleted_by=self;reason=user_requested_deletion", "", ""); err != nil {
				return fmt.Errorf("record account deletion audit event: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, request.UserID); err != nil {
			return fmt.Errorf("delete account: %w", err)
		}
		request.Status = "completed"
		request.UserID = 0
		if err := s.recordRequestAudit(ctx, tx, request, "compliance.data_deletion_completed", "completed", 0); err != nil {
			return err
		}
		return nil
	})
}

func (s *UserDataService) stageUserFiles(ctx context.Context, requestID string, userID int64) ([]stagedUserFile, error) {
	exportDir, _ := s.exportStorageSnapshot()
	parsedID, err := uuid.Parse(requestID)
	if err != nil || parsedID.String() != requestID {
		return nil, errors.New("invalid data request identifier")
	}
	paths := make([]stagedUserFile, 0, 6)
	if s.profileAssetDir != "" {
		for _, variant := range []string{"original", "256", "128", "64", "32"} {
			paths = append(paths, stagedUserFile{original: filepath.Join(s.profileAssetDir, "user_"+strconv.FormatInt(userID, 10)+"_"+variant+".png"), root: s.profileAssetDir})
		}
	}
	if exportDir != "" {
		rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT file_path FROM user_data_requests WHERE user_id=? AND kind='export' AND file_path<>''`, userID)
		if err != nil {
			return nil, fmt.Errorf("find account exports: %w", err)
		}
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				_ = rows.Close()
				return nil, err
			}
			paths = append(paths, stagedUserFile{original: path, root: exportDir})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("read account exports: %w", err)
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	baseDir := s.profileAssetDir
	if exportDir != "" {
		baseDir = filepath.Dir(exportDir)
	}
	stageDir := filepath.Join(baseDir, "deletion-staging", requestID)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create private staging directory: %w", err)
	}
	staged := make([]stagedUserFile, 0, len(paths))
	for i, file := range paths {
		path := file.original
		root := filepath.Clean(file.root)
		if root != "" {
			if !filepath.IsAbs(path) {
				_ = restoreStagedUserFiles(staged)
				return nil, errors.New("account file path is not absolute")
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				_ = restoreStagedUserFiles(staged)
				return nil, errors.New("export path escapes configured directory")
			}
		}
		info, statErr := os.Lstat(path)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil || !info.Mode().IsRegular() {
			_ = restoreStagedUserFiles(staged)
			return nil, errors.New("account file is not a regular file")
		}
		target := filepath.Join(stageDir, strconv.Itoa(i))
		if err := os.Rename(path, target); err != nil {
			_ = restoreStagedUserFiles(staged)
			return nil, fmt.Errorf("move account file into private staging: %w", err)
		}
		staged = append(staged, stagedUserFile{original: path, staged: target, root: file.root})
	}
	if len(staged) == 0 {
		if err := os.Remove(stageDir); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("remove empty staging directory: %w", err)
		}
	}
	return staged, nil
}

func stagedDirectory(files []stagedUserFile) string {
	if len(files) == 0 {
		return ""
	}
	return filepath.Dir(files[0].staged)
}

func restoreStagedUserFiles(files []stagedUserFile) error {
	var errs []error
	for _, file := range files {
		if err := os.Rename(file.staged, file.original); err != nil {
			errs = append(errs, err)
		}
	}
	if len(files) > 0 {
		err := os.Remove(filepath.Dir(files[0].staged))
		if err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
