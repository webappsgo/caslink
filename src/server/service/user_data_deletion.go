package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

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
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := scanUserDataRequest(s.store.UsersDB.QueryRowContext(queryCtx, `SELECT `+userDataRequestColumns+` FROM privacy_requests WHERE id=? AND kind='delete' AND status='processing'`, requestID), &request)
	cancelQuery()
	if err != nil {
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", fmt.Errorf("load claimed account deletion: %w", err))
	}
	if err := s.deleteUserRecords(ctx, request, moderator); err != nil {
		return s.finishRequestFailure(ctx, requestID, "deletion", "DELETION_FAILED", fmt.Errorf("delete account records: %w", err))
	}
	if err := s.ProcessPrivacyCleanupOutbox(ctx, requestID); err != nil {
		return err
	}
	return nil
}

func (s *UserDataService) deleteUserRecords(ctx context.Context, request UserDataRequest, moderator bool) error {
	if request.UserID <= 0 || request.ID == "" || request.SubjectID == "" {
		return errors.New("invalid claimed account deletion")
	}
	encryptionKey := s.exportStorageSnapshotKey()
	now := time.Now().UTC().Unix()
	userIDText := strconv.FormatInt(request.UserID, 10)
	cleanupTables := make(map[string]bool)
	for _, entry := range privacyOwnershipRegistry {
		if entry.database != "users" || entry.cleanupSQL == "" {
			continue
		}
		ownerColumn := strings.FieldsFunc(entry.ownerColumn, func(r rune) bool { return r == '+' || r == '-' || r == '>' || r == ' ' })[0]
		exists, err := s.store.UsersTableHasColumn(ctx, entry.table, ownerColumn)
		if err != nil {
			return fmt.Errorf("inspect account-owned table %s: %w", entry.table, err)
		}
		cleanupTables[entry.table] = exists
	}
	billingSchema := map[string]bool{}
	if s.billing == nil {
		for table, columns := range map[string][]string{
			"billing_accounts":              {"id", "owner_type", "owner_id"},
			"billing_subscriptions":         {"account_id", "provider_id", "provider_reference", "state"},
			"billing_payment_methods":       {"account_id", "provider_id", "provider_reference"},
			"billing_payment_method_setups": {"account_id", "provider_id", "customer_reference"},
		} {
			present := false
			complete := true
			for _, column := range columns {
				exists, err := s.store.UsersTableHasColumn(ctx, table, column)
				if err != nil {
					return fmt.Errorf("inspect billing table %s: %w", table, err)
				}
				present = present || exists
				complete = complete && exists
			}
			if present && !complete {
				billingSchema[table+"_incomplete"] = true
			}
			billingSchema[table] = complete
		}
	}
	serverCleanupRows := make(map[string]bool)
	if !s.store.ServerUsersShareDatabase() {
		for _, entry := range privacyOwnershipRegistry {
			if entry.database != "server" || entry.cleanupAction != "database" {
				continue
			}
			var exists bool
			query := `SELECT EXISTS(SELECT 1 FROM ` + entry.table + ` WHERE ` + entry.ownerColumn + `=?)`
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			err := s.store.ServerDB.QueryRowContext(queryCtx, query, request.UserID).Scan(&exists)
			cancelQuery()
			if err != nil {
				return fmt.Errorf("find account-owned rows in server.%s before deletion: %w", entry.table, err)
			}
			serverCleanupRows[entry.table] = exists
		}
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var rowEvents []store.RowEvent
		var requestStatus, subjectRef string
		if err := tx.QueryRowContext(ctx, `SELECT status,subject_ref FROM privacy_requests WHERE id=? AND kind='delete'`, request.ID).Scan(&requestStatus, &subjectRef); err != nil {
			return fmt.Errorf("verify account deletion request: %w", err)
		}
		if requestStatus != "processing" {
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
		if s.billing != nil {
			if err := s.billing.EnqueuePrivacyCleanup(ctx, tx, request.ID, subjectRef, request.UserID, now); err != nil {
				return fmt.Errorf("enqueue billing provider cleanup: %w", err)
			}
		} else {
			externalResources, err := hasExternalBillingResources(ctx, tx, request.UserID, billingSchema)
			if err != nil {
				return fmt.Errorf("check provider resources before account deletion: %w", err)
			}
			if externalResources {
				return errors.New("billing provider cleanup is unavailable; account deletion remains queued")
			}
		}
		for _, entry := range privacyOwnershipRegistry {
			if entry.database != "users" || entry.referenceColumn == "" {
				continue
			}
			query := `SELECT ` + entry.referenceColumn + ` FROM ` + entry.table + ` WHERE ` + entry.ownerColumn + `=?`
			var encoded string
			if err := tx.QueryRowContext(ctx, query, request.UserID).Scan(&encoded); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("read registered file references from users.%s: %w", entry.table, err)
			}
			if encoded == "" || encoded == "[]" || entry.referenceAction == "" {
				continue
			}
			var references []string
			if entry.referenceJSON {
				if err := json.Unmarshal([]byte(encoded), &references); err != nil {
					return fmt.Errorf("decode registered file references from users.%s: %w", entry.table, err)
				}
			} else {
				references = []string{encoded}
			}
			seen := make(map[string]bool, len(references))
			for _, reference := range references {
				if reference == "" || seen[reference] {
					continue
				}
				seen[reference] = true
				if entry.table != "users" || s.profileAssetDir == "" || filepath.Base(reference) != reference || !strings.HasPrefix(reference, "user_"+userIDText+"_") || filepath.Ext(reference) != ".png" {
					return errors.New("registered profile asset reference is outside the configured account asset set")
				}
				if err := enqueuePrivacyCleanup(ctx, tx, request.ID, subjectRef, "file", entry.database+"."+entry.table, entry.referenceAction, encryptionKey, privacyCleanupReference{OwnerColumn: entry.referenceColumn, OwnerValue: userIDText, Resource: filepath.Join(s.profileAssetDir, reference)}, now); err != nil {
					return fmt.Errorf("enqueue registered profile asset cleanup: %w", err)
				}
			}
		}
		for _, entry := range privacyOwnershipRegistry {
			if entry.database != "files" || entry.cleanupAction != "file" {
				continue
			}
			fileTasks := make([]string, 0, 5)
			switch entry.table {
			case "privacy_exports":
				exportDir, _ := s.exportStorageSnapshot()
				if exportDir == "" {
					continue
				}
				rows, err := tx.QueryContext(ctx, `SELECT file_path FROM privacy_requests WHERE user_id=? AND kind='export' AND file_path IS NOT NULL AND file_path<>''`, request.UserID)
				if err != nil {
					return fmt.Errorf("find account export files: %w", err)
				}
				for rows.Next() {
					var path string
					if err := rows.Scan(&path); err != nil {
						_ = rows.Close()
						return err
					}
					fileTasks = append(fileTasks, path)
				}
				if err := errors.Join(rows.Err(), rows.Close()); err != nil {
					return fmt.Errorf("read account export files: %w", err)
				}
			default:
				return fmt.Errorf("unknown registered privacy file store %q", entry.table)
			}
			for _, path := range fileTasks {
				if err := enqueuePrivacyCleanup(ctx, tx, request.ID, subjectRef, "file", entry.database+"."+entry.table, entry.cleanupAction, encryptionKey, privacyCleanupReference{OwnerColumn: entry.ownerColumn, OwnerValue: userIDText, Resource: path}, now); err != nil {
					return fmt.Errorf("enqueue account file cleanup: %w", err)
				}
			}
		}
		for _, entry := range privacyOwnershipRegistry {
			if entry.database != "users" || entry.cleanupSQL == "" {
				continue
			}
			if !cleanupTables[entry.table] {
				continue
			}
			if entry.table == "custom_domains" {
				if _, err := tx.ExecContext(ctx, `UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id IN (SELECT id FROM custom_domains WHERE owner_type='user' AND owner_id=?)`, request.UserID); err != nil {
					return fmt.Errorf("detach account domain audit history: %w", err)
				}
			}
			if entry.table == "tokens" {
				events, err := tokenDeleteEvents(ctx, s.store, tx, `owner_type='user' AND owner_id=?`, request.UserID)
				if err != nil {
					return err
				}
				rowEvents = append(rowEvents, events...)
			}
			if _, err := tx.ExecContext(ctx, entry.cleanupSQL, request.UserID); err != nil {
				return fmt.Errorf("remove registered account-owned records from %s.%s: %w", entry.database, entry.table, err)
			}
		}
		for _, entry := range privacyOwnershipRegistry {
			if entry.database != "server" || entry.cleanupAction != "database" {
				continue
			}
			if s.store.ServerUsersShareDatabase() {
				if _, err := tx.ExecContext(ctx, entry.cleanupSQL, request.UserID); err != nil {
					return fmt.Errorf("remove registered account-owned records from shared %s.%s: %w", entry.database, entry.table, err)
				}
				continue
			}
			if !serverCleanupRows[entry.table] {
				continue
			}
			if err := enqueuePrivacyCleanup(ctx, tx, request.ID, subjectRef, "database", entry.database+"."+entry.table, entry.cleanupAction, encryptionKey, privacyCleanupReference{OwnerColumn: entry.ownerColumn, OwnerValue: userIDText}, now); err != nil {
				return fmt.Errorf("enqueue account database cleanup for %s.%s: %w", entry.database, entry.table, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='failed',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,file_path=NULL,file_size=0,error_code='ACCOUNT_DELETED' WHERE user_id=? AND kind='export' AND status IN ('queued','processing')`, now, now, now, request.UserID); err != nil {
			return fmt.Errorf("close pending exports: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='expired',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,file_path=NULL,file_size=0 WHERE user_id=? AND kind='export' AND status='ready'`, now, now, now, request.UserID); err != nil {
			return fmt.Errorf("expire ready exports: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET user_id=NULL,updated_at=? WHERE user_id=? AND id<>?`, now, request.UserID, request.ID); err != nil {
			return fmt.Errorf("remove account mapping from data requests: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET user_id=NULL,updated_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND status='processing'`, now, request.ID); err != nil {
			return fmt.Errorf("remove account mapping from deletion request: %w", err)
		}
		if s.audit != nil && !moderator {
			if err := s.audit.RecordEventTx(ctx, tx, &request.UserID, "user", "user.deleted", "user:"+userIDText, "deleted_by=self;reason=user_requested_deletion", "", ""); err != nil {
				return fmt.Errorf("record account deletion audit event: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, request.UserID); err != nil {
			return fmt.Errorf("delete account: %w", err)
		}
		if err := s.store.AppendConfiguredRowEvents(ctx, tx, rowEvents); err != nil {
			return err
		}
		request.Status = "processing"
		request.UserID = 0
		return nil
	})
}

func hasExternalBillingResources(ctx context.Context, tx *sql.Tx, userID int64, schema map[string]bool) (bool, error) {
	for table := range schema {
		if strings.HasSuffix(table, "_incomplete") {
			return false, fmt.Errorf("billing schema table %s is incomplete", strings.TrimSuffix(table, "_incomplete"))
		}
	}
	if !schema["billing_accounts"] {
		return false, nil
	}
	checks := make([]string, 0, 3)
	args := make([]any, 0, 3)
	if schema["billing_subscriptions"] {
		checks = append(checks, `EXISTS(SELECT 1 FROM billing_subscriptions s JOIN billing_accounts a ON a.id=s.account_id WHERE a.owner_type='user' AND a.owner_id=? AND s.provider_id<>'' AND s.provider_id<>'manual' AND s.provider_reference<>'' AND s.state NOT IN ('CANCELLED','EXPIRED'))`)
		args = append(args, userID)
	}
	if schema["billing_payment_methods"] {
		checks = append(checks, `EXISTS(SELECT 1 FROM billing_payment_methods m JOIN billing_accounts a ON a.id=m.account_id WHERE a.owner_type='user' AND a.owner_id=? AND m.provider_id<>'' AND m.provider_id<>'manual' AND m.provider_reference<>'')`)
		args = append(args, userID)
	}
	if schema["billing_payment_method_setups"] {
		checks = append(checks, `EXISTS(SELECT 1 FROM billing_payment_method_setups p JOIN billing_accounts a ON a.id=p.account_id WHERE a.owner_type='user' AND a.owner_id=? AND p.provider_id<>'' AND p.provider_id<>'manual' AND p.customer_reference<>'')`)
		args = append(args, userID)
	}
	if len(checks) == 0 {
		return false, nil
	}
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT `+strings.Join(checks, ` OR `), args...).Scan(&found)
	return found, err
}

func (s *UserDataService) ProcessPrivacyCleanupOutbox(ctx context.Context, requestID string) error {
	if s == nil || s.store == nil {
		return errors.New("user data service unavailable")
	}
	now := time.Now().UTC().Unix()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts FROM privacy_cleanup_outbox WHERE next_attempt_at<=? AND (?='' OR request_id=?) ORDER BY CASE target WHEN 'provider.billing_subscription' THEN 0 WHEN 'provider.billing_payment_method' THEN 1 WHEN 'provider.billing_customer' THEN 2 ELSE 3 END,created_at,id LIMIT 100`, now, requestID, requestID)
	if err != nil {
		return fmt.Errorf("read privacy cleanup outbox: %w", err)
	}
	type cleanupTask struct {
		id, requestID, subjectRef, targetKind, target, action, referenceEnc string
		attempts                                                            int
	}
	tasks := make([]cleanupTask, 0, 100)
	for rows.Next() {
		var task cleanupTask
		if err := rows.Scan(&task.id, &task.requestID, &task.subjectRef, &task.targetKind, &task.target, &task.action, &task.referenceEnc, &task.attempts); err != nil {
			_ = rows.Close()
			return err
		}
		tasks = append(tasks, task)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("read privacy cleanup tasks: %w", err)
	}
	for _, task := range tasks {
		cleanupErr := s.runPrivacyCleanupTask(ctx, task)
		if cleanupErr == nil {
			if _, err := s.store.UsersDB.ExecContext(ctx, `DELETE FROM privacy_cleanup_outbox WHERE id=?`, task.id); err != nil {
				return fmt.Errorf("remove completed privacy cleanup task: %w", err)
			}
			continue
		}
		attempts := task.attempts + 1
		delay := int64((5 * time.Minute).Seconds())
		if attempts >= 3 {
			delay = int64((24 * time.Hour).Seconds())
		}
		if _, err := s.store.UsersDB.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET attempts=?,next_attempt_at=?,last_error_code=?,updated_at=? WHERE id=?`, attempts, now+delay, cleanupActionErrorCode(task.action), now, task.id); err != nil {
			return errors.Join(cleanupErr, fmt.Errorf("persist privacy cleanup retry: %w", err))
		}
		if attempts == 3 {
			storeName := task.target
			if task.action == "file" {
				storeName = "file_store"
			}
			if task.action == "provider" {
				provider := "unknown"
				if reference, err := s.decryptPrivacyCleanupReferenceForTask(ctx, task.id, task.referenceEnc); err == nil && reference.ProviderID != "" {
					provider = reference.ProviderID
				}
				slog.Error("privacy cleanup failed after bounded attempts; retrying daily", "provider", provider, "target", task.target, "request_id", task.requestID)
			} else {
				slog.Error("privacy cleanup failed after bounded attempts; retrying daily", "store", storeName, "action", task.action, "request_id", task.requestID)
			}
		}
		if _, err := s.store.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET error_code=CASE WHEN ?>=3 THEN 'cleanup_failed' ELSE error_code END,updated_at=? WHERE id=? AND status='processing'`, attempts, now, task.requestID); err != nil {
			return fmt.Errorf("mark privacy request cleanup failure: %w", err)
		}
	}
	completedCtx, cancelCompleted := context.WithTimeout(ctx, 15*time.Second)
	defer cancelCompleted()
	completedRows, err := s.store.UsersDB.QueryContext(completedCtx, `SELECT id,subject_ref FROM privacy_requests WHERE kind='delete' AND status='processing' AND (?='' OR id=?) AND NOT EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=privacy_requests.id) ORDER BY created_at,id LIMIT 100`, requestID, requestID)
	if err != nil {
		return fmt.Errorf("find completed privacy cleanup requests: %w", err)
	}
	type completedRequest struct{ id, subjectRef string }
	completed := make([]completedRequest, 0, 100)
	for completedRows.Next() {
		var request completedRequest
		if err := completedRows.Scan(&request.id, &request.subjectRef); err != nil {
			_ = completedRows.Close()
			return err
		}
		completed = append(completed, request)
	}
	if err := errors.Join(completedRows.Err(), completedRows.Close()); err != nil {
		return err
	}
	finishedAt := time.Now().UTC().Unix()
	statusExpires := finishedAt + int64((30 * 24 * time.Hour).Seconds())
	for _, request := range completed {
		auditRequest := UserDataRequest{ID: request.id, SubjectID: request.subjectRef, Kind: "deletion", Status: "completed"}
		if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='completed',updated_at=?,finished_at=?,run_after=?,active_key=subject_ref||':'||kind||':'||id,status_expires_at=CASE WHEN status_hash IS NOT NULL AND status_hash<>'' THEN ? ELSE NULL END,error_code=NULL,claimed_at=NULL,claimed_by=NULL WHERE id=? AND status='processing' AND NOT EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=privacy_requests.id)`, finishedAt, finishedAt, finishedAt, statusExpires, request.id)
			if err != nil {
				return fmt.Errorf("complete privacy deletion after cleanup: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed == 0 {
				return nil
			}
			return s.recordRequestAudit(ctx, tx, auditRequest, "compliance.data_deletion_completed", "completed", 0)
		}); err != nil {
			return err
		}
	}
	return nil
}

func cleanupActionErrorCode(action string) string {
	if action == "file" {
		return "file_cleanup_failed"
	}
	if action == "provider" {
		return "provider_cleanup_failed"
	}
	return "store_cleanup_failed"
}

func (s *UserDataService) runPrivacyCleanupTask(ctx context.Context, task struct {
	id, requestID, subjectRef, targetKind, target, action, referenceEnc string
	attempts                                                            int
}) error {
	if task.targetKind != "database" && task.targetKind != "file" && task.targetKind != "provider" {
		return errors.New("privacy cleanup target kind is invalid")
	}
	parts := strings.SplitN(task.target, ".", 2)
	if len(parts) != 2 {
		return errors.New("privacy cleanup target is invalid")
	}
	entry, ok := privacyOwnershipEntryForTarget(parts[0], parts[1])
	if !ok || task.targetKind != task.action {
		return errors.New("privacy cleanup task does not match the ownership registry")
	}
	registeredAction := entry.cleanupAction
	if task.targetKind == "file" && entry.referenceAction != "" {
		registeredAction = entry.referenceAction
	}
	if registeredAction != task.action {
		return errors.New("privacy cleanup action does not match the ownership registry")
	}
	reference, err := s.decryptPrivacyCleanupReferenceForTask(ctx, task.id, task.referenceEnc)
	if err != nil {
		return err
	}
	if task.action == "database" {
		if parts[0] != "server" || reference.OwnerColumn != entry.ownerColumn {
			return errors.New("privacy database cleanup scope is invalid")
		}
		ownerID, err := strconv.ParseInt(reference.OwnerValue, 10, 64)
		if err != nil || ownerID <= 0 {
			return errors.New("privacy database cleanup owner is invalid")
		}
		return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, entry.cleanupSQL, ownerID)
			return err
		})
	}
	if task.action == "provider" {
		if parts[0] != "provider" || s.billing == nil || reference.ProviderID == "" || reference.Reference == "" {
			return errors.New("privacy provider cleanup scope is invalid")
		}
		return s.billing.CleanupPrivacyResource(ctx, reference.ProviderID, parts[1], reference.Reference)
	}
	if task.action != "file" {
		return fmt.Errorf("unsupported privacy cleanup action %q", task.action)
	}
	if !filepath.IsAbs(reference.Resource) {
		return errors.New("privacy cleanup path is not absolute")
	}
	root := s.profileAssetDir
	if parts[1] == "privacy_exports" {
		root, _ = s.exportStorageSnapshot()
	}
	if root == "" {
		return errors.New("privacy cleanup file store is not configured")
	}
	if parts[0] == "users" && parts[1] == "users" {
		ownerID, parseErr := strconv.ParseInt(reference.OwnerValue, 10, 64)
		base := filepath.Base(reference.Resource)
		validName := false
		for _, variant := range []string{"original", "256", "128", "64", "32"} {
			if base == fmt.Sprintf("user_%d_%s.png", ownerID, variant) {
				validName = true
				break
			}
		}
		if reference.OwnerColumn != entry.referenceColumn || parseErr != nil || ownerID <= 0 || !validName || filepath.Dir(filepath.Clean(reference.Resource)) != filepath.Clean(root) {
			return errors.New("privacy cleanup profile asset reference does not match its registered owner row")
		}
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(reference.Resource))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("privacy cleanup path is outside configured file store")
	}
	err = os.Remove(reference.Resource)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove privacy file: %w", err)
	}
	return nil
}
