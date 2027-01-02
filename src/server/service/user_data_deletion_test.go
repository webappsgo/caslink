package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

func TestProcessNextDeletionRemovesOwnedRecordsAndRetainsOpaqueRequest(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	created, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "delete-subject", "delete-subject@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := created.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "other-user", "other@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := other.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences) VALUES(?,'{"theme":"light"}')`, otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_consents(user_id,category,value,policy_version,source,created_at) VALUES(?,'analytics',1,'1','account_update',CURRENT_TIMESTAMP)`, otherID); err != nil {
		t.Fatal(err)
	}
	org, err := st.UsersDB.ExecContext(ctx, `INSERT INTO organizations(name,slug,owner_id) VALUES(?,?,?)`, "Other Org", "other-org", otherID)
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := org.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,?)`, orgID, userID, "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,scope) VALUES('org',?,?,?,?)`, orgID, "member-created-token", "org-owned-hash", "read"); err != nil {
		t.Fatal(err)
	}
	url, err := st.UsersDB.ExecContext(ctx, `INSERT INTO urls(short_code,long_url,user_id) VALUES(?,?,?)`, "owned-link", "https://example.test/", userID)
	if err != nil {
		t.Fatal(err)
	}
	urlID, err := url.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO clicks(url_id) VALUES(?)`, urlID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash) VALUES('user',?,?,?)`, userID, "primary", "hashed-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_notifications(id,user_id,type,title,message,created_at) VALUES('notice',?,'info','Title','Message',1)`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences) VALUES(?,'{"theme":"dark"}')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_consents(user_id,category,value,policy_version,source,created_at) VALUES(?,'analytics',0,'1','account_update',CURRENT_TIMESTAMP)`, userID); err != nil {
		t.Fatal(err)
	}
	assetDir := t.TempDir()
	assetReferences := make([]string, 0, 5)
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		name := fmt.Sprintf("user_%d_%s.png", userID, variant)
		assetReferences = append(assetReferences, name)
		if err := os.WriteFile(filepath.Join(assetDir, name), []byte("avatar"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assetJSON, err := json.Marshal(assetReferences)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET avatar_type='upload',avatar_paths=? WHERE id=?`, string(assetJSON), userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.SetAuditService(NewAuditService(st))
	data.ConfigureProfileAssetDirectory(assetDir)
	exportDir := filepath.Join(t.TempDir(), "exports")
	data.ConfigureExportStorage(exportDir, make([]byte, appcrypto.KeySize))
	exportRequest, _, err := data.CreateRequest(ctx, userID, "export")
	if err != nil {
		t.Fatal(err)
	}
	claimedExportID, err := data.ClaimNextExport(ctx)
	if err != nil || claimedExportID != exportRequest.ID {
		t.Fatalf("ClaimNextExport() = %q, %v; want %q", claimedExportID, err, exportRequest.ID)
	}
	if err := data.CompleteExport(ctx, exportRequest.ID, []byte(`{"format":1,"profile":{"username":"delete-subject"}}`)); err != nil {
		t.Fatalf("CompleteExport(): %v", err)
	}
	exportFile := filepath.Join(exportDir, exportRequest.ID+".json.gcm")
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err != nil {
		t.Fatalf("ProcessNextDeletion: %v", err)
	}
	for _, reference := range assetReferences {
		if _, err := os.Stat(filepath.Join(assetDir, reference)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("registered profile asset %s remains after deletion, stat error: %v", reference, err)
		}
	}
	if _, err := os.Stat(exportFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("registered privacy export %s remains after account deletion, stat error: %v", exportFile, err)
	}
	var expiredExports int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_requests WHERE id=? AND status='expired' AND user_id IS NULL AND file_path IS NULL`, exportRequest.ID).Scan(&expiredExports); err != nil {
		t.Fatal(err)
	}
	if expiredExports != 1 {
		t.Errorf("account export cleanup rows = %d, want one expired anonymous request", expiredExports)
	}
	for query, args := range map[string][]any{
		`SELECT COUNT(*) FROM users WHERE id=?`:                              {userID},
		`SELECT COUNT(*) FROM privacy_subjects WHERE user_id=?`:              {userID},
		`SELECT COUNT(*) FROM urls WHERE user_id=?`:                          {userID},
		`SELECT COUNT(*) FROM clicks WHERE url_id=?`:                         {urlID},
		`SELECT COUNT(*) FROM tokens WHERE owner_type='user' AND owner_id=?`: {userID},
		`SELECT COUNT(*) FROM user_notifications WHERE user_id=?`:            {userID},
		`SELECT COUNT(*) FROM user_preferences WHERE user_id=?`:              {userID},
		`SELECT COUNT(*) FROM user_consents WHERE user_id=?`:                 {userID},
		`SELECT COUNT(*) FROM org_members WHERE user_id=?`:                   {userID},
	} {
		var count int
		if err := st.UsersDB.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
			t.Fatalf("query %q: %v", query, err)
		}
		if count != 0 {
			t.Errorf("query %q count = %d, want 0", query, count)
		}
	}
	for _, item := range []struct{ table string }{{"user_preferences"}, {"user_consents"}} {
		var count int
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+item.table+` WHERE user_id=?`, otherID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("other subject %s rows = %d, want 1", item.table, count)
		}
	}
	var organizationTokenCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE owner_type='org' AND owner_id=? AND token_hash=?`, orgID, "org-owned-hash").Scan(&organizationTokenCount); err != nil {
		t.Fatal(err)
	}
	if organizationTokenCount != 1 {
		t.Errorf("organization-owned token rows = %d, want 1 after creator account deletion", organizationTokenCount)
	}
	var retainedUserID *int64
	var status, subjectID string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT user_id,status,subject_ref FROM privacy_requests WHERE id=?`, request.ID).Scan(&retainedUserID, &status, &subjectID); err != nil {
		t.Fatal(err)
	}
	if retainedUserID != nil || status != "completed" || subjectID != request.SubjectID {
		t.Fatalf("retained request user_id=%v status=%q subject_id=%q", retainedUserID, status, subjectID)
	}
	events, _, err := data.audit.ListComplianceEvents(ctx, 1, 20)
	if err != nil || len(events) < 2 {
		t.Fatalf("deletion audit events = %d, err %v", len(events), err)
	}
}

func TestProcessNextDeletionRollsBackWhenAccountDeleteFails(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "rollback-subject", "rollback@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences) VALUES(?,'{"theme":"dark"}')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_consents(user_id,category,value,policy_version,source,created_at) VALUES(?,'analytics',0,'1','account_update',CURRENT_TIMESTAMP)`, userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `CREATE TRIGGER reject_user_delete BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'test rollback'); END`); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err == nil {
		t.Fatal("ProcessNextDeletion succeeded despite account deletion trigger")
	}
	var count int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("user rows after rolled-back deletion = %d, want 1", count)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_subjects WHERE user_id=?`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("subject mapping rows after rolled-back deletion = %d, want 1", count)
	}
	for _, table := range []string{"user_preferences", "user_consents"} {
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id=?`, userID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("%s rows after rolled-back deletion = %d, want 1", table, count)
		}
	}
	updated, err := data.GetRequest(ctx, userID, request.ID)
	if err != nil || updated.Status != "failed" || updated.ErrorCode != "DELETION_FAILED" {
		t.Fatalf("failed deletion request = %+v, err %v", updated, err)
	}
}

func TestPrivacyCleanupOutboxRetainsFailedTaskAndRequest(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	data := NewUserDataService(st)
	root := t.TempDir()
	data.ConfigureProfileAssetDirectory(filepath.Join(root, "assets"))
	key := make([]byte, appcrypto.KeySize)
	data.ConfigureExportStorage(filepath.Join(root, "exports"), key)
	request, _, err := data.CreateRequest(ctx, 83, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',user_id=NULL WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	outsidePath := filepath.Join(root, "outside", "asset.png")
	sealedReference, err := encryptPrivacyCleanupReference(key, privacyCleanupReference{OwnerColumn: "filename user_<user_id>_*", OwnerValue: "83", Resource: outsidePath})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts,next_attempt_at,last_error_code,created_at,updated_at) VALUES('cleanup-task',?,?,'file','files.profile_assets','file',?,0,0,NULL,1,1)`, request.ID, request.SubjectID, sealedReference); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if err := data.ProcessPrivacyCleanupOutbox(ctx, request.ID); err != nil {
			t.Fatalf("ProcessPrivacyCleanupOutbox() attempt %d: %v", attempt, err)
		}
		if attempt < 3 {
			if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET next_attempt_at=0 WHERE id='cleanup-task'`); err != nil {
				t.Fatal(err)
			}
		}
	}
	var attempts int
	var retryAt int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT attempts,next_attempt_at FROM privacy_cleanup_outbox WHERE id='cleanup-task'`).Scan(&attempts, &retryAt); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || retryAt < time.Now().UTC().Unix()+23*60*60 {
		t.Fatalf("cleanup retry state attempts=%d run_after=%d, want three attempts and a daily retry", attempts, retryAt)
	}
	var status, errorCode string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status,error_code FROM privacy_requests WHERE id=?`, request.ID).Scan(&status, &errorCode); err != nil {
		t.Fatal(err)
	}
	if status != "processing" || errorCode != "cleanup_failed" {
		t.Fatalf("request status=%q error_code=%q, want processing/cleanup_failed", status, errorCode)
	}
}

func TestModeratorDeletionIsPurgedByDailyCleanupAfterRetention(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "moderator-delete", "moderator-delete@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	adminUsers := NewUserAdminService(st)
	if _, err := adminUsers.DeleteUser(ctx, userID, "moderator-delete", "moderation reason for deletion"); err != nil {
		t.Fatal(err)
	}
	var requestID string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM privacy_requests WHERE user_id=? AND kind='delete'`, userID).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE id=?`, requestID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET purge_after=946684800 WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.SetAuditService(NewAuditService(st))
	if err := data.DailyCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	var users, queued int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_requests WHERE id=? AND status='completed' AND user_id IS NULL`, requestID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if users != 0 || queued != 1 {
		t.Fatalf("purged users=%d completed anonymous requests=%d, want 0/1", users, queued)
	}
}

func TestModeratorDeletionCleanupDrainsSeparateServerDatabaseOutbox(t *testing.T) {
	st := newSplitSchemaStore(t)
	ctx := context.Background()
	created, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "moderator-server-cleanup", "moderator-server-cleanup@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := created.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO compliance_breaches(id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,created_at,updated_at) VALUES('breach-moderator-cleanup','open','high','privacy','summary','description','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','manual','profile',1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO breach_notifications(breach_id,user_id,status,queued_at) VALUES('breach-moderator-cleanup',?,'queued','2026-01-01T00:00:00Z')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUserAdminService(st).DeleteUser(ctx, userID, "moderator-server-cleanup", "moderation reason for server cleanup"); err != nil {
		t.Fatalf("schedule moderator deletion: %v", err)
	}
	var requestID string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM privacy_requests WHERE user_id=? AND kind='delete'`, userID).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE user_id=? AND kind='delete'`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET purge_after=946684800 WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.ConfigureExportStorage(filepath.Join(t.TempDir(), "exports"), make([]byte, appcrypto.KeySize))
	if err := data.DailyCleanup(ctx); err != nil {
		t.Fatalf("daily moderator cleanup: %v", err)
	}
	var userCount, notificationCount, completedCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&userCount); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM breach_notifications WHERE user_id=?`, userID).Scan(&notificationCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_requests WHERE id=? AND kind='delete' AND status='completed' AND user_id IS NULL`, requestID).Scan(&completedCount); err != nil {
		t.Fatal(err)
	}
	if userCount != 0 || notificationCount != 0 || completedCount != 1 {
		t.Fatalf("moderator cleanup state: users=%d server_notifications=%d completed_requests=%d", userCount, notificationCount, completedCount)
	}
}

func TestModeratorDeletionWaitsForOrganizationOwnershipTransfer(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "moderator-owner", "moderator-owner@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	orgResult, err := st.UsersDB.ExecContext(ctx, `INSERT INTO organizations(name,slug,owner_id) VALUES('Owned','moderator-owned',?)`, userID)
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := orgResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewUserAdminService(st).DeleteUser(ctx, userID, "moderator-owner", "moderation reason for deletion")
	var ownershipErr *OrgOwnershipTransferRequiredError
	if !errors.As(err, &ownershipErr) || !errors.Is(err, ErrOrgOwnershipTransferRequired) {
		t.Fatalf("DeleteUser error = %v, want ownership transfer error", err)
	}
	if len(ownershipErr.Slugs) != 1 || ownershipErr.Slugs[0] != "moderator-owned" {
		t.Fatalf("owned organization slugs = %#v, want moderator-owned", ownershipErr.Slugs)
	}
	var users, pendingRequests, suspended int
	var deletedAt, purgeAfter string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MAX(suspended),0),COALESCE(MAX(deleted_at),''),COALESCE(MAX(purge_after),'') FROM users WHERE id=?`, userID).Scan(&users, &suspended, &deletedAt, &purgeAfter); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_requests WHERE user_id=? AND kind='delete'`, userID).Scan(&pendingRequests); err != nil {
		t.Fatal(err)
	}
	if users != 1 || suspended != 0 || deletedAt != "" || purgeAfter != "" || pendingRequests != 0 {
		t.Fatalf("owner state changed after rejected deletion: users=%d suspended=%d deleted_at=%q purge_after=%q requests=%d", users, suspended, deletedAt, purgeAfter, pendingRequests)
	}
	newOwnerResult, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "moderator-successor", "moderator-successor@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	newOwnerID, err := newOwnerResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, membership := range []struct {
		userID int64
		role   string
	}{{userID, "owner"}, {newOwnerID, "member"}} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_members(org_id,user_id,role,joined_at) VALUES(?,?,?,?)`, orgID, membership.userID, membership.role, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewOrgService(st).TransferOwnership(ctx, orgID, userID, newOwnerID); err != nil {
		t.Fatalf("transfer ownership after conflict: %v", err)
	}
	if _, err := NewUserAdminService(st).DeleteUser(ctx, userID, "moderator-owner", "moderation reason for deletion"); err != nil {
		t.Fatalf("delete after ownership transfer: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE user_id=? AND kind='delete'`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET purge_after=946684800 WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	if err := NewUserDataService(st).ProcessMaturedModeratorDeletions(ctx); err != nil {
		t.Fatalf("purge after ownership transfer: %v", err)
	}
	var remainingUsers, ownerID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&remainingUsers); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT owner_id FROM organizations WHERE id=?`, orgID).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	if remainingUsers != 0 || ownerID != newOwnerID {
		t.Fatalf("post-transfer purge kept old account=%d and organization owner=%d, want 0/%d", remainingUsers, ownerID, newOwnerID)
	}
}

func TestDeletionStatusCapabilityIsHashedAndConsumedOnce(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "status-subject", "status@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.SetAuditService(NewAuditService(st))
	request, reused, capability, err := data.CreateDeletionRequest(ctx, userID)
	if err != nil || reused || len(capability) != 43 {
		t.Fatalf("CreateDeletionRequest = reused %t, capability length %d, err %v", reused, len(capability), err)
	}
	digest := sha256.Sum256([]byte(capability))
	var storedHash string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status_hash FROM privacy_requests WHERE id=?`, request.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || strings.Contains(storedHash, capability) {
		t.Fatalf("stored status capability hash = %q", storedHash)
	}
	if _, _, duplicateCapability, err := data.CreateDeletionRequest(ctx, userID); err != nil || duplicateCapability != "" {
		t.Fatalf("duplicate deletion capability = %q, err %v", duplicateCapability, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	status, err := data.GetPublicDeletionStatus(ctx, request.ID)
	if err != nil || status.Status != "completed" {
		t.Fatalf("public deletion status = %+v, err %v", status, err)
	}
	if _, err := data.ConsumeDeletionStatus(ctx, request.ID, strings.Repeat("x", 43)); err == nil {
		t.Fatal("invalid capability was accepted")
	}
	consumed, err := data.ConsumeDeletionStatus(ctx, request.ID, capability)
	if err != nil || consumed != "completed" {
		t.Fatalf("ConsumeDeletionStatus = %q, err %v", consumed, err)
	}
	if _, err := data.ConsumeDeletionStatus(ctx, request.ID, capability); err == nil {
		t.Fatal("status capability was reusable")
	}
}
