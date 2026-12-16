package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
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
	data := NewUserDataService(st)
	data.SetAuditService(NewAuditService(st))
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_data_requests SET cooling_until='2000-01-01T00:00:00Z' WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err != nil {
		t.Fatalf("ProcessNextDeletion: %v", err)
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
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT user_id,status,subject_id FROM user_data_requests WHERE id=?`, request.ID).Scan(&retainedUserID, &status, &subjectID); err != nil {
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
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_data_requests SET cooling_until='2000-01-01T00:00:00Z' WHERE id=?`, request.ID); err != nil {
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
	var requestID, source string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id,deletion_source FROM user_data_requests WHERE user_id=? AND kind='deletion'`, userID).Scan(&requestID, &source); err != nil {
		t.Fatal(err)
	}
	if source != "moderation" {
		t.Fatalf("deletion source=%q, want moderation", source)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_data_requests SET cooling_until='2000-01-01T00:00:00Z' WHERE id=?`, requestID); err != nil {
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
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_data_requests WHERE id=? AND status='completed' AND user_id IS NULL`, requestID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if users != 0 || queued != 1 {
		t.Fatalf("purged users=%d completed anonymous requests=%d, want 0/1", users, queued)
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
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_data_requests WHERE user_id=? AND kind='deletion'`, userID).Scan(&pendingRequests); err != nil {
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
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_data_requests SET cooling_until='2000-01-01T00:00:00Z' WHERE user_id=? AND kind='deletion'`, userID); err != nil {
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
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status_capability_hash FROM user_data_requests WHERE id=?`, request.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || strings.Contains(storedHash, capability) {
		t.Fatalf("stored status capability hash = %q", storedHash)
	}
	if _, _, duplicateCapability, err := data.CreateDeletionRequest(ctx, userID); err != nil || duplicateCapability != "" {
		t.Fatalf("duplicate deletion capability = %q, err %v", duplicateCapability, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_data_requests SET cooling_until='2000-01-01T00:00:00Z' WHERE id=?`, request.ID); err != nil {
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
