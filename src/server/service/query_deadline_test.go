package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/store"
)

type deadlineRecordingDB struct {
	store.DatabaseAccess
	deadlines      []recordedDeadline
	writeDeadlines []recordedDeadline
}

type recordedDeadline struct {
	deadline  time.Time
	remaining time.Duration
}

func (db *deadlineRecordingDB) record(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	db.deadlines = append(db.deadlines, recordedDeadline{deadline: deadline, remaining: time.Until(deadline)})
}

func (db *deadlineRecordingDB) recordWrite(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	db.writeDeadlines = append(db.writeDeadlines, recordedDeadline{deadline: deadline, remaining: time.Until(deadline)})
}

func (db *deadlineRecordingDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	db.record(ctx)
	return db.DatabaseAccess.QueryContext(ctx, query, args...)
}

func (db *deadlineRecordingDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	db.recordWrite(ctx)
	return db.DatabaseAccess.ExecContext(ctx, query, args...)
}

func (db *deadlineRecordingDB) ExecContextWithTimeout(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, timeout)
	defer cancelQuery()
	db.recordWrite(queryCtx)
	if writer, ok := db.DatabaseAccess.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	return db.DatabaseAccess.ExecContext(queryCtx, query, args...)
}

func (db *deadlineRecordingDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	db.record(ctx)
	return db.DatabaseAccess.QueryRowContext(ctx, query, args...)
}

func requireQueryDeadline(t *testing.T, db *deadlineRecordingDB, want time.Duration, count int) {
	t.Helper()
	if len(db.deadlines) != count {
		t.Fatalf("recorded %d query deadlines, want %d", len(db.deadlines), count)
	}
	for i, deadline := range db.deadlines {
		remaining := deadline.remaining
		if remaining < want-time.Second || remaining > want {
			t.Errorf("query %d deadline has %s remaining, want within 1s of %s", i, remaining, want)
		}
	}
}

func requireWriteDeadline(t *testing.T, db *deadlineRecordingDB, want time.Duration, count int) {
	t.Helper()
	if len(db.writeDeadlines) != count {
		t.Fatalf("recorded %d write deadlines, want %d", len(db.writeDeadlines), count)
	}
	for i, deadline := range db.writeDeadlines {
		remaining := deadline.remaining
		if remaining < want-time.Second || remaining > want {
			t.Errorf("write %d deadline has %s remaining, want within 1s of %s", i, remaining, want)
		}
	}
}

func TestAuthQueriesHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	auth := NewAuthService(st)

	if err := auth.ExternalUsernameAvailable(context.Background(), "available-user", true); err != nil {
		t.Fatalf("ExternalUsernameAvailable: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)

	db.deadlines = nil
	if _, err := auth.AuthenticateAdmin(context.Background(), "missing-admin", "invalid-password"); err == nil {
		t.Fatal("AuthenticateAdmin accepted a missing administrator")
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)

	db.deadlines = nil
	if _, err := auth.PrimaryAdminID(context.Background()); err == nil {
		t.Fatal("PrimaryAdminID succeeded without a primary administrator")
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)

	db.deadlines = nil
	if err := auth.CreatePrimaryAdmin(context.Background(), "deadline-admin", "StrongPass123!", "deadline@example.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	db.deadlines = nil
	if _, err := auth.GetAdminByID(context.Background(), 1); err != nil {
		t.Fatalf("GetAdminByID: %v", err)
	}
	if _, err := auth.GetAdminByUsername(context.Background(), "deadline-admin"); err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 2)

	db.writeDeadlines = nil
	if _, _, _, _, err := auth.AuthenticateSharedLogin(context.Background(), "deadline-admin", "StrongPass123!", "192.0.2.12", "test"); err != nil {
		t.Fatalf("AuthenticateSharedLogin: %v", err)
	}
	requireWriteDeadline(t, db, 10*time.Second, 1)

	db.deadlines = nil
	if _, err := auth.authenticateAdminIdentifier(context.Background(), "deadline-admin", "StrongPass123!"); err != nil {
		t.Fatalf("authenticateAdminIdentifier: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)

	db.deadlines = nil
	if err := auth.VerifyAdminPassword(context.Background(), 1, "StrongPass123!"); err != nil {
		t.Fatalf("VerifyAdminPassword: %v", err)
	}
	if _, err := auth.PasswordChangeRequired(context.Background(), "admin", 1); err != nil {
		t.Fatalf("PasswordChangeRequired: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 2)
}

func TestIPBlockMaintenanceWritesUseBulkDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	auth := NewAuthService(st)
	ctx := context.Background()

	if _, err := auth.PurgeExpiredIPBlocks(ctx); err != nil {
		t.Fatalf("PurgeExpiredIPBlocks: %v", err)
	}
	requireWriteDeadline(t, db, 60*time.Second, 1)
	db.writeDeadlines = nil

	if _, err := auth.ReleaseExpiredIPBlocks(ctx, time.Now().UTC()); err != nil {
		t.Fatalf("ReleaseExpiredIPBlocks: %v", err)
	}
	requireWriteDeadline(t, db, 60*time.Second, 1)
	db.writeDeadlines = nil

	if _, err := auth.CleanupIPBlockHistory(ctx, time.Now().UTC(), 90); err != nil {
		t.Fatalf("CleanupIPBlockHistory: %v", err)
	}
	requireWriteDeadline(t, db, 60*time.Second, 1)
}

func TestOrganizationAuditCleanupUsesBulkDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	audit := NewOrgAuditService(st)
	if err := audit.Record(context.Background(), 42, nil, "org.member.added", "user:23", "role=member"); err != nil {
		t.Fatalf("record organization audit event: %v", err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	if _, err := audit.Cleanup(context.Background()); err != nil {
		t.Fatalf("cleanup organization audit events: %v", err)
	}
	requireQueryDeadline(t, db, 60*time.Second, 2)
	if len(db.writeDeadlines) != 3 {
		t.Fatalf("recorded %d write deadlines, want schema and two bulk deletes", len(db.writeDeadlines))
	}
	firstWrite, bulkWrites := db.writeDeadlines[:1], db.writeDeadlines[1:]
	db.writeDeadlines = firstWrite
	requireWriteDeadline(t, db, 10*time.Second, 1)
	db.writeDeadlines = bulkWrites
	requireWriteDeadline(t, db, 60*time.Second, 2)
}

func TestAdditionalAuthReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(context.Background(), "deadline-admin", "StrongPass123!", "deadline@example.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	user, err := auth.RegisterUser(context.Background(), "deadline-user", "user-deadline@example.test", "StrongPass123!")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	adminSession, err := auth.CreateSession(context.Background(), 1, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	userSession, _, err := auth.CreateUserSessionWithMetadata(context.Background(), user.ID, false, "192.0.2.44", "deadline-test")
	if err != nil {
		t.Fatalf("CreateUserSessionWithMetadata: %v", err)
	}
	partialToken, err := auth.IssuePartialSession(context.Background(), "user", user.ID)
	if err != nil {
		t.Fatalf("IssuePartialSession: %v", err)
	}
	resetToken, err := auth.CreatePasswordResetToken(context.Background(), user.Email, "user")
	if err != nil || resetToken == "" {
		t.Fatalf("CreatePasswordResetToken: token_empty=%v err=%v", resetToken == "", err)
	}

	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	ctx := context.Background()

	if _, err := auth.SessionMustChangePassword(ctx, "admin", adminSession); err != nil {
		t.Fatalf("SessionMustChangePassword: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
	db.deadlines = nil
	if _, err := auth.PartialSessionAuthMethod(ctx, partialToken); err != nil {
		t.Fatalf("PartialSessionAuthMethod: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
	db.deadlines = nil
	if _, _, _, err := auth.LookupPartialSession(ctx, partialToken); err != nil {
		t.Fatalf("LookupPartialSession: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
	db.deadlines = nil
	if _, err := auth.AdminCount(ctx); err != nil {
		t.Fatalf("AdminCount: %v", err)
	}
	if _, err := auth.HasPasskeyCredentials(ctx, "user", user.ID); err != nil {
		t.Fatalf("HasPasskeyCredentials: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 2)
	db.deadlines = nil
	if _, err := auth.AuthenticateUser(ctx, user.Username, "StrongPass123!"); err != nil {
		t.Fatalf("AuthenticateUser: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)
	db.deadlines = nil
	if _, err := auth.GetUserByIdentifier(ctx, user.Username); err != nil {
		t.Fatalf("GetUserByIdentifier: %v", err)
	}
	if _, err := auth.GetUserByUsername(ctx, user.Username); err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 2)
	db.deadlines = nil
	if _, err := auth.NeedsSetup(ctx); err != nil {
		t.Fatalf("NeedsSetup: %v", err)
	}
	if _, _, err := auth.ValidatePasswordResetToken(ctx, resetToken); err != nil {
		t.Fatalf("ValidatePasswordResetToken: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 2)
	db.deadlines = nil
	if _, err := auth.SessionCreatedAt(ctx, "user", userSession); err != nil {
		t.Fatalf("SessionCreatedAt: %v", err)
	}
	if _, err := auth.GetUserSessions(ctx, user.ID, "user"); err != nil {
		t.Fatalf("GetUserSessions: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 3)
}

func TestModerationAndPrivacyQueriesHaveDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db

	if _, err := NewOrgService(st).ListForModeration(context.Background(), 10); err != nil {
		t.Fatalf("ListForModeration: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)

	db.deadlines = nil
	privacy := NewUserDataService(st)
	request, _, err := privacy.CreateRequest(context.Background(), 42, "export")
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if _, err := privacy.GetRequest(context.Background(), 42, request.ID); err != nil {
		t.Fatalf("GetRequest: %v", err)
	}
	if _, err := privacy.ListRequests(context.Background(), 42); err != nil {
		t.Fatalf("ListRequests: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 2)
}

func TestOrganizationReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	orgs := NewOrgService(st)
	ctx := context.Background()
	check := func(name string, want time.Duration, count int, fn func()) {
		t.Run(name, func(t *testing.T) {
			db.deadlines = nil
			fn()
			requireQueryDeadline(t, db, want, count)
		})
	}

	check("owned_count", 5*time.Second, 1, func() { _, _ = orgs.CountOwnedOrgs(ctx, 42) })
	check("user_orgs", 15*time.Second, 1, func() { _, _ = orgs.GetUserOrganizations(ctx, 42) })
	check("user_org_summaries", 15*time.Second, 1, func() { _, _ = orgs.GetUserOrganizationsWithSummary(ctx, 42) })
	check("public_orgs", 15*time.Second, 1, func() { _, _ = orgs.GetUserPublicOrganizations(ctx, 42) })
	check("moderation_page", 15*time.Second, 1, func() { _, _, _ = orgs.ListModerationPage(ctx, 0, 25, "", "") })
	check("moderation_detail", 15*time.Second, 1, func() { _, _ = orgs.GetModerationOrganization(ctx, "missing-org") })
	check("org_members", 5*time.Second, 1, func() { _, _ = orgs.GetOrgMembers(ctx, 42) })
	check("org_member_details", 15*time.Second, 1, func() { _, _ = orgs.GetMembersWithUsernames(ctx, 42) })
	check("org_sessions", 15*time.Second, 2, func() { _, _, _ = orgs.ListOrgSessions(ctx, 42, 1, 25) })
	check("membership", 15*time.Second, 1, func() { _, _, _ = orgs.IsMember(ctx, 42, 42) })
	check("email_lookup", 5*time.Second, 1, func() { _, _ = orgs.EmailHasAccount(ctx, "missing@example.test") })
	check("org_by_slug", 5*time.Second, 1, func() { _, _ = orgs.GetOrganizationBySlug(ctx, "missing-org") })
	check("org_by_id", 5*time.Second, 1, func() { _, _ = orgs.GetOrganizationByID(ctx, 42) })
	check("email_settings", 5*time.Second, 1, func() { _, _ = orgs.GetOrgEmailSettings(ctx, 42) })
	check("email_verification", 5*time.Second, 1, func() { _, _ = orgs.OrgEmailVerificationValid(ctx, "missing-token", time.Now()) })
	check("org_tokens", 5*time.Second, 1, func() { _, _ = orgs.ListOrgTokens(ctx, 42) })
	check("purge_scan", 5*time.Second, 1, func() { _ = orgs.PurgeDeletedOrganizations(ctx) })
	check("moderation_status_fallback", 5*time.Second, 1, func() { _ = orgs.SetModerationStatus(ctx, "missing-org", "active", 1) })
	check("soft_delete_lookup", 5*time.Second, 1, func() { _, _ = orgs.SoftDeleteForModeration(ctx, "missing-org") })
	check("add_member_email_lookup", 5*time.Second, 1, func() { _ = orgs.AddMemberByEmail(ctx, 42, "missing@example.test", "member") })
	check("remove_member_lookup", 5*time.Second, 1, func() { _ = orgs.RemoveMember(ctx, 42, 42) })
	check("change_role_lookup", 5*time.Second, 1, func() { _ = orgs.ChangeMemberRole(ctx, 42, 42, "admin") })
	check("add_member_id_lookup", 5*time.Second, 1, func() { _ = orgs.AddMemberByUserID(ctx, 42, 42, "member") })
}

func TestURLReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	urls := NewURLService(st)
	created, err := urls.CreateURLForUser(context.Background(), 42, &model.CreateURLRequest{LongURL: "https://caslink.test/deadline", CustomCode: "deadline"})
	if err != nil {
		t.Fatalf("CreateURLForUser: %v", err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	ctx := context.Background()
	check := func(name string, fn func()) {
		t.Run(name, func(t *testing.T) {
			db.deadlines = nil
			fn()
			requireQueryDeadline(t, db, 5*time.Second, 1)
		})
	}

	check("by_code", func() { _, _ = urls.GetURLByCode(ctx, created.ShortCode) })
	check("by_owner", func() { _, _ = urls.GetURLByCodeForOwner(ctx, created.ShortCode, "user", 42) })
	check("any", func() { _, _ = urls.GetURLByCodeAny(ctx, created.ShortCode) })
	check("raw", func() { _, _ = urls.getURLByCodeRaw(ctx, created.ShortCode) })
	check("user_page", func() { _, _ = urls.ListByUserPage(ctx, 42, 10, 0) })
	check("user_count", func() { _, _ = urls.CountByUser(ctx, 42) })
	check("org_page", func() { _, _ = urls.ListByOrgPage(ctx, 42, 10, 0) })
	check("org_count", func() { _, _ = urls.CountByOrg(ctx, 42) })
	check("code_exists", func() { _, _ = urls.codeExists(ctx, created.ShortCode) })
}

func TestAddDomainChecksHaveDeadlines(t *testing.T) {
	st := newTestDomainStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	service := NewDomainService(st, config.CustomDomainsConfig{MaxDomainsPerUser: 3})
	if _, err := service.AddDomain(context.Background(), "user", 42, "deadline-check.example"); err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 4)
}

func TestDomainLookupsHaveDeadlines(t *testing.T) {
	st := newTestDomainStore(t)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	service := NewDomainService(st, config.CustomDomainsConfig{})
	domain, err := service.AddDomain(context.Background(), "user", 42, "lookup-deadline.example")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	db.deadlines = nil
	if _, err := service.GetUserDomains(context.Background(), 42); err != nil {
		t.Fatalf("GetUserDomains: %v", err)
	}
	if _, err := service.GetOrgDomains(context.Background(), 42); err != nil {
		t.Fatalf("GetOrgDomains: %v", err)
	}
	if _, err := service.getDomainByID(context.Background(), domain.ID); err != nil {
		t.Fatalf("getDomainByID: %v", err)
	}
	if _, err := service.IsDomainVerifiedActive(context.Background(), domain.Domain); err != nil {
		t.Fatalf("IsDomainVerifiedActive: %v", err)
	}
	if _, err := service.Resolve(context.Background(), domain.Domain); !errors.Is(err, ErrDomainInactive) {
		t.Fatalf("Resolve error = %v, want ErrDomainInactive", err)
	}
	service.suspendCoveredForParent(context.Background(), domain.ID, "test")
	requireQueryDeadline(t, db, 5*time.Second, 6)
}

func TestRemainingUserReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(context.Background(), "deadline-admin", "StrongPass123!", "deadline@example.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	user, err := auth.RegisterUser(context.Background(), "deadline-user", "user-deadline@example.test", "StrongPass123!")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	ctx := context.Background()
	check := func(name string, want time.Duration, count int, fn func()) {
		t.Run(name, func(t *testing.T) {
			db.deadlines = nil
			fn()
			requireQueryDeadline(t, db, want, count)
		})
	}
	check("password_history", 5*time.Second, 2, func() {
		_, _ = auth.passwordWasUsed(ctx, "admin", 1, "not-the-current-password")
	})
	check("create_primary_admin", 5*time.Second, 1, func() {
		_ = auth.CreatePrimaryAdmin(ctx, "another-admin", "StrongPass123!", "another@example.test")
	})
	db.deadlines = nil
	_, _, _, _ = auth.SetAdminDisabled(ctx, "deadline-admin", true)
	if len(db.deadlines) != 2 {
		t.Fatalf("SetAdminDisabled recorded %d query deadlines, want 2", len(db.deadlines))
	}
	if remaining := db.deadlines[0].remaining; remaining < 14*time.Second || remaining > 15*time.Second {
		t.Errorf("admin lookup deadline has %s remaining, want 15s", remaining)
	}
	if remaining := db.deadlines[1].remaining; remaining < 4*time.Second || remaining > 5*time.Second {
		t.Errorf("admin guard deadline has %s remaining, want 5s", remaining)
	}
	db.deadlines = nil
	newEmail := "updated@example.test"
	_, _ = auth.UpdateUserProfile(ctx, user.ID, nil, nil, &newEmail)
	if len(db.deadlines) != 2 {
		t.Fatalf("UpdateUserProfile email recorded %d query deadlines, want 2", len(db.deadlines))
	}
	for index, want := range []time.Duration{5 * time.Second, 15 * time.Second} {
		remaining := db.deadlines[index].remaining
		if remaining < want-time.Second || remaining > want {
			t.Errorf("profile query %d deadline has %s remaining, want within 1s of %s", index, remaining, want)
		}
	}
	check("update_profile_reload", 15*time.Second, 1, func() {
		_, _ = auth.UpdateUserProfile(ctx, user.ID, nil, nil, nil)
	})
	check("appearance_preferences", 5*time.Second, 1, func() {
		_, _ = auth.GetUserAppearancePreferences(ctx, user.ID)
	})
	check("account_settings", 5*time.Second, 1, func() {
		_, _ = auth.GetUserAccountSettings(ctx, user.ID)
	})
	check("user_email_settings", 5*time.Second, 1, func() {
		_, _ = auth.GetUserEmailSettings(ctx, user.ID)
	})
	check("user_email_recipient", 5*time.Second, 1, func() {
		_, _ = auth.UserEmailRecipient(ctx, user.ID)
	})
	check("user_account_email_recipient", 5*time.Second, 1, func() {
		_, _ = auth.UserAccountEmailRecipient(ctx, user.ID)
	})
	check("email_verification", 5*time.Second, 1, func() {
		_ = auth.ValidateUserEmailVerification(ctx, "missing-token")
	})
	check("token_restriction_and_primary", 5*time.Second, 2, func() {
		_, _ = NewTokenService(st).PasswordChangeRequired(ctx, "admin", 1)
		_, _ = NewTokenService(st).IsPrimaryAdmin(ctx, 1)
	})
	check("external_account_lookup", 15*time.Second, 2, func() {
		_, _ = auth.FindExternalAccount(ctx, "missing-provider", "missing-subject")
	})
	check("lockout_status", 5*time.Second, 1, func() {
		_, _ = auth.AuthenticationLockout(ctx, "user", user.ID)
	})
	check("locked_accounts", 5*time.Second, 1, func() {
		_, _ = auth.ListLockedAccounts(ctx)
	})
	check("ip_blocks", 5*time.Second, 1, func() {
		_, _ = auth.ListIPBlocks(ctx)
	})
	check("ip_block_detail", 5*time.Second, 1, func() {
		_, _ = auth.GetIPBlock(ctx, "192.0.2.100")
	})
	check("ip_block_match", 5*time.Second, 1, func() {
		_, _ = auth.IPBlocked(ctx, "192.0.2.100")
	})
	check("passkey_account_resolution", 5*time.Second, 1, func() {
		_, _, _, _ = auth.ResolvePasskeyLoginAccount(ctx, user.Username)
	})
	check("invite_by_hash", 5*time.Second, 1, func() {
		_, _ = NewInviteService(st).getByHash(ctx, "missing-hash")
	})
	check("invite_by_id", 5*time.Second, 1, func() {
		_, _ = NewInviteService(st).GetInviteByID(ctx, -1)
	})
	check("invite_list", 5*time.Second, 1, func() {
		_, _ = NewInviteService(st).ListInvitesByKind(ctx, InviteKindAdminRegistration, 0)
	})
	check("invite_history", 5*time.Second, 1, func() {
		_, _ = NewInviteService(st).ListInviteHistoryByKind(ctx, InviteKindAdminRegistration)
	})
	check("invite_creator_history", 5*time.Second, 1, func() {
		_, _ = NewInviteService(st).ListInviteHistoryByCreator(ctx, InviteKindAdminRegistration, 1)
	})
	notifications := NewNotificationService(st)
	check("notification_preferences", 5*time.Second, 1, func() {
		_, _ = notifications.UserPreferences(ctx, user.ID)
	})
	check("notification_list", 5*time.Second, 1, func() {
		_, _ = notifications.ListUserNotifications(ctx, user.ID, 10)
	})
	check("notification_unread_count", 5*time.Second, 1, func() {
		_, _ = notifications.UserUnreadCount(ctx, user.ID)
	})
	check("user_avatar", 5*time.Second, 1, func() {
		_, _, _ = auth.GetUserAvatar(ctx, user.ID)
	})
	check("saml_token_identity", 5*time.Second, 1, func() {
		_, _, _, _ = NewTokenService(st).SAMLTokenIdentity(ctx, -1)
	})
	check("namespace_user_and_org", 5*time.Second, 2, func() {
		_ = CheckNameAvailable(ctx, st, "available-user")
	})
	check("public_deletion_status", 5*time.Second, 1, func() {
		_, _ = NewUserDataService(st).GetPublicDeletionStatus(ctx, "00000000-0000-4000-8000-000000000000")
	})
}

func TestConsentAndClusterReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	user, err := NewAuthService(st).RegisterUser(context.Background(), "consent-deadline-user", "consent-deadline@example.test", "StrongPass123!")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	if _, err := st.UsersDB.ExecContext(context.Background(), `INSERT INTO user_consents (user_id,category,value,policy_version,source,created_at) VALUES (?,'essential',1,'v1','account_update',CURRENT_TIMESTAMP)`, user.ID); err != nil {
		t.Fatalf("insert user consent: %v", err)
	}
	if _, err := NewUserConsentService(st, NewAuditService(st)).List(context.Background(), user.ID); err != nil {
		t.Fatalf("list user consents: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)

	cluster := newClusterTestStore(t)
	clusterDB := &deadlineRecordingDB{DatabaseAccess: cluster.store.ServerDB}
	cluster.store.ServerDB = clusterDB
	if _, err := cluster.store.ServerDB.ExecContext(context.Background(), `INSERT INTO app_secrets (name,value,version,updated_at) VALUES ('installation_secret','x',1,'2026-12-26T00:00:00Z'),('cookie_signing_key','x',2,'2026-12-26T00:00:00Z'),('csrf_token_secret','x',3,'2026-12-26T00:00:00Z')`); err != nil {
		t.Fatalf("insert cluster secrets: %v", err)
	}
	if _, err := cluster.store.ServerDB.ExecContext(context.Background(), `INSERT INTO learned_origins (host,observed_at) VALUES ('example.test',123)`); err != nil {
		t.Fatalf("insert learned origin: %v", err)
	}
	clusterDB.deadlines = nil
	if _, _, _, _, _, err := cluster.heartbeatVersions(context.Background()); err != nil {
		t.Fatalf("read heartbeat versions: %v", err)
	}
	requireQueryDeadline(t, clusterDB, 5*time.Second, 4)
	clusterDB.deadlines = nil
	if _, err := cluster.sharedSecretVersions(context.Background()); err != nil {
		t.Fatalf("read shared secret versions: %v", err)
	}
	requireQueryDeadline(t, clusterDB, 5*time.Second, 1)
	if _, err := cluster.store.ServerDB.ExecContext(context.Background(), `CREATE TABLE srv_nodes (id TEXT PRIMARY KEY,status TEXT NOT NULL)`); err != nil {
		t.Fatalf("create cluster nodes: %v", err)
	}
	if _, err := cluster.store.ServerDB.ExecContext(context.Background(), `INSERT INTO srv_nodes (id,status) VALUES ('node-a','healthy')`); err != nil {
		t.Fatalf("insert healthy node: %v", err)
	}
	clusterDB.deadlines = nil
	if nodeID, err := cluster.lowestHealthyNodeID(context.Background()); err != nil || nodeID != "node-a" {
		t.Fatalf("lowest healthy node = %q, %v", nodeID, err)
	}
	requireQueryDeadline(t, clusterDB, 5*time.Second, 1)
}

func TestActivationQRAndRootRecoveryReadsHaveOperationDeadlines(t *testing.T) {
	st := newFullSchemaStore(t)
	activation, err := NewUserAdminService(st).CreatePendingUserActivation(context.Background(), "activation-deadline-user", "activation-deadline@example.test", "user", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create pending activation: %v", err)
	}
	usersDB := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = usersDB
	if err := NewAuthService(st).ValidateUserActivationToken(context.Background(), activation.Token); err != nil {
		t.Fatalf("validate activation token: %v", err)
	}
	requireQueryDeadline(t, usersDB, 5*time.Second, 1)
	usersDB.deadlines = nil
	if _, _, err := NewQRService(st).getFromCache(context.Background(), -1, &QRCodeOptions{Format: "png", Size: 200, Style: "square"}); err == nil {
		t.Fatal("missing QR cache entry unexpectedly succeeded")
	}
	requireQueryDeadline(t, usersDB, 5*time.Second, 1)

	serverDB := &deadlineRecordingDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = serverDB
	rotation, err := NewRootSecretRotationService(st, t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatalf("create root secret rotation service: %v", err)
	}
	if _, err := rotation.appSecretBytes(context.Background(), "missing-secret"); err == nil {
		t.Fatal("missing app secret unexpectedly succeeded")
	}
	requireQueryDeadline(t, serverDB, 5*time.Second, 1)
	serverDB.deadlines = nil
	if _, err := previousEncryptionKeyForGrace(context.Background(), st, make([]byte, 32)); err == nil {
		t.Fatal("missing previous encryption key unexpectedly succeeded")
	}
	requireQueryDeadline(t, serverDB, 15*time.Second, 1)
}

func TestBillingReadsHaveOperationDeadlines(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	billing, err := NewBillingService(st, make([]byte, 32))
	if err != nil {
		t.Fatalf("create billing service: %v", err)
	}
	plan, err := billing.CreatePlan(ctx, BillingPlan{Name: "Deadline plan", Currency: "USD", Monthly: 100, Yearly: 1000, Active: true})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	account, err := billing.EnsureAccount(ctx, "user", 1001, "Deadline account", "deadline@example.test", "USD")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	billing.db = db

	if _, err := billing.ListPlans(ctx, true); err != nil {
		t.Fatalf("ListPlans: %v", err)
	}
	if _, err := billing.ListProviders(ctx); err != nil {
		t.Fatalf("ListProviders: %v", err)
	}
	if _, err := billing.readBillingAccount(ctx, account.OwnerType, account.OwnerID); err != nil {
		t.Fatalf("readBillingAccount: %v", err)
	}
	if _, err := billing.UsageTotal(ctx, account.ID, "missing-meter", 1, 2); err != nil {
		t.Fatalf("UsageTotal: %v", err)
	}
	if _, err := billing.ListTaxRates(ctx); err != nil {
		t.Fatalf("ListTaxRates: %v", err)
	}
	if _, err := billing.DefaultTaxRate(ctx); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("DefaultTaxRate: %v", err)
	}
	if _, err := billing.ProvidersInPriorityOrder(ctx); err != nil {
		t.Fatalf("ProvidersInPriorityOrder: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 7)

	db.deadlines = nil
	if _, err := billing.CreateSubscription(ctx, account.ID, plan.ID, "monthly", "deadline-subscription"); err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)

	db.deadlines = nil
	if _, err := billing.ListCreditNotes(ctx, account.ID, 10); err != nil {
		t.Fatalf("ListCreditNotes: %v", err)
	}
	requireQueryDeadline(t, db, 15*time.Second, 1)
	db.deadlines = nil
	if _, err := billing.BillingReportSnapshot(ctx); err != nil {
		t.Fatalf("BillingReportSnapshot: %v", err)
	}
	requireQueryDeadline(t, db, 2*time.Minute, 8)

	db.deadlines = nil
	if err := billing.processBillingRenewals(ctx); err != nil {
		t.Fatalf("processBillingRenewals: %v", err)
	}
	if err := billing.ProcessWebhookEvents(ctx); err != nil {
		t.Fatalf("ProcessWebhookEvents: %v", err)
	}
	requireQueryDeadline(t, db, 60*time.Second, 2)

	db.deadlines = nil
	if _, _, err := billing.CalculateTax(ctx, "US", "", "digital_service", 100, false, "", time.Now().UTC().Unix()); err != nil {
		t.Fatalf("CalculateTax: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 3)

	db.deadlines = nil
	db.writeDeadlines = nil
	if _, err := billing.writeExecContext(ctx, `UPDATE billing_settings SET integer_value=? WHERE setting_key='default_tax_rate_bps'`, 0); err != nil {
		t.Fatalf("billing write: %v", err)
	}
	requireWriteDeadline(t, db, 10*time.Second, 1)

	db.deadlines = nil
	db.writeDeadlines = nil
	if _, err := billing.writeExecContextWithTimeout(ctx, 5*time.Minute, `UPDATE billing_settings SET integer_value=? WHERE setting_key='default_tax_rate_bps'`, 0); err != nil {
		t.Fatalf("billing schema write: %v", err)
	}
	requireWriteDeadline(t, db, 5*time.Minute, 1)
}

func TestRecoveryClaimRecheckHasOperationDeadline(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := st.ServerDB.ExecContext(ctx, `CREATE TABLE srv_cluster_state(key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	claim, err := json.Marshal(clusterSetupRecoveryClaim{RequestID: "active-recovery", ClaimedAt: time.Now().UTC().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?)`, setupRecoveryClaimKey, "", string(claim), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	db := &deadlineRecordingDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = db
	if _, won, err := NewClusterService(st).ClaimSetupRecovery(ctx); err != nil || won {
		t.Fatalf("active recovery claim won=%v err=%v", won, err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
}
