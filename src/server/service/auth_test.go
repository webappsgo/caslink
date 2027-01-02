package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestPartialSessionIsHashedAndSingleUse(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	token, err := svc.IssuePartialSession(context.Background(), "user", 42)
	if err != nil {
		t.Fatalf("IssuePartialSession: %v", err)
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var stored string
	if err := st.UsersDB.QueryRow(`SELECT id FROM partial_sessions WHERE id=?`, hash).Scan(&stored); err != nil {
		t.Fatalf("partial token digest not stored: %v", err)
	}
	if stored == token {
		t.Fatal("partial-session plaintext was persisted")
	}
	typ, id, err := svc.ConsumePartialSession(context.Background(), token)
	if err != nil || typ != "user" || id != 42 {
		t.Fatalf("ConsumePartialSession = %q,%d,%v", typ, id, err)
	}
	if _, _, err := svc.ConsumePartialSession(context.Background(), token); err == nil {
		t.Fatal("partial session was reusable")
	}
}

func TestPartialSessionRetainsOperatorAuthenticationMethod(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	token, err := svc.IssuePartialSessionWithAuthMethod(ctx, "admin", 7, "server_token")
	if err != nil {
		t.Fatalf("IssuePartialSessionWithAuthMethod: %v", err)
	}
	method, err := svc.PartialSessionAuthMethod(ctx, token)
	if err != nil || method != "server_token" {
		t.Fatalf("PartialSessionAuthMethod = %q, %v; want server_token", method, err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT auth_method FROM partial_sessions`).Scan(&method); err != nil {
		t.Fatalf("read persisted partial-session auth method: %v", err)
	}
	if method != "server_token" {
		t.Fatalf("persisted auth method = %q; want server_token", method)
	}
	if _, _, err := svc.ConsumePartialSession(ctx, token); err != nil {
		t.Fatalf("ConsumePartialSession: %v", err)
	}
	if _, err := svc.PartialSessionAuthMethod(ctx, token); err == nil {
		t.Fatal("consumed partial session retained an authentication method")
	}
}

func TestSAMLSessionIdentityRevokesMatchingSessions(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO admin_sessions(id,token_hash,admin_id,expires_at) VALUES('saml-admin-session',?,1,?)`, hashToken("saml-admin-token"), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("insert admin SAML session: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_sessions(id,token_hash,user_id,expires_at) VALUES('saml-user-session',?,1,?)`, hashToken("saml-user-token"), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("insert user SAML session: %v", err)
	}
	for _, session := range []struct{ kind, id string }{{"admin", "saml-admin-session"}, {"user", "saml-user-session"}} {
		if err := svc.SetSAMLSessionIdentity(ctx, session.kind, session.id, "saml:okta", "subject-1", "session-1"); err != nil {
			t.Fatalf("SetSAMLSessionIdentity(%s): %v", session.kind, err)
		}
		source, nameID, index, err := svc.SAMLSessionIdentity(ctx, session.kind, session.id)
		if err != nil || source != "saml:okta" || nameID != "subject-1" || index != "session-1" {
			t.Fatalf("SAMLSessionIdentity(%s) = %q,%q,%q,%v", session.kind, source, nameID, index, err)
		}
	}
	if err := svc.RevokeSAMLIdentitySessions(ctx, "saml:okta", "subject-1", "session-1"); err != nil {
		t.Fatalf("RevokeSAMLIdentitySessions: %v", err)
	}
	for _, target := range []struct {
		db    store.DatabaseAccess
		table string
		id    string
	}{{st.ServerDB, "admin_sessions", "saml-admin-session"}, {st.UsersDB, "user_sessions", "saml-user-session"}} {
		var count int
		if err := target.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+target.table+` WHERE id=?`, target.id).Scan(&count); err != nil || count != 0 {
			t.Fatalf("matching SAML session remains in %s: count=%d err=%v", target.table, count, err)
		}
	}
}

// Admin authentication: covers the primary-admin bootstrap path, successful
// login with a real Argon2id hash/verify round trip, wrong-password
// rejection, and last_login bookkeeping.
func TestAuthenticateAdmin_Success(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-horse-battery", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-horse-battery")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}
	if admin.Username != "steward" {
		t.Errorf("expected username %q, got %q", "steward", admin.Username)
	}
	if !admin.IsPrimary {
		t.Error("expected primary admin flag to be true")
	}
	if admin.LastLogin != nil {
		t.Error("expected LastLogin to be nil before first successful auth")
	}

	// Re-fetch to confirm last_login was updated as a side effect of the
	// successful authentication above.
	admin2, err := svc.AuthenticateAdmin(ctx, "steward", "correct-horse-battery")
	if err != nil {
		t.Fatalf("second AuthenticateAdmin failed: %v", err)
	}
	if admin2.LastLogin == nil {
		t.Error("expected LastLogin to be set after a prior successful login")
	}
}

func TestAuthServiceCustomReservedUsernamesApplyOnlyToRegularUsers(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	svc.SetReservedUsernames([]string{"Custom-Name"})
	if _, err := svc.RegisterUser(context.Background(), "custom-name", "user@example.test", "correct-horse-battery-staple"); err == nil {
		t.Fatal("regular-user registration accepted a configured reserved username")
	}
	if err := svc.CreatePrimaryAdmin(context.Background(), "custom-name", "correct-horse-battery-staple", "admin@example.test"); err != nil {
		t.Fatalf("custom regular-user name blocked Server Admin account: %v", err)
	}
}

// CreatePrimaryAdmin must refuse to create a second admin once one exists.
func TestCreatePrimaryAdmin_AlreadyExists(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "password1", "root@caslink.test"); err != nil {
		t.Fatalf("first CreatePrimaryAdmin failed: %v", err)
	}
	if err := svc.CreatePrimaryAdmin(ctx, "second", "password2", "second@caslink.test"); err == nil {
		t.Error("expected error when creating a second admin, got nil")
	}
}

func TestRecoverPrimaryAdminCredentialsRotatesPasswordAndProfileToken(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(ctx, "steward", "original-password", "root@caslink.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tokens := NewTokenService(st)
	oldToken, err := tokens.CreateToken(ctx, adminID, "admin", "profile", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO admin_sessions(id,token_hash,admin_id,expires_at) VALUES('old-session',?,?,?)`, hashToken("old-session-token"), adminID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	recoveredID, newToken, err := auth.RecoverPrimaryAdminCredentials(ctx, "replacement-password")
	if err != nil {
		t.Fatal(err)
	}
	if recoveredID != adminID {
		t.Fatalf("recovered admin ID = %d, want %d", recoveredID, adminID)
	}
	if _, err := auth.AuthenticateAdmin(ctx, "steward", "replacement-password"); err != nil {
		t.Fatalf("replacement password did not authenticate: %v", err)
	}
	if _, err := tokens.ValidateToken(ctx, oldToken); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("old profile token validation error = %v, want revoked", err)
	}
	newRecord, err := tokens.ValidateToken(ctx, newToken)
	if err != nil || newRecord.OwnerID != adminID || newRecord.Name != "profile" {
		t.Fatalf("new profile token record = %+v, %v", newRecord, err)
	}
	if err := auth.DeleteAdminSessions(ctx, adminID); err != nil {
		t.Fatal(err)
	}
	var sessions int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("remaining admin sessions = %d, err=%v", sessions, err)
	}
}

// Wrong password and a nonexistent username must produce indistinguishable
// errors — auth.go runs Argon2id against a dummy hash on the no-such-user
// path specifically so the two cases cannot be told apart.
func TestAuthenticateAdmin_WrongPasswordAndNoSuchUser(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	_, wrongPassErr := svc.AuthenticateAdmin(ctx, "steward", "wrong-password")
	if wrongPassErr == nil {
		t.Fatal("expected error for wrong password, got nil")
	}

	_, noSuchUserErr := svc.AuthenticateAdmin(ctx, "does-not-exist", "whatever-password")
	if noSuchUserErr == nil {
		t.Fatal("expected error for nonexistent admin, got nil")
	}

	if wrongPassErr.Error() != noSuchUserErr.Error() {
		t.Errorf("wrong-password and no-such-user errors must match to avoid leaking account existence: %q vs %q",
			wrongPassErr.Error(), noSuchUserErr.Error())
	}
}

// Empty credentials are handled the same way as any other non-matching
// input — no special-cased crash or bypass.
func TestAuthenticateAdmin_EmptyCredentials(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	if _, err := svc.AuthenticateAdmin(ctx, "", ""); err == nil {
		t.Error("expected error for empty username/password, got nil")
	}
	if _, err := svc.AuthenticateAdmin(ctx, "steward", ""); err == nil {
		t.Error("expected error for empty password, got nil")
	}
}

// Admin session lifecycle: create, validate, delete (logout), and confirm a
// deleted session no longer validates.
func TestAdminSession_CreateValidateDelete(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-password")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}

	sessionID, err := svc.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if sessionID == "" {
		t.Fatal("expected non-empty session ID")
	}

	got, err := svc.ValidateSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("ValidateSession failed: %v", err)
	}
	if got.ID != admin.ID {
		t.Errorf("expected admin ID %d, got %d", admin.ID, got.ID)
	}

	if err := svc.DeleteSession(ctx, sessionID); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}

	if _, err := svc.ValidateSession(ctx, sessionID); err == nil {
		t.Error("expected error validating a deleted (logged-out) session")
	}
}

func TestAdminSession_PasskeyAuthenticationProvenance(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if err := svc.CreatePrimaryAdmin(ctx, "passkey-admin", "passkey-password", "passkey-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	adminID, err := svc.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID: %v", err)
	}
	sessionID, err := svc.CreateSessionWithAuthMethod(ctx, adminID, "192.0.2.3", "test-agent", "passkey")
	if err != nil {
		t.Fatalf("CreateSessionWithAuthMethod(passkey): %v", err)
	}
	method, err := svc.AdminSessionAuthMethod(ctx, sessionID)
	if err != nil || method != "passkey" {
		t.Fatalf("AdminSessionAuthMethod = %q, %v; want passkey", method, err)
	}
}

func TestSessionCookieResolutionRequiresStoredTokenOrSessionID(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if err := svc.CreatePrimaryAdmin(ctx, "cookie-admin", "cookie-password", "cookie-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	adminID, err := svc.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID: %v", err)
	}
	token, err := svc.CreateSession(ctx, adminID, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	var sessionID string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT id FROM admin_sessions WHERE token_hash=?`, hashToken(token)).Scan(&sessionID); err != nil {
		t.Fatalf("resolve persisted session ID: %v", err)
	}
	if got, err := svc.SessionIDFromCookie(ctx, "admin", token); err != nil || got != sessionID {
		t.Fatalf("SessionIDFromCookie(token) = %q, %v; want %q", got, err, sessionID)
	}
	if got, err := svc.SessionIDFromCookie(ctx, "admin", sessionID); err != nil || got != sessionID {
		t.Fatalf("SessionIDFromCookie(session ID) = %q, %v; want %q", got, err, sessionID)
	}
	if got, err := svc.SessionIDFromCookie(ctx, "admin", "unknown-session"); !errors.Is(err, ErrInvalidWebSession) || got != "" {
		t.Fatalf("SessionIDFromCookie(unknown) = %q, %v; want invalid session", got, err)
	}
}

func TestSessionCreatedAtReturnsBothSessionTypes(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if err := svc.CreatePrimaryAdmin(ctx, "session-admin", "correct-password", "session-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	adminID, err := svc.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID: %v", err)
	}
	adminSession, err := svc.CreateSession(ctx, adminID, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	adminRowID, err := svc.SessionIDFromCookie(ctx, "admin", adminSession)
	if err != nil {
		t.Fatalf("resolve admin session row ID: %v", err)
	}
	user, err := svc.RegisterUser(ctx, "session-user", "session-user@caslink.test", "correct-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	userSession, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	userRowID, err := svc.SessionIDFromCookie(ctx, "user", userSession)
	if err != nil {
		t.Fatalf("resolve user session row ID: %v", err)
	}
	want := time.Now().Add(-10 * time.Minute).Unix()
	for _, tc := range []struct {
		kind string
		id   string
		db   store.DatabaseAccess
		tbl  string
	}{
		{kind: "admin", id: adminRowID, db: st.ServerDB, tbl: "admin_sessions"},
		{kind: "user", id: userRowID, db: st.UsersDB, tbl: "user_sessions"},
	} {
		if _, err := tc.db.ExecContext(ctx, `UPDATE `+tc.tbl+` SET created_at=? WHERE id=?`, want, tc.id); err != nil {
			t.Fatalf("set %s session creation time: %v", tc.kind, err)
		}
		got, err := svc.SessionCreatedAt(ctx, tc.kind, tc.id)
		if err != nil || got.Unix() != want {
			t.Errorf("SessionCreatedAt(%s) = %v, %v; want Unix %d", tc.kind, got, err, want)
		}
	}
	if _, err := svc.SessionCreatedAt(ctx, "admin", "missing-session"); err == nil {
		t.Error("SessionCreatedAt accepted an unknown session")
	}
	if _, err := svc.SessionCreatedAt(ctx, "other", adminSession); err == nil {
		t.Error("SessionCreatedAt accepted an unknown account type")
	}
}

// An unknown session ID must fail validation.
func TestAdminSession_ValidateUnknown(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if _, err := svc.ValidateSession(ctx, "does-not-exist"); err == nil {
		t.Error("expected error validating an unknown session ID")
	}
}

// An expired admin session must fail validation even though the row still
// exists — expiry is enforced in the SQL predicate, not by a cleanup job.
func TestAdminSession_Expired(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	svc.SetAuditService(NewAuditService(st))
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-password")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}

	expiredSessionID := "expired-admin-session"
	pastExpiry := time.Now().Add(-1 * time.Hour).Unix()
	_, err = st.ServerDB.ExecContext(ctx,
		`INSERT INTO admin_sessions (id, token_hash, admin_id, expires_at) VALUES (?, ?, ?, ?)`,
		expiredSessionID, hashToken(expiredSessionID), admin.ID, pastExpiry)
	if err != nil {
		t.Fatalf("failed to insert expired session: %v", err)
	}

	if _, err := svc.ValidateSession(ctx, expiredSessionID); err == nil {
		t.Error("expected error validating an expired session")
	}
	var action, details string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT action,details FROM audit_log WHERE action='admin.session_expired' ORDER BY id DESC LIMIT 1`).Scan(&action, &details); err != nil {
		t.Fatalf("expired-session audit event missing: %v", err)
	}
	if action != "admin.session_expired" || !strings.Contains(details, "admin_username=steward") || !strings.Contains(details, "session_id="+expiredSessionID) {
		t.Fatalf("expired-session audit event = %q %q", action, details)
	}
	var remaining int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE id=?`, expiredSessionID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("expired session count=%d err=%v, want 0", remaining, err)
	}
}

// The admin session absolute lifetime is fixed and does not honor remember-me.
func TestAdminSessionUsesFixedAbsoluteLifetime(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-password")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}

	shortID, err := svc.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	longID, err := svc.CreateSession(ctx, admin.ID, true)
	if err != nil {
		t.Fatalf("CreateSession with legacy remember flag failed: %v", err)
	}
	shortRowID, err := svc.SessionIDFromCookie(ctx, "admin", shortID)
	if err != nil {
		t.Fatal(err)
	}
	longRowID, err := svc.SessionIDFromCookie(ctx, "admin", longID)
	if err != nil {
		t.Fatal(err)
	}

	var shortExpiry, longExpiry int64
	if err := st.ServerDB.QueryRowContext(ctx,
		`SELECT expires_at FROM admin_sessions WHERE id = ?`, shortRowID).Scan(&shortExpiry); err != nil {
		t.Fatalf("failed to read short session expiry: %v", err)
	}
	if err := st.ServerDB.QueryRowContext(ctx,
		`SELECT expires_at FROM admin_sessions WHERE id = ?`, longRowID).Scan(&longExpiry); err != nil {
		t.Fatalf("failed to read long session expiry: %v", err)
	}

	if longExpiry-shortExpiry > 1 || shortExpiry-longExpiry > 1 {
		t.Errorf("session expiry changed with legacy remember flag: false=%d, true=%d", shortExpiry, longExpiry)
	}
}

// NeedsSetup reports true with no admins and false once one exists.
func TestNeedsSetup(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	needs, err := svc.NeedsSetup(ctx)
	if err != nil {
		t.Fatalf("NeedsSetup failed: %v", err)
	}
	if !needs {
		t.Error("expected NeedsSetup to be true with no admins")
	}

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	needs, err = svc.NeedsSetup(ctx)
	if err != nil {
		t.Fatalf("NeedsSetup failed: %v", err)
	}
	if needs {
		t.Error("expected NeedsSetup to be false once an admin exists")
	}
}

// RegisterUser + AuthenticateUser round trip, including case-insensitive
// username/email normalization.
func TestRegisterAndAuthenticateUser(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "Alice", "Alice@Example.com", "hunter2-hunter2")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	if user.Username != "alice" {
		t.Errorf("expected normalized username %q, got %q", "alice", user.Username)
	}
	if user.Email != "alice@example.com" {
		t.Errorf("expected normalized email %q, got %q", "alice@example.com", user.Email)
	}

	// Login by username.
	byUsername, err := svc.AuthenticateUser(ctx, "alice", "hunter2-hunter2")
	if err != nil {
		t.Fatalf("AuthenticateUser by username failed: %v", err)
	}
	if byUsername.ID != user.ID {
		t.Errorf("expected user ID %d, got %d", user.ID, byUsername.ID)
	}

	// Login by email, mixed case, to also exercise the identifier
	// normalization on the login path.
	byEmail, err := svc.AuthenticateUser(ctx, "ALICE@EXAMPLE.COM", "hunter2-hunter2")
	if err != nil {
		t.Fatalf("AuthenticateUser by email failed: %v", err)
	}
	if byEmail.ID != user.ID {
		t.Errorf("expected user ID %d, got %d", user.ID, byEmail.ID)
	}
}

// Registering a duplicate username or email must fail with a generic
// error that does not reveal which field collided.
func TestRegisterUser_DuplicateUsernameAndEmail(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if _, err := svc.RegisterUser(ctx, "bob", "bob@caslink.test", "password123"); err != nil {
		t.Fatalf("initial RegisterUser failed: %v", err)
	}

	if _, err := svc.RegisterUser(ctx, "bob", "someone-else@caslink.test", "password456"); err == nil {
		t.Error("expected error registering a duplicate username")
	}
	if _, err := svc.RegisterUser(ctx, "someone-else", "bob@caslink.test", "password789"); err == nil {
		t.Error("expected error registering a duplicate email")
	}
}

// Wrong password and a nonexistent identifier must be indistinguishable,
// mirroring the admin no-enumeration guarantee.
func TestAuthenticateUser_WrongPasswordAndNoSuchUser(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if _, err := svc.RegisterUser(ctx, "carol", "carol@caslink.test", "correct-password"); err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	_, wrongPassErr := svc.AuthenticateUser(ctx, "carol", "wrong-password")
	if wrongPassErr == nil {
		t.Fatal("expected error for wrong password, got nil")
	}

	_, noSuchUserErr := svc.AuthenticateUser(ctx, "no-such-user", "whatever-password")
	if noSuchUserErr == nil {
		t.Fatal("expected error for nonexistent user, got nil")
	}

	if wrongPassErr.Error() != noSuchUserErr.Error() {
		t.Errorf("wrong-password and no-such-user errors must match to avoid leaking account existence: %q vs %q",
			wrongPassErr.Error(), noSuchUserErr.Error())
	}
}

// User session lifecycle: create, validate, expiry via the JOIN-based
// ValidateUserSession query.
func TestUserSession_CreateValidateExpiry(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "dave", "dave@caslink.test", "correct-password")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	sessionID, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}

	got, err := svc.ValidateUserSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("ValidateUserSession failed: %v", err)
	}
	if got.ID != user.ID {
		t.Errorf("expected user ID %d, got %d", user.ID, got.ID)
	}

	expiredSessionID := "expired-user-session"
	pastExpiry := time.Now().Add(-1 * time.Hour).Unix()
	_, err = st.UsersDB.ExecContext(ctx,
		`INSERT INTO user_sessions (id, token_hash, user_id, expires_at) VALUES (?, ?, ?, ?)`,
		expiredSessionID, hashToken(expiredSessionID), user.ID, pastExpiry)
	if err != nil {
		t.Fatalf("failed to insert expired user session: %v", err)
	}

	if _, err := svc.ValidateUserSession(ctx, expiredSessionID); err == nil {
		t.Error("expected error validating an expired user session")
	}
}

func TestUserSessionMetadataDetectsNewAddressOrBrowser(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	user, err := svc.RegisterUser(ctx, "sessioncheck", "sessioncheck@caslink.test", "correct-password")
	if err != nil {
		t.Fatal(err)
	}
	first, isNew, err := svc.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.1", "Browser A")
	if err != nil || isNew {
		t.Fatalf("first session = (%q, %v, %v), want no novelty", first, isNew, err)
	}
	firstRowID, err := svc.SessionIDFromCookie(ctx, "user", first)
	if err != nil {
		t.Fatal(err)
	}
	var ip, agent string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT ip_address,user_agent FROM user_sessions WHERE id=?`, firstRowID).Scan(&ip, &agent); err != nil {
		t.Fatal(err)
	}
	if ip != "192.0.2.1" || agent != "Browser A" {
		t.Fatalf("stored session metadata = (%q, %q)", ip, agent)
	}
	if _, isNew, err := svc.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.1", "Browser A"); err != nil || isNew {
		t.Fatalf("known session metadata = new %v, err %v; want false", isNew, err)
	}
	if _, isNew, err := svc.CreateUserSessionWithMetadata(ctx, user.ID, false, "198.51.100.2", "Browser A"); err != nil || !isNew {
		t.Fatalf("new address = new %v, err %v; want true", isNew, err)
	}
	if _, isNew, err := svc.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.1", "Browser B"); err != nil || !isNew {
		t.Fatalf("new browser = new %v, err %v; want true", isNew, err)
	}
}

// GetUserByID resolves a known user and errors on an unknown one — used by
// the Bearer-auth middleware to hydrate the full User from a TokenRecord.
func TestGetUserByID(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "erin", "erin@caslink.test", "correct-password")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	got, err := svc.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if got.Username != "erin" {
		t.Errorf("expected username %q, got %q", "erin", got.Username)
	}

	if _, err := svc.GetUserByID(ctx, 999999); err == nil {
		t.Error("expected error for unknown user ID")
	}
}

// TOTPEnabled is surfaced on the Admin/User structs by the login path so
// callers can gate a follow-up 2FA challenge — auth.go itself does not
// block the returned Admin/User on totp_enabled, so this only verifies the
// flag round-trips correctly through AuthenticateAdmin/AuthenticateUser.
func TestAuthenticate_TOTPEnabledFlagRoundTrips(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) SELECT 'admin',id,'enc:v1:test','active',1 FROM admins WHERE username=?`, "steward"); err != nil {
		t.Fatalf("failed to enable TOTP for admin: %v", err)
	}

	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-password")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}
	if !admin.TOTPEnabled {
		t.Error("expected TOTPEnabled to be true after enabling TOTP for the admin")
	}
}

// Password reset: happy path issues a token, validates it, resets the
// password with the real Argon2id hashing path, invalidates the token
// against reuse, and revokes existing sessions.
func TestPasswordReset_FullFlow(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	svc.SetPasswordPolicy(config.PasswordPolicyConfig{HistoryCount: 2})
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "frank", "frank@caslink.test", "old-password-123")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	sessionID, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}

	token, err := svc.CreatePasswordResetToken(ctx, "frank@caslink.test", "user")
	if err != nil {
		t.Fatalf("CreatePasswordResetToken failed: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty reset token")
	}

	gotUserID, gotUserType, err := svc.ValidatePasswordResetToken(ctx, token)
	if err != nil {
		t.Fatalf("ValidatePasswordResetToken failed: %v", err)
	}
	if gotUserID != user.ID || gotUserType != "user" {
		t.Errorf("expected (%d, user), got (%d, %s)", user.ID, gotUserID, gotUserType)
	}

	if err := svc.ResetPassword(ctx, token, "new-password-456"); err != nil {
		t.Fatalf("ResetPassword failed: %v", err)
	}
	reuseToken, err := svc.CreatePasswordResetToken(ctx, "frank@caslink.test", "user")
	if err != nil || reuseToken == "" {
		t.Fatalf("CreatePasswordResetToken for reuse check: token=%q err=%v", reuseToken, err)
	}
	if err := svc.ResetPassword(ctx, reuseToken, "old-password-123"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("password reset allowed recent password reuse: %v", err)
	}
	if _, _, err := svc.ValidatePasswordResetToken(ctx, reuseToken); err != nil {
		t.Fatalf("rejected password reuse consumed reset token: %v", err)
	}

	// Old password must no longer work; new password must.
	if _, err := svc.AuthenticateUser(ctx, "frank", "old-password-123"); err == nil {
		t.Error("expected old password to be rejected after reset")
	}
	if _, err := svc.AuthenticateUser(ctx, "frank", "new-password-456"); err != nil {
		t.Errorf("expected new password to authenticate, got error: %v", err)
	}

	// Existing session must be invalidated by the reset.
	if _, err := svc.ValidateUserSession(ctx, sessionID); err == nil {
		t.Error("expected prior session to be invalidated after password reset")
	}

	// Token is single-use.
	if err := svc.ResetPassword(ctx, token, "another-password-789"); err == nil {
		t.Error("expected reused reset token to fail")
	}
}

// Requesting a reset token for an unknown email must not error and must
// not reveal whether the address exists — it returns an empty token with a
// nil error to defeat enumeration.
func TestCreatePasswordResetToken_UnknownEmail(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	token, err := svc.CreatePasswordResetToken(ctx, "nobody@caslink.test", "user")
	if err != nil {
		t.Fatalf("expected nil error for unknown email, got: %v", err)
	}
	if token != "" {
		t.Errorf("expected empty token for unknown email, got %q", token)
	}
}

// An unknown or malformed reset token must fail validation.
func TestValidatePasswordResetToken_Invalid(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if _, _, err := svc.ValidatePasswordResetToken(ctx, "not-a-real-token"); err == nil {
		t.Error("expected error validating a bogus reset token")
	}
}

// VerifyPassword and ChangePassword operate on the real Argon2id hash, and
// ChangePassword's new hash must verify while the old one no longer does.
func TestVerifyAndChangePassword(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "grace", "grace@caslink.test", "original-password")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	if err := svc.VerifyPassword(user.ID, "original-password"); err != nil {
		t.Errorf("VerifyPassword failed for correct password: %v", err)
	}
	if err := svc.VerifyPassword(user.ID, "wrong-password"); err == nil {
		t.Error("expected VerifyPassword to fail for wrong password")
	}

	if err := svc.ChangePassword(user.ID, "brand-new-password"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	if err := svc.VerifyPassword(user.ID, "original-password"); err == nil {
		t.Error("expected old password to fail VerifyPassword after change")
	}
	if err := svc.VerifyPassword(user.ID, "brand-new-password"); err != nil {
		t.Errorf("expected new password to pass VerifyPassword after change: %v", err)
	}
}

func TestPasswordHistoryRejectsRecentPasswordsAndPrunesPerAccount(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	svc.SetPasswordPolicy(config.PasswordPolicyConfig{HistoryCount: 2})
	ctx := context.Background()
	user, err := svc.RegisterUser(ctx, "history-user", "history-user@caslink.test", "history-original")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	for _, password := range []string{"history-second", "history-third"} {
		if err := svc.ChangePassword(user.ID, password); err != nil {
			t.Fatalf("ChangePassword(%q) failed: %v", password, err)
		}
	}
	if err := svc.ChangePassword(user.ID, "history-original"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing a password in history returned %v, want ErrPasswordRecentlyUsed", err)
	}
	if err := svc.ChangePassword(user.ID, "history-fourth"); err != nil {
		t.Fatalf("ChangePassword after history rotation failed: %v", err)
	}
	if err := svc.ChangePassword(user.ID, "history-original"); err != nil {
		t.Fatalf("password older than the configured history window was rejected: %v", err)
	}
	var historyCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM password_history WHERE account_kind='user' AND account_id=?`, user.ID).Scan(&historyCount); err != nil {
		t.Fatalf("count history records: %v", err)
	}
	if historyCount != 2 {
		t.Fatalf("history rows = %d, want 2 after pruning", historyCount)
	}
	var changedAt int64
	var restricted bool
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT password_changed_at,must_change_password FROM users WHERE id=?`, user.ID).Scan(&changedAt, &restricted); err != nil {
		t.Fatalf("read password state: %v", err)
	}
	if changedAt == 0 || restricted {
		t.Fatalf("password state changed_at=%v restricted=%v, want timestamp and unrestricted", changedAt, restricted)
	}
	if err := svc.CreatePrimaryAdmin(ctx, "history-admin", "admin-history-original", "history-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	adminID, err := svc.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID failed: %v", err)
	}
	if err := svc.ChangeAdminPassword(ctx, adminID, "admin-history-second"); err != nil {
		t.Fatalf("ChangeAdminPassword failed: %v", err)
	}
	if err := svc.ChangeAdminPassword(ctx, adminID, "admin-history-original"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("admin password reuse returned %v, want ErrPasswordRecentlyUsed", err)
	}
	var adminHistoryCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM password_history WHERE account_kind='admin' AND account_id=?`, adminID).Scan(&adminHistoryCount); err != nil {
		t.Fatalf("count admin history records: %v", err)
	}
	if adminHistoryCount != 1 {
		t.Fatalf("admin history rows = %d, want 1", adminHistoryCount)
	}
}

func TestPasswordChangeRequiredHonorsAccountRestrictionExpiryAndUnsetTimestamps(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	user, err := svc.RegisterUser(ctx, "lifecycle-user", "lifecycle@caslink.test", "original-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	var changedAt int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT password_changed_at FROM users WHERE id=?`, user.ID).Scan(&changedAt); err != nil {
		t.Fatalf("read new account password timestamp: %v", err)
	}
	if delta := time.Now().Unix() - changedAt; delta < 0 || delta > 5 {
		t.Fatalf("new account password_changed_at=%d, Unix timestamp delta=%d seconds", changedAt, delta)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || required {
		t.Fatalf("fresh password required=%v err=%v, want false", required, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || !required {
		t.Fatalf("temporary password required=%v err=%v, want true", required, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=0,password_changed_at=NULL WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	svc.SetPasswordPolicy(config.PasswordPolicyConfig{MaxAgeDays: 30})
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || !required {
		t.Fatalf("unset timestamp required=%v err=%v, want true", required, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET password_changed_at=? WHERE id=?`, time.Now().Add(-31*24*time.Hour).Unix(), user.ID); err != nil {
		t.Fatal(err)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || !required {
		t.Fatalf("expired password required=%v err=%v, want true", required, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET password_changed_at=? WHERE id=?`, time.Now().Unix(), user.ID); err != nil {
		t.Fatal(err)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || !required {
		t.Fatalf("current password with an existing restriction required=%v err=%v, want true", required, err)
	}
	if err := svc.ChangePassword(user.ID, "lifecycle-replacement"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || required {
		t.Fatalf("restriction after password replacement required=%v err=%v, want false", required, err)
	}
}

func TestSessionPasswordRestrictionBeginsAtNextLoginAfterExpiry(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	user, err := svc.RegisterUser(ctx, "expiry-boundary", "expiry-boundary@caslink.test", "expiry-boundary-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	sessionID, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	svc.SetPasswordPolicy(config.PasswordPolicyConfig{MaxAgeDays: 30})
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET password_changed_at=? WHERE id=?`, time.Now().Add(-31*24*time.Hour).Unix(), user.ID); err != nil {
		t.Fatalf("age password timestamp: %v", err)
	}
	if required, err := svc.SessionMustChangePassword(ctx, "user", sessionID); err != nil || required {
		t.Fatalf("existing session restriction before next login=%v err=%v, want false", required, err)
	}
	if required, err := svc.PasswordChangeRequired(ctx, "user", user.ID); err != nil || !required {
		t.Fatalf("login password restriction=%v err=%v, want true", required, err)
	}
	if required, err := svc.SessionMustChangePassword(ctx, "user", sessionID); err != nil || !required {
		t.Fatalf("existing session restriction after login=%v err=%v, want true", required, err)
	}
}

func TestAccountPasswordChangeRestrictionSurvivesSessionRefreshUntilCompletion(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	user, err := svc.RegisterUser(ctx, "restricted-session", "restricted-session@caslink.test", "temporary-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if restricted, err := svc.SessionMustChangePassword(ctx, "user", sessionID); err != nil || !restricted {
		t.Fatalf("new session restricted=%v err=%v, want true", restricted, err)
	}
	refreshed, err := svc.RefreshWebSession(ctx, "user", sessionID)
	if err != nil {
		t.Fatalf("RefreshWebSession: %v", err)
	}
	if restricted, err := svc.SessionMustChangePassword(ctx, "user", refreshed.ID); err != nil || !restricted {
		t.Fatalf("refreshed session restricted=%v err=%v, want true", restricted, err)
	}
	if err := svc.ChangePassword(user.ID, "restricted-replacement"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	completed, err := svc.CompletePasswordChangeSession(ctx, "user", refreshed.ID)
	if err != nil {
		t.Fatalf("CompletePasswordChangeSession: %v", err)
	}
	if restricted, err := svc.SessionMustChangePassword(ctx, "user", completed.ID); err != nil || restricted {
		t.Fatalf("completed session restricted=%v err=%v, want false", restricted, err)
	}
}

func TestSessionMustChangePasswordTreatsDeletedSessionsAsInvalid(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "expired-admin", "expired-admin-password", "expired-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	adminID, err := svc.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID: %v", err)
	}
	adminSession, err := svc.CreateSession(ctx, adminID, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	adminRowID, err := svc.SessionIDFromCookie(ctx, "admin", adminSession)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=?`, adminRowID); err != nil {
		t.Fatalf("delete admin session: %v", err)
	}
	if _, err := svc.SessionMustChangePassword(ctx, "admin", adminSession); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("deleted admin session error=%v, want ErrInvalidWebSession", err)
	}

	user, err := svc.RegisterUser(ctx, "expired-user", "expired-user@caslink.test", "expired-user-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	userSession, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	userRowID, err := svc.SessionIDFromCookie(ctx, "user", userSession)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `DELETE FROM user_sessions WHERE id=?`, userRowID); err != nil {
		t.Fatalf("delete user session: %v", err)
	}
	if _, err := svc.SessionMustChangePassword(ctx, "user", userSession); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("deleted user session error=%v, want ErrInvalidWebSession", err)
	}
}

// UpdateUserProfile applies partial updates and rejects an email already
// used by a different account.
func TestUpdateUserProfile(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user1, err := svc.RegisterUser(ctx, "heidi", "heidi@caslink.test", "password123")
	if err != nil {
		t.Fatalf("RegisterUser (user1) failed: %v", err)
	}
	if _, err := svc.RegisterUser(ctx, "ivan", "ivan@caslink.test", "password123"); err != nil {
		t.Fatalf("RegisterUser (user2) failed: %v", err)
	}

	displayName := "Heidi H"
	bio := "hello world"
	updated, err := svc.UpdateUserProfile(ctx, user1.ID, &displayName, &bio, nil)
	if err != nil {
		t.Fatalf("UpdateUserProfile failed: %v", err)
	}
	if updated.DisplayName == nil || *updated.DisplayName != displayName {
		t.Errorf("expected display name %q, got %v", displayName, updated.DisplayName)
	}
	if updated.Bio == nil || *updated.Bio != bio {
		t.Errorf("expected bio %q, got %v", bio, updated.Bio)
	}

	// Changing to an email already used by a different account must fail.
	takenEmail := "ivan@caslink.test"
	if _, err := svc.UpdateUserProfile(ctx, user1.ID, nil, nil, &takenEmail); err != ErrEmailAlreadyInUse {
		t.Errorf("expected ErrEmailAlreadyInUse, got %v", err)
	}

	// Changing to a free email must succeed and reset email_verified.
	newEmail := "heidi-new@caslink.test"
	updated, err = svc.UpdateUserProfile(ctx, user1.ID, nil, nil, &newEmail)
	if err != nil {
		t.Fatalf("UpdateUserProfile with new email failed: %v", err)
	}
	if updated.Email != newEmail {
		t.Errorf("expected email %q, got %q", newEmail, updated.Email)
	}
	if updated.EmailVerified {
		t.Error("expected email_verified to be reset to false after an email change")
	}
}

func TestUpdateUserTimezone(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	user, err := svc.RegisterUser(context.Background(), "timezone-user", "timezone@caslink.test", "password123")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateUserTimezone(context.Background(), user.ID, "Asia/Tokyo"); err != nil {
		t.Fatalf("UpdateUserTimezone: %v", err)
	}
	updated, err := svc.GetUserByID(context.Background(), user.ID)
	if err != nil || updated.Timezone != "Asia/Tokyo" {
		t.Fatalf("stored timezone = %q, err = %v", updated.Timezone, err)
	}
	if err := svc.UpdateUserTimezone(context.Background(), user.ID, "Not/AZone"); err == nil {
		t.Fatal("invalid timezone accepted")
	}
}

// GetUserSessions, RevokeSession, and RevokeAllUserSessions cover the
// active-sessions management surface used by the security settings page.
func TestSessionManagement(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	user, err := svc.RegisterUser(ctx, "judy", "judy@caslink.test", "password123")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	session1, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession (1) failed: %v", err)
	}
	session2, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession (2) failed: %v", err)
	}

	sessions, err := svc.GetUserSessions(ctx, user.ID, "user")
	if err != nil {
		t.Fatalf("GetUserSessions failed: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(sessions))
	}

	if err := svc.RevokeSession(ctx, session1); err != nil {
		t.Fatalf("RevokeSession failed: %v", err)
	}
	if _, err := svc.ValidateUserSession(ctx, session1); err == nil {
		t.Error("expected revoked session to fail validation")
	}
	if _, err := svc.ValidateUserSession(ctx, session2); err != nil {
		t.Errorf("expected untouched session to still validate: %v", err)
	}

	session3, err := svc.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession (3) failed: %v", err)
	}
	if err := svc.RevokeAllUserSessions(ctx, user.ID, "user", session3); err != nil {
		t.Fatalf("RevokeAllUserSessions failed: %v", err)
	}
	if _, err := svc.ValidateUserSession(ctx, session2); err == nil {
		t.Error("expected session2 to be revoked by RevokeAllUserSessions")
	}
	if _, err := svc.ValidateUserSession(ctx, session3); err != nil {
		t.Errorf("expected the excepted session3 to remain valid: %v", err)
	}
}

// RevokeAllUserSessions must route to admin_sessions (server.db) rather
// than user_sessions when userType is "admin".
func TestRevokeAllUserSessions_AdminType(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()

	if err := svc.CreatePrimaryAdmin(ctx, "steward", "correct-password", "root@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := svc.AuthenticateAdmin(ctx, "steward", "correct-password")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}

	kept, err := svc.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession (kept) failed: %v", err)
	}
	revoked, err := svc.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession (revoked) failed: %v", err)
	}

	if err := svc.RevokeAllUserSessions(ctx, admin.ID, "admin", kept); err != nil {
		t.Fatalf("RevokeAllUserSessions failed: %v", err)
	}

	if _, err := svc.ValidateSession(ctx, revoked); err == nil {
		t.Error("expected the non-excepted admin session to be revoked")
	}
	if _, err := svc.ValidateSession(ctx, kept); err != nil {
		t.Errorf("expected the excepted admin session to remain valid: %v", err)
	}
}
