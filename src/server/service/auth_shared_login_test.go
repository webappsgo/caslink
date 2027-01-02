package service

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestAuthenticateSharedLoginResolvesUsersAndAdministrators(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	passwordHash, err := hashPasswordArgon2id("shared-login-password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "shared-user", "user@example.test", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('user',?,'enc:v1:test','active',1)`, userID); err != nil {
		t.Fatal(err)
	}
	if err := auth.CreatePrimaryAdmin(ctx, "shared-admin", "shared-admin-password", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('admin',?,'enc:v1:test','active',1)`, adminID)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		identifier string
		password   string
		wantType   string
		wantID     int64
	}{
		{identifier: " SHARED-USER ", password: "shared-login-password", wantType: "user", wantID: userID},
		{identifier: "ADMIN@example.test", password: "shared-admin-password", wantType: "admin", wantID: adminID},
	} {
		accountType, accountID, requiresTOTP, status, err := auth.AuthenticateSharedLogin(ctx, tc.identifier, tc.password, "192.0.2.10", "test")
		if err != nil || accountType != tc.wantType || accountID != tc.wantID || !requiresTOTP || status.Locked {
			t.Fatalf("AuthenticateSharedLogin(%q) = %q/%d totp=%v status=%+v err=%v", tc.identifier, accountType, accountID, requiresTOTP, status, err)
		}
	}
	if _, _, _, _, err := auth.AuthenticateSharedLogin(ctx, "shared-user", "wrong-password", "192.0.2.10", "test"); err == nil {
		t.Fatal("invalid password was accepted")
	}
	if _, _, _, _, err := auth.AuthenticateSharedLogin(ctx, "missing@example.test", "wrong-password", "192.0.2.10", "test"); err == nil {
		t.Fatal("unknown account was accepted")
	}
}

func TestAuthenticateSharedLoginRejectsPendingActivation(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	passwordHash, err := hashPasswordArgon2id("pending-shared-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash,account_status) VALUES(?,?,?,'pending_activation')`, "pending-shared-user", "pending-shared@example.test", passwordHash); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := auth.AuthenticateSharedLogin(ctx, "pending-shared-user", "pending-shared-password", "192.0.2.11", "test"); err == nil || err.Error() != "invalid credentials" {
		t.Fatalf("pending account login error=%v, want generic invalid credentials", err)
	}
}

func TestUserLoginActivityWritesWithSessionAndFailureState(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	user, err := auth.RegisterUser(ctx, "login-activity-user", "login-activity@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := auth.AuthenticateSharedLogin(ctx, user.Username, "wrong-password", "192.0.2.12", "test"); err == nil {
		t.Fatal("wrong password was accepted")
	}
	if _, _, _, _, err := auth.AuthenticateSharedLogin(ctx, "missing-login-activity@example.test", "wrong-password", "192.0.2.12", "test"); err == nil {
		t.Fatal("unknown account was accepted")
	}
	var failedEvents, accountFailures int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_activity WHERE user_id=? AND event_type='login' AND result='failure'`, user.ID).Scan(&failedEvents); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_auth_failures WHERE user_type='user' AND user_id=?`, user.ID).Scan(&accountFailures); err != nil {
		t.Fatal(err)
	}
	var unknownEvents int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_activity WHERE event_type='login' AND user_id<>?`, user.ID).Scan(&unknownEvents); err != nil {
		t.Fatal(err)
	}
	if failedEvents != 1 || accountFailures != 1 || unknownEvents != 0 {
		t.Fatalf("failed login rows: activity=%d account failures=%d unknown activity=%d, want 1/1/0", failedEvents, accountFailures, unknownEvents)
	}
	if _, _, err := auth.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.12", "test"); err != nil {
		t.Fatal(err)
	}
	var successEvents int
	var lastLogin sql.NullString
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*),MAX(last_login) FROM user_activity JOIN users ON users.id=user_activity.user_id WHERE user_id=? AND event_type='login' AND result='success'`, user.ID).Scan(&successEvents, &lastLogin); err != nil {
		t.Fatal(err)
	}
	if successEvents != 1 || !lastLogin.Valid {
		t.Fatalf("successful login transaction rows: activity=%d last_login=%v", successEvents, lastLogin)
	}
	tokens := NewTokenService(st)
	if err := tokens.RecordUserAPIRequest(ctx, user.ID, time.Date(2026, 12, 31, 23, 30, 0, 0, time.FixedZone("west", -5*60*60))); err != nil {
		t.Fatal(err)
	}
	if err := tokens.RecordUserAPIRequest(ctx, user.ID, time.Date(2026, 12, 31, 23, 45, 0, 0, time.FixedZone("west", -5*60*60))); err != nil {
		t.Fatal(err)
	}
	var day string
	var requests int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT day,requests FROM user_api_daily_counts WHERE user_id=?`, user.ID).Scan(&day, &requests); err != nil {
		t.Fatal(err)
	}
	if day != "2027-01-01" || requests != 2 {
		t.Fatalf("daily API count = %q/%d, want UTC day 2027-01-01/2", day, requests)
	}
}

func TestResolvePasskeyLoginAccountUsesSharedLoginPrecedence(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "passkey-user", "passkey@example.test", "unused")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.CreatePrimaryAdmin(ctx, "passkey-admin", "passkey-admin-password", "admin-passkey@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		identifier string
		wantType   string
		wantID     int64
	}{
		{identifier: " PASSKEY-USER ", wantType: "user", wantID: userID},
		{identifier: "PASSKEY@example.test", wantType: "user", wantID: userID},
		{identifier: "ADMIN-PASSKEY@example.test", wantType: "admin", wantID: adminID},
	} {
		accountType, accountID, _, err := auth.ResolvePasskeyLoginAccount(ctx, tc.identifier)
		if err != nil || accountType != tc.wantType || accountID != tc.wantID {
			t.Fatalf("ResolvePasskeyLoginAccount(%q) = %q/%d, err=%v; want %q/%d", tc.identifier, accountType, accountID, err, tc.wantType, tc.wantID)
		}
	}
	if _, _, _, err := auth.ResolvePasskeyLoginAccount(ctx, "missing@example.test"); err == nil {
		t.Fatal("unknown identifier resolved to a passkey account")
	}
}

func TestHasPasskeyCredentialsIgnoresPendingCredentials(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "pending-passkey", "pending@example.test", "unused")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.CreatePrimaryAdmin(ctx, "active-admin", "active-admin-password", "active-admin@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		type_ string
		id    int64
	}{
		{type_: "user", id: userID},
		{type_: "admin", id: adminID},
	} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES(?,?,?,?,?,?,?,'{}','pending_ack')`, "pending-"+tc.type_, "credential-"+tc.type_, tc.type_, tc.id, "Test key", "AQ==", "caslink.test"); err != nil {
			t.Fatal(err)
		}
		if has, err := auth.HasPasskeyCredentials(ctx, tc.type_, tc.id); err != nil || has {
			t.Fatalf("pending %s credential counted as an active login factor: has=%v err=%v", tc.type_, has, err)
		}
		if _, err := st.UsersDB.ExecContext(ctx, `UPDATE passkeys SET state='active' WHERE id=?`, "pending-"+tc.type_); err != nil {
			t.Fatal(err)
		}
		if has, err := auth.HasPasskeyCredentials(ctx, tc.type_, tc.id); err != nil || !has {
			t.Fatalf("active %s credential not counted: has=%v err=%v", tc.type_, has, err)
		}
	}
}

func TestAuthenticateSharedLoginAppliesIPBlocksAndLockouts(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	passwordHash, err := hashPasswordArgon2id("shared-login-password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "blocked-user", "blocked@example.test", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := auth.RecordAuthenticationFailure(ctx, "user", userID, "203.0.113.50", "test", "invalid_password"); err != nil {
			t.Fatal(err)
		}
	}
	blocked, err := auth.IPBlocked(ctx, "203.0.113.50")
	if err != nil || !blocked {
		t.Fatalf("IP block status=%v err=%v", blocked, err)
	}
	if _, _, _, status, err := auth.AuthenticateSharedLogin(ctx, "blocked-user", "shared-login-password", "203.0.113.50", "test"); err == nil || status.Locked {
		t.Fatalf("blocked IP login status=%+v err=%v", status, err)
	}

	auth.SetAccountLockoutPolicy(AccountLockoutPolicy{SoftAttempts: 1})
	status, err := auth.RecordAuthenticationFailure(ctx, "user", userID, "198.51.100.2", "test", "invalid_password")
	if err != nil || !status.Locked {
		t.Fatalf("account lockout status=%+v err=%v", status, err)
	}
	if _, _, _, got, err := auth.AuthenticateSharedLogin(ctx, "blocked-user", "shared-login-password", "198.51.100.2", "test"); err == nil || !got.Locked {
		t.Fatalf("locked account login status=%+v err=%v", got, err)
	}
}
