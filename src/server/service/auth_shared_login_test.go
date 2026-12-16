package service

import (
	"context"
	"strconv"
	"testing"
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
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES('user',?,'test-secret',1,'[]',1,0)`, userID); err != nil {
		t.Fatal(err)
	}
	if err := auth.CreatePrimaryAdmin(ctx, "shared-admin", "shared-admin-password", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES('admin',?,'test-secret',1,'[]',1,0)`, adminID)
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
		table string
		key   string
		type_ string
		id    int64
	}{
		{table: "passkey_credentials", key: strconv.FormatInt(userID, 10), type_: "user", id: userID},
		{table: "admin_passkey_credentials", key: "admin:" + strconv.FormatInt(adminID, 10), type_: "admin", id: adminID},
	} {
		query := `INSERT INTO ` + tc.table + `(id,user_id,credential_id,public_key,active) VALUES(?,?,?,?,0)`
		if _, err := st.UsersDB.ExecContext(ctx, query, "pending-"+tc.type_, tc.key, "credential-"+tc.type_, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if has, err := auth.HasPasskeyCredentials(ctx, tc.type_, tc.id); err != nil || has {
			t.Fatalf("pending %s credential counted as an active login factor: has=%v err=%v", tc.type_, has, err)
		}
		if _, err := st.UsersDB.ExecContext(ctx, `UPDATE `+tc.table+` SET active=1 WHERE id=?`, "pending-"+tc.type_); err != nil {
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
