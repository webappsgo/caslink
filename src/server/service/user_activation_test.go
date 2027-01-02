package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCreatePendingUserActivationStoresOnlyTokenHash(t *testing.T) {
	st := newFullSchemaStore(t)
	adminUsers := NewUserAdminService(st)
	expiresAt := time.Now().Add(24 * time.Hour).UTC()
	pending, err := adminUsers.CreatePendingUserActivation(context.Background(), "direct-user", "direct@example.test", "user", expiresAt)
	if err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	if pending.ID <= 0 || pending.Token == "" || pending.MaskedEmail == pending.Email {
		t.Fatalf("unexpected pending user result: %+v", pending)
	}
	var emailVerified bool
	if err := st.UsersDB.QueryRow(`SELECT email_verified FROM users WHERE id = ?`, pending.ID).Scan(&emailVerified); err != nil {
		t.Fatal(err)
	}
	if !emailVerified {
		t.Fatal("admin-created user address must be trusted so activation yields the specified active status")
	}
	var storedHash string
	var storedExpiry int64
	if err := st.UsersDB.QueryRow(`SELECT token_hash, expires_at FROM user_activations WHERE user_id = ?`, pending.ID).Scan(&storedHash, &storedExpiry); err != nil {
		t.Fatal(err)
	}
	if storedHash != hashToken(pending.Token) || storedHash == pending.Token {
		t.Fatal("activation token was not stored as a SHA-256 hash")
	}
	if storedExpiry != expiresAt.Unix() {
		t.Fatalf("stored expiry=%d, want %d", storedExpiry, expiresAt.Unix())
	}
	if err := NewAuthService(st).ValidateUserActivationToken(context.Background(), pending.Token); err != nil {
		t.Fatalf("new activation token does not validate: %v", err)
	}
	if _, err := adminUsers.CreatePendingUserActivation(context.Background(), "direct-user", "other@example.test", "user", expiresAt); !errors.Is(err, ErrPendingUserConflict) {
		t.Fatalf("duplicate username error=%v, want ErrPendingUserConflict", err)
	}
}

func TestUserActivationValidatesWithoutConsumingAndActivatesOnce(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, email_verified, account_status) VALUES (?, ?, '', 1, 'pending_activation')`,
		"activation-user", "activation@example.test"); err != nil {
		t.Fatal(err)
	}
	const token = "one-time-activation-token"
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO user_activations (token_hash, user_id, expires_at) VALUES (?, 1, ?)`,
		hashToken(token), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := svc.ValidateUserActivationToken(ctx, token); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	var usedAt any
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT used_at FROM user_activations WHERE token_hash = ?`, hashToken(token)).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt != nil {
		t.Fatalf("GET validation consumed token: used_at=%v", usedAt)
	}
	if _, err := svc.AuthenticateUser(ctx, "activation-user", "correct-horse-battery"); err == nil {
		t.Fatal("pending activation account authenticated before activation")
	}
	if err := svc.ActivateUser(ctx, token, "correct-horse-battery"); err != nil {
		t.Fatalf("activate account: %v", err)
	}
	var passwordHash, accountStatus string
	var emailVerified bool
	var passwordChangedAt *int64
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT password_hash, password_changed_at, account_status, email_verified FROM users WHERE id = 1`).Scan(&passwordHash, &passwordChangedAt, &accountStatus, &emailVerified); err != nil {
		t.Fatal(err)
	}
	if !verifyPasswordArgon2id("correct-horse-battery", passwordHash) {
		t.Fatal("activation did not store the Argon2id password hash")
	}
	if passwordChangedAt == nil || *passwordChangedAt == 0 {
		t.Fatal("activation did not set password_changed_at")
	}
	if accountStatus != "active" || !emailVerified {
		t.Fatalf("activation status=%q email_verified=%t, want active and verified", accountStatus, emailVerified)
	}
	if _, err := svc.AuthenticateUser(ctx, "activation-user", "correct-horse-battery"); err != nil {
		t.Fatalf("activated account did not authenticate: %v", err)
	}
	if err := svc.ActivateUser(ctx, token, "another-correct-password"); !errors.Is(err, ErrInvalidActivation) {
		t.Fatalf("replayed token error=%v, want ErrInvalidActivation", err)
	}
}

func TestUserActivationRejectsInvalidAndExpiredTokens(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, account_status) VALUES (?, ?, '', 'pending_activation')`,
		"expired-activation", "expired-activation@example.test"); err != nil {
		t.Fatal(err)
	}
	const token = "expired-activation-token"
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO user_activations (token_hash, user_id, expires_at) VALUES (?, 1, ?)`,
		hashToken(token), time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{token, "unknown-token"} {
		if err := svc.ValidateUserActivationToken(ctx, candidate); !errors.Is(err, ErrInvalidActivation) {
			t.Errorf("ValidateUserActivationToken(%q) error=%v, want ErrInvalidActivation", candidate, err)
		}
	}
}
