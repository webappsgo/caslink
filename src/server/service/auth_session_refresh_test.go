package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRefreshAdminSessionRotatesIDAndPreservesAbsoluteExpiry(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	ctx := context.Background()
	if err := auth.CreatePrimaryAdmin(ctx, "refresh-admin", "correct-password", "refresh-admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	admin, err := auth.AuthenticateAdmin(ctx, "refresh-admin", "correct-password")
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := auth.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	oldSessionID, err := auth.SessionIDFromCookie(ctx, "admin", oldID)
	if err != nil {
		t.Fatal(err)
	}
	var absoluteExpiry int64
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT expires_at FROM admin_sessions WHERE id=?`, oldSessionID).Scan(&absoluteExpiry); err != nil {
		t.Fatal(err)
	}

	refreshed, err := auth.RefreshWebSession(ctx, "admin", oldID)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.ID == oldID {
		t.Fatal("refresh reused the old session ID")
	}
	if refreshed.AbsoluteExpiresAt.Unix() != absoluteExpiry {
		t.Fatalf("absolute expiry changed: got %d, want %d", refreshed.AbsoluteExpiresAt.Unix(), absoluteExpiry)
	}
	if !refreshed.ExpiresAt.After(time.Now()) || refreshed.ExpiresAt.After(refreshed.AbsoluteExpiresAt) {
		t.Fatalf("effective expiry is outside the session lifetime: %+v", refreshed)
	}
	if _, err := auth.ValidateSession(ctx, oldID); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("old ID validation error = %v, want invalid session", err)
	}
	if _, err := auth.ValidateSession(ctx, refreshed.ID); err != nil {
		t.Fatalf("rotated session did not validate: %v", err)
	}
}

func TestRefreshUserSessionRejectsIdleExpiryAndSuspendedUser(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	ctx := context.Background()
	user, err := auth.RegisterUser(ctx, "refresh-user", "refresh-user@caslink.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	idleID, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	idleSessionID, err := auth.SessionIDFromCookie(ctx, "user", idleID)
	if err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-25 * time.Hour).Unix()
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_sessions SET last_active=? WHERE id=?`, stale, idleSessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.RefreshWebSession(ctx, "user", idleID); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("idle session refresh error = %v, want invalid session", err)
	}

	activeID, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET suspended=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.RefreshWebSession(ctx, "user", activeID); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("suspended session refresh error = %v, want invalid session", err)
	}
}
