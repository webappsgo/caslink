package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSignedSessionCookieRejectsTamperingAndCrossAccountUse(t *testing.T) {
	st := newFullSchemaStore(t)
	if err := st.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(st)
	if _, err := st.UsersDB.ExecContext(context.Background(), `INSERT INTO user_sessions(id,token_hash,user_id,expires_at) VALUES('session-id',?,1,?)`, hashToken("session-token"), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	signed, err := auth.SignSessionCookie(context.Background(), "user", "session-token")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := auth.VerifySessionCookie(context.Background(), "user", signed); err != nil || got != "session-id" {
		t.Fatalf("VerifySessionCookie() = %q, %v", got, err)
	}
	if _, err := auth.VerifySessionCookie(context.Background(), "admin", signed); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("cross-account cookie error = %v, want invalid session", err)
	}
	tampered := "x" + signed[1:]
	if _, err := auth.VerifySessionCookie(context.Background(), "user", tampered); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("tampered cookie error = %v, want invalid session", err)
	}
	if _, err := auth.VerifySessionCookie(context.Background(), "user", "session-id"); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("unsigned cookie error = %v, want invalid session", err)
	}
}

func TestSignedSessionCookieUsesVersionedBase64URLPayload(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(st)
	signed, err := auth.SignSessionCookie(ctx, "user", "session-id")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(signed, ".")
	if len(parts) != 2 {
		t.Fatalf("signed session cookie has %d parts, want 2", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(payload) != parts[0] {
		t.Fatalf("session payload is not canonical base64url: %q, %v", parts[0], err)
	}
	if string(payload) != "user:session-id" {
		t.Fatalf("session payload = %q, want account-type-bound payload", payload)
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode session signature: %v", err)
	}
	current, _, err := st.CookieSigningSecrets(ctx)
	if err != nil {
		t.Fatalf("load cookie signing key: %v", err)
	}
	want := hmac.New(sha256.New, current)
	_, _ = want.Write([]byte("v1." + string(payload)))
	if !hmac.Equal(provided, want.Sum(nil)) {
		t.Fatal("session signature does not match HMAC-SHA256(key, \"v1.\" + payload)")
	}
}

func TestRateLimitSessionIdentityUsesActiveAccountWithoutExtendingSession(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(ctx, "rate-admin", "correct-password", "rate-admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdminID: %v", err)
	}
	adminSession, err := auth.CreateSession(ctx, adminID, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	adminSessionID, err := auth.SessionIDFromCookie(ctx, "admin", adminSession)
	if err != nil {
		t.Fatalf("resolve administrator session ID: %v", err)
	}
	adminCookie, err := auth.SignSessionCookie(ctx, "admin", adminSession)
	if err != nil {
		t.Fatalf("SignSessionCookie(admin): %v", err)
	}
	lastActive := time.Now().Add(-time.Minute).Unix()
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE admin_sessions SET last_active=? WHERE id=?`, lastActive, adminSessionID); err != nil {
		t.Fatalf("set administrator session activity: %v", err)
	}
	identity, ok := auth.RateLimitSessionIdentity(ctx, "admin", adminCookie)
	if !ok || identity != fmt.Sprintf("account:admin:%d", adminID) {
		t.Fatalf("administrator rate-limit identity = %q, %t", identity, ok)
	}
	var persistedLastActive int64
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT last_active FROM admin_sessions WHERE id=?`, adminSessionID).Scan(&persistedLastActive); err != nil || persistedLastActive != lastActive {
		t.Fatalf("rate-limit lookup changed administrator activity: last_active=%d err=%v", persistedLastActive, err)
	}

	user, err := auth.RegisterUser(ctx, "rate-user", "rate-user@caslink.test", "correct-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	userSession, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	userSessionID, err := auth.SessionIDFromCookie(ctx, "user", userSession)
	if err != nil {
		t.Fatalf("resolve user session ID: %v", err)
	}
	userCookie, err := auth.SignSessionCookie(ctx, "user", userSession)
	if err != nil {
		t.Fatalf("SignSessionCookie(user): %v", err)
	}
	identity, ok = auth.RateLimitSessionIdentity(ctx, "user", userCookie)
	if !ok || identity != fmt.Sprintf("account:user:%d", user.ID) {
		t.Fatalf("user rate-limit identity = %q, %t", identity, ok)
	}
	if _, ok := auth.RateLimitSessionIdentity(ctx, "admin", adminCookie+"x"); ok {
		t.Fatal("tampered session cookie received an account bucket")
	}
	if _, ok := auth.RateLimitSessionIdentity(ctx, "user", adminCookie); ok {
		t.Fatal("administrator cookie received a user account bucket")
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_sessions SET expires_at=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), userSessionID); err != nil {
		t.Fatalf("expire user session: %v", err)
	}
	if _, ok := auth.RateLimitSessionIdentity(ctx, "user", userCookie); ok {
		t.Fatal("expired user session received an account bucket")
	}
}

func TestSignedSessionCookieAcceptsPreviousKeyOnlyDuringGrace(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(st)
	peerAuth := NewAuthService(st)
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO admin_sessions(id,token_hash,admin_id,expires_at) VALUES('session-id',?,1,?)`, hashToken("session-token"), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	signed, err := auth.SignSessionCookie(ctx, "admin", "session-token")
	if err != nil {
		t.Fatal(err)
	}
	var initialUpdated string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&initialUpdated); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, time.Now().UTC().Add(-91*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if rotated, err := st.RotateCookieSigningKeyIfDue(ctx, time.Now().UTC(), 90*24*time.Hour, 7*24*time.Hour); err != nil || !rotated {
		t.Fatalf("RotateCookieSigningKeyIfDue() = %v, %v", rotated, err)
	}
	if got, err := peerAuth.VerifySessionCookie(ctx, "admin", signed); err != nil || got != "session-id" {
		t.Fatalf("previous-key cookie verification = %q, %v", got, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET value=? WHERE name='cookie_signing_key_previous_until'`, time.Now().UTC().Add(-time.Second).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.VerifySessionCookie(ctx, "admin", signed); !errors.Is(err, ErrInvalidWebSession) {
		t.Fatalf("expired previous-key cookie error = %v, want invalid session", err)
	}
}
