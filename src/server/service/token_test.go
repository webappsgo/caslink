package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
	_ "modernc.org/sqlite"
)

// newTestStore creates an in-memory SQLite store for tests.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()

	// Each test gets its own uniquely named in-memory database so parallel
	// tests do not share state.
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("failed to open in-memory DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	schema := []string{
		// Unified tokens table per AI.md PART 11.
		`CREATE TABLE IF NOT EXISTS tokens (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type   TEXT NOT NULL,
			owner_id     INTEGER NOT NULL,
			name         TEXT NOT NULL DEFAULT 'default',
			token_hash   TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL DEFAULT '',
			token_last4  TEXT NOT NULL DEFAULT '',
			scope        TEXT NOT NULL DEFAULT 'global',
			expires_at   TIMESTAMP,
			last_used_at TIMESTAMP,
			created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(owner_type, owner_id, name)
		)`,
		`CREATE TABLE IF NOT EXISTS revoked_tokens (token_hash TEXT PRIMARY KEY, token_prefix TEXT NOT NULL DEFAULT '', revoked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	}

	for _, q := range schema {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("schema exec failed: %v", err)
		}
	}

	return store.NewTestStore(db)
}

func TestCreateAndValidateToken(t *testing.T) {
	st := newTestStore(t)
	svc := NewTokenService(st)
	ctx := context.Background()

	plaintext, err := svc.CreateToken(ctx, 1, "user", "test-token", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	if plaintext == "" {
		t.Fatal("expected non-empty plaintext token")
	}

	// Valid plaintext succeeds
	rec, err := svc.ValidateToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("ValidateToken failed for correct plaintext: %v", err)
	}
	if rec.OwnerID != 1 {
		t.Errorf("expected OwnerID 1, got %d", rec.OwnerID)
	}
	if rec.TokenLast4 != plaintext[len(plaintext)-4:] || !strings.HasPrefix(rec.Masked(), "usr_") || !strings.HasSuffix(rec.Masked(), rec.TokenLast4) || strings.Contains(rec.Masked(), plaintext) {
		t.Errorf("masked token = %q, suffix = %q, want stored final four only", rec.Masked(), rec.TokenLast4)
	}

	// Wrong plaintext fails
	if _, err := svc.ValidateToken(ctx, "wrong-token-value"); err == nil {
		t.Error("ValidateToken should fail for wrong plaintext")
	}
}

func TestTokenRowEventCaptureUsesPersistedTokenFields(t *testing.T) {
	st := newTestStore(t)
	svc := NewTokenService(st)
	ctx := context.Background()
	plaintext, err := svc.CreateToken(ctx, 41, "user", "replication-test", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	record, err := svc.ValidateToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("load token: %v", err)
	}
	var event store.RowEvent
	if err := st.Write(ctx, store.UsersRole, func(tx *sql.Tx) error {
		var err error
		event, err = captureTokenUpsert(ctx, st, tx, record.ID)
		return err
	}); err != nil {
		t.Fatalf("capture token row: %v", err)
	}
	if event.Table != "tokens" || event.Op != "upsert" || event.PK["id"] != record.ID {
		t.Fatalf("token event identity = %+v", event)
	}
	if event.Row["owner_type"] != "user" || event.Row["owner_id"] != int64(41) || event.Row["name"] != "replication-test" {
		t.Fatalf("token event owner fields = %#v", event.Row)
	}
	if event.Row["token_hash"] == plaintext || event.Row["token_prefix"] != plaintext[:8] || event.Row["token_last4"] != plaintext[len(plaintext)-4:] {
		t.Fatalf("token event exposes unexpected token fields: %#v", event.Row)
	}
}

func TestGenerateTokenRandomUsesBase62(t *testing.T) {
	token, err := generateTokenRandom()
	if err != nil {
		t.Fatalf("generateTokenRandom() error = %v", err)
	}
	if len(token) != tokenRandomLen {
		t.Fatalf("generateTokenRandom() length = %d, want %d", len(token), tokenRandomLen)
	}
	for _, character := range token {
		if !strings.ContainsRune(tokenAlphabet, character) {
			t.Fatalf("generateTokenRandom() contains non-base62 character %q", character)
		}
	}
}

func TestRevokedTokenInvalid(t *testing.T) {
	st := newTestStore(t)
	svc := NewTokenService(st)
	ctx := context.Background()

	plaintext, err := svc.CreateToken(ctx, 2, "user", "revoke-test", nil, nil)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// Validate before revocation
	rec, err := svc.ValidateToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("ValidateToken before revocation failed: %v", err)
	}

	// Revoke
	if err := svc.RevokeToken(ctx, rec.ID, "user", 2); err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}

	// Validate after revocation must fail
	if _, err := svc.ValidateToken(ctx, plaintext); !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("ValidateToken error after revocation = %v, want ErrTokenRevoked", err)
	}
}

func TestExpiredTokenHasDistinctValidationError(t *testing.T) {
	st := newTestStore(t)
	svc := NewTokenService(st)
	expired := time.Now().UTC().Add(-time.Minute)
	token, err := svc.CreateToken(context.Background(), 7, "user", "expired-token", nil, &expired)
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	if _, err := svc.ValidateToken(context.Background(), token); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("ValidateToken() error = %v, want ErrTokenExpired", err)
	}
}

func TestManagedTokenExpiryPolicy(t *testing.T) {
	st := newTestStore(t)
	svc := NewTokenService(st)
	svc.SetExpiryPolicy(30*24*time.Hour, 60*24*time.Hour, 14*24*time.Hour)
	ctx := context.Background()

	plain, err := svc.CreateAPIToken(ctx, 12, "user", "default-expiry", nil, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken() error = %v", err)
	}
	record, err := svc.ValidateToken(ctx, plain)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}
	if record.ExpiresAt == nil {
		t.Fatal("managed token expiry is nil, want configured default")
	}
	remaining := time.Until(*record.ExpiresAt)
	if remaining < 29*24*time.Hour || remaining > 30*24*time.Hour {
		t.Fatalf("default token lifetime = %s, want about 30 days", remaining)
	}

	tooLate := time.Now().UTC().Add(61 * 24 * time.Hour)
	if _, err := svc.CreateToken(ctx, 12, "user", "too-long", nil, &tooLate); !errors.Is(err, ErrTokenExpiryTooLong) {
		t.Fatalf("CreateToken() error = %v, want ErrTokenExpiryTooLong", err)
	}

	if _, err := svc.CreateToken(ctx, 12, "user", "never", nil, nil); err != nil {
		t.Fatalf("CreateToken() with explicit no expiry: %v", err)
	}
	tokens, err := svc.ListTokens(ctx, "user", 12)
	if err != nil {
		t.Fatalf("ListTokens() error = %v", err)
	}
	for _, token := range tokens {
		if token.Name == "never" && token.ExpiresAt != nil {
			t.Fatalf("explicit no-expiry token has expiry %s", token.ExpiresAt)
		}
	}
}

func TestTokenRotationEnforcesCurrentMaximumExpiry(t *testing.T) {
	tests := []struct {
		name        string
		initialDays int
		wantCapped  bool
	}{
		{name: "caps existing expiry after policy is lowered", initialDays: 100, wantCapped: true},
		{name: "preserves shorter remaining expiry", initialDays: 20},
		{name: "caps token that previously had no expiry", initialDays: 0, wantCapped: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := newTestStore(t)
			svc := NewTokenService(st)
			ctx := context.Background()
			var initialExpiry *time.Time
			if test.initialDays > 0 {
				expires := time.Now().UTC().Add(time.Duration(test.initialDays) * 24 * time.Hour)
				initialExpiry = &expires
			}
			plain, err := svc.CreateToken(ctx, 31, "user", "rotation-policy", []string{"global"}, initialExpiry)
			if err != nil {
				t.Fatalf("CreateToken() error = %v", err)
			}
			original, err := svc.ValidateToken(ctx, plain)
			if err != nil {
				t.Fatalf("ValidateToken() original error = %v", err)
			}
			svc.SetExpiryPolicy(0, 30*24*time.Hour, 90*24*time.Hour)
			rotated, metadata, err := svc.RotateToken(ctx, original.ID, "user", 31)
			if err != nil {
				t.Fatalf("RotateToken() error = %v", err)
			}
			if metadata.ExpiresAt == nil {
				t.Fatal("RotateToken() expiry = nil, want current maximum")
			}
			if test.wantCapped {
				remaining := time.Until(*metadata.ExpiresAt)
				if remaining < 29*24*time.Hour || remaining > 30*24*time.Hour {
					t.Fatalf("rotated lifetime = %s, want at most 30 days", remaining)
				}
			} else if !metadata.ExpiresAt.Equal(*original.ExpiresAt) {
				t.Fatalf("rotated expiry = %s, want preserved expiry %s", metadata.ExpiresAt, original.ExpiresAt)
			}
			validated, err := svc.ValidateToken(ctx, rotated)
			if err != nil {
				t.Fatalf("ValidateToken() replacement error = %v", err)
			}
			if validated.ExpiresAt == nil || !validated.ExpiresAt.Equal(*metadata.ExpiresAt) {
				t.Fatalf("stored replacement expiry = %v, want %s", validated.ExpiresAt, metadata.ExpiresAt)
			}
		})
	}
}
