package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

var (
	ErrTokenRevoked       = errors.New("token revoked")
	ErrTokenExpired       = errors.New("token expired")
	ErrTokenNotFound      = errors.New("token not found or not owned by caller")
	ErrTokenExpiryTooLong = errors.New("token expiry exceeds configured maximum")
)

type TokenValidationError struct {
	Code        error
	TokenPrefix string
}

func (e *TokenValidationError) Error() string        { return e.Code.Error() }
func (e *TokenValidationError) Is(target error) bool { return e.Code == target }

// tokenAlphabet is the base62 character set for random API token values.
const tokenAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// tokenRandomLen is the number of alphanumeric characters after the prefix+underscore.
const tokenRandomLen = 32

// tokenPrefixForType returns the token prefix for a given owner type.
// AI.md PART 11: adm_ (admin), usr_ (user), org_ (org).
func tokenPrefixForType(ownerType string) string {
	switch strings.ToLower(ownerType) {
	case "admin":
		return "adm_"
	case "org":
		return "org_"
	default:
		return "usr_"
	}
}

// generateTokenRandom returns tokenRandomLen cryptographically-random base62 characters.
func generateTokenRandom() (string, error) {
	out := make([]byte, 0, tokenRandomLen)
	buf := make([]byte, tokenRandomLen)
	limit := byte(256 - 256%len(tokenAlphabet))
	for len(out) < tokenRandomLen {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, value := range buf {
			if value >= limit {
				continue
			}
			out = append(out, tokenAlphabet[int(value)%len(tokenAlphabet)])
			if len(out) == tokenRandomLen {
				break
			}
		}
	}
	return string(out), nil
}

// TokenRecord represents a stored API token (plaintext never persisted).
// Uses the unified tokens table schema from AI.md PART 11.
type TokenRecord struct {
	ID          int64
	OwnerType   string
	OwnerID     int64
	Name        string
	TokenPrefix string
	TokenLast4  string `json:"-"`
	MaskedToken string `json:"masked"`
	Scope       string
	ExpiresAt   *time.Time
	CreatedAt   time.Time
	LastUsedAt  *time.Time
	Operator    bool
}

// TokenService manages API tokens using the unified tokens table (AI.md PART 11).
type TokenService struct {
	store            *store.Store
	defaultExpiry    time.Duration
	maxExpiry        time.Duration
	rotationReminder time.Duration
}

// PasswordChangeRequired reports the account-level password restriction for
// an authenticated API token owner.
func (s *TokenService) PasswordChangeRequired(ctx context.Context, ownerType string, ownerID int64) (bool, error) {
	if ownerType != "admin" && ownerType != "user" {
		return false, nil
	}
	table := "users"
	if ownerType == "admin" {
		table = "admins"
	}
	var required bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT must_change_password FROM `+table+` WHERE id=?`, ownerID).Scan(&required)
	cancelQuery()
	if err != nil {
		return false, fmt.Errorf("load token owner's password restriction: %w", err)
	}
	return required, nil
}

// IsPrimaryAdmin reports whether an admin token belongs to the protected primary account.
func (s *TokenService) IsPrimaryAdmin(ctx context.Context, ownerID int64) (bool, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil || ownerID <= 0 {
		return false, errors.New("token store is unavailable")
	}
	var primary bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT is_primary FROM admins WHERE id=?`, ownerID).Scan(&primary)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return primary, err
}

// NewTokenService creates a new token service.
func NewTokenService(st *store.Store) *TokenService {
	return &TokenService{store: st}
}

func captureTokenUpsert(ctx context.Context, st *store.Store, tx *sql.Tx, id int64) (store.RowEvent, error) {
	return st.CaptureRowEventFromTx(ctx, tx, store.UsersRole, "tokens", "upsert", map[string]any{"id": id})
}

func captureRevokedTokenUpsert(ctx context.Context, st *store.Store, tx *sql.Tx, tokenHash string) (store.RowEvent, error) {
	return st.CaptureRowEventFromTx(ctx, tx, store.UsersRole, "revoked_tokens", "upsert", map[string]any{"token_hash": tokenHash})
}

func tokenDeleteEvents(ctx context.Context, st *store.Store, tx *sql.Tx, where string, args ...any) ([]store.RowEvent, error) {
	if !st.MixedModeReplicationEnabled() {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM tokens WHERE `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list token rows for replication: %w", err)
	}
	var events []store.RowEvent
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read token row for replication: %w", err)
		}
		events = append(events, store.RowEvent{Table: "tokens", Op: "delete", PK: map[string]any{"id": id}})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("finish reading token rows for replication: %w", err)
	}
	return events, nil
}

// SetExpiryPolicy applies the configured API-token lifetime limits.
func (s *TokenService) SetExpiryPolicy(defaultExpiry, maxExpiry, rotationReminder time.Duration) {
	s.defaultExpiry = defaultExpiry
	s.maxExpiry = maxExpiry
	s.rotationReminder = rotationReminder
}

// RotationReminder returns the configured age at which admins should rotate tokens.
func (s *TokenService) RotationReminder() time.Duration { return s.rotationReminder }

// CreateAPIToken creates a managed API token, applying the configured default
// expiry when the caller did not supply an explicit expiration.
func (s *TokenService) CreateAPIToken(ctx context.Context, ownerID int64, ownerType, name string, scopes []string, expiresAt *time.Time) (string, error) {
	if expiresAt == nil && s.defaultExpiry > 0 {
		expiry := time.Now().UTC().Add(s.defaultExpiry)
		expiresAt = &expiry
	}
	return s.CreateToken(ctx, ownerID, ownerType, name, scopes, expiresAt)
}

// CreateToken generates a prefixed API token per AI.md PART 11:
//
//	{prefix}_{32_alphanumeric}   e.g.  adm_a1b2c3...
//
// Only the SHA-256 hash and the display prefix (first 8 chars) are persisted.
// The full plaintext is returned once and never stored.
// Writes to the unified tokens table.
func (s *TokenService) CreateToken(ctx context.Context, ownerID int64, ownerType, name string, scopes []string, expiresAt *time.Time) (string, error) {
	if expiresAt != nil && s.maxExpiry > 0 && expiresAt.After(time.Now().UTC().Add(s.maxExpiry)) {
		return "", fmt.Errorf("%w of %s", ErrTokenExpiryTooLong, s.maxExpiry)
	}
	prefix := tokenPrefixForType(ownerType)
	random, err := generateTokenRandom()
	if err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	plaintext := prefix + random
	tokenHash := hashAPIToken(plaintext)

	// Store the first 8 characters for identification and the last 4 for masked display.
	displayPrefix := plaintext
	if len(displayPrefix) > 8 {
		displayPrefix = displayPrefix[:8]
	}
	displayLast4 := plaintext[len(plaintext)-4:]

	// Map scopes list to a single scope string per the spec:
	// 'global', 'read-write', or 'read'. Default to 'global'.
	scope := "global"
	if len(scopes) > 0 {
		scope = scopes[0]
	}

	if name == "" {
		name = "default"
	}

	var expiresVal interface{}
	if expiresAt != nil {
		expiresVal = expiresAt.UTC()
	}

	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	err = s.store.WriteWithRowEvents(ctx2, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		if _, err := tx.ExecContext(ctx2,
			`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ownerType, ownerID, name, tokenHash, displayPrefix, displayLast4, scope, expiresVal, time.Now().UTC(),
		); err != nil {
			return nil, err
		}
		var id int64
		if err := tx.QueryRowContext(ctx2, `SELECT id FROM tokens WHERE token_hash=?`, tokenHash).Scan(&id); err != nil {
			return nil, fmt.Errorf("read created token id: %w", err)
		}
		if strings.EqualFold(ownerType, "user") && name == "login" {
			if _, err := tx.ExecContext(ctx2, `UPDATE users SET last_login=? WHERE id=?`, time.Now().UTC(), ownerID); err != nil {
				return nil, fmt.Errorf("update user last login: %w", err)
			}
			if _, err := tx.ExecContext(ctx2, `DELETE FROM account_auth_failures WHERE user_type='user' AND user_id=?`, ownerID); err != nil {
				return nil, fmt.Errorf("reset user authentication failures: %w", err)
			}
			if _, err := tx.ExecContext(ctx2, `DELETE FROM account_auth_lockouts WHERE user_type='user' AND user_id=?`, ownerID); err != nil {
				return nil, fmt.Errorf("clear user authentication lockout: %w", err)
			}
			if _, err := tx.ExecContext(ctx2, `INSERT INTO user_activity(user_id,event_type,result) VALUES(?,'login','success')`, ownerID); err != nil {
				return nil, fmt.Errorf("record successful user login: %w", err)
			}
		}
		if !s.store.MixedModeReplicationEnabled() {
			return nil, nil
		}
		event, err := captureTokenUpsert(ctx2, s.store, tx, id)
		if err != nil {
			return nil, fmt.Errorf("capture created token: %w", err)
		}
		return []store.RowEvent{event}, nil
	})
	if err != nil {
		return "", fmt.Errorf("failed to store token: %w", err)
	}

	return plaintext, nil
}

// RecordUserAPIRequest increments the authenticated user's UTC daily request
// aggregate. Operator, admin, and organization credentials do not use this
// user-specific table.
func (s *TokenService) RecordUserAPIRequest(ctx context.Context, userID int64, at time.Time) error {
	if s == nil || s.store == nil || userID <= 0 {
		return errors.New("user API request counter is unavailable")
	}
	day := at.UTC().Format("2006-01-02")
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := `INSERT INTO user_api_daily_counts(user_id,day,requests) VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET requests=user_api_daily_counts.requests+1`
		driver := s.store.DriverName()
		switch driver {
		case "mysql", "mariadb":
			query = `INSERT INTO user_api_daily_counts(user_id,day,requests) VALUES(?,?,1) ON DUPLICATE KEY UPDATE requests=requests+1`
		case "sqlserver":
			query = `MERGE user_api_daily_counts WITH (HOLDLOCK) AS target
				USING (SELECT ? AS user_id, ? AS day) AS source
				ON target.user_id=source.user_id AND target.day=source.day
				WHEN MATCHED THEN UPDATE SET requests=target.requests+1
				WHEN NOT MATCHED THEN INSERT(user_id,day,requests) VALUES(source.user_id,source.day,1);`
		}
		if _, err := tx.ExecContext(ctx, query, userID, day); err != nil {
			return fmt.Errorf("increment user daily API request count: %w", err)
		}
		return nil
	})
}

// ValidateToken looks up a token by its SHA-256 hash using constant-time
// comparison and returns the record if the token is valid and not expired.
// Checks the unified tokens table per AI.md PART 11.
func (s *TokenService) ValidateToken(ctx context.Context, plaintext string) (*TokenRecord, error) {
	return s.validateToken(ctx, plaintext, true)
}

// ValidateTokenReadOnly validates a bearer token without recording activity.
// It is used by HEAD requests, which must not mutate product state.
func (s *TokenService) ValidateTokenReadOnly(ctx context.Context, plaintext string) (*TokenRecord, error) {
	return s.validateToken(ctx, plaintext, false)
}

func (s *TokenService) validateToken(ctx context.Context, plaintext string, recordUsage bool) (*TokenRecord, error) {
	wantHash := hashAPIToken(plaintext)

	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var rec TokenRecord
	var storedHash string
	var tokenPrefix sql.NullString
	var expiresAt sql.NullTime
	var lastUsedAt sql.NullTime

	err := s.store.UsersDB.QueryRowContext(ctx2,
		`SELECT id, owner_type, owner_id, name, scope, expires_at, created_at, last_used_at,
		        token_hash, COALESCE(token_prefix, '') as token_prefix, COALESCE(token_last4, '') as token_last4
		 FROM tokens WHERE token_hash = ?`, wantHash,
	).Scan(
		&rec.ID, &rec.OwnerType, &rec.OwnerID, &rec.Name, &rec.Scope,
		&expiresAt, &rec.CreatedAt, &lastUsedAt, &storedHash, &tokenPrefix, &rec.TokenLast4,
	)

	if err == sql.ErrNoRows {
		var prefix string
		err = s.store.UsersDB.QueryRowContext(ctx2, `SELECT token_prefix FROM revoked_tokens WHERE token_hash = ?`, wantHash).Scan(&prefix)
		if err == nil {
			return nil, &TokenValidationError{Code: ErrTokenRevoked, TokenPrefix: prefix}
		}
		if err != sql.ErrNoRows {
			return nil, fmt.Errorf("failed to check token revocation: %w", err)
		}
		return nil, fmt.Errorf("invalid token")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to validate token: %w", err)
	}

	// Constant-time hash comparison to prevent timing attacks.
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 {
		return nil, fmt.Errorf("invalid token")
	}

	if tokenPrefix.Valid {
		rec.TokenPrefix = tokenPrefix.String
	}
	rec.MaskedToken = rec.Masked()
	if expiresAt.Valid && time.Now().After(expiresAt.Time) {
		return nil, &TokenValidationError{Code: ErrTokenExpired, TokenPrefix: rec.TokenPrefix}
	}
	if strings.EqualFold(rec.OwnerType, "admin") {
		var disabled bool
		if err := s.store.UsersDB.QueryRowContext(ctx2, `SELECT COALESCE(disabled,0) FROM admins WHERE id=?`, rec.OwnerID).Scan(&disabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("invalid token")
			}
			return nil, fmt.Errorf("failed to validate administrator token owner: %w", err)
		}
		if disabled {
			return nil, fmt.Errorf("invalid token")
		}
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		rec.ExpiresAt = &t
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time
		rec.LastUsedAt = &t
	}

	if recordUsage {
		go func() {
			bgCtx, bgCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer bgCancel()
			_ = s.store.WriteWithRowEvents(bgCtx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
				result, err := tx.ExecContext(bgCtx,
					`UPDATE tokens SET last_used_at = ? WHERE id = ? AND token_hash = ?`,
					time.Now().UTC(), rec.ID, wantHash,
				)
				if err != nil {
					return nil, err
				}
				updated, err := result.RowsAffected()
				if err != nil || updated == 0 || !s.store.MixedModeReplicationEnabled() {
					return nil, err
				}
				event, err := captureTokenUpsert(bgCtx, s.store, tx, rec.ID)
				if err != nil {
					return nil, fmt.Errorf("capture token activity: %w", err)
				}
				return []store.RowEvent{event}, nil
			})
		}()
	}

	return &rec, nil
}

// ListTokens returns all tokens belonging to a given owner. Scoped by
// owner_type as well as owner_id: admin, user, and org IDs share one numeric
// space in the tokens table, so filtering on owner_id alone would leak another
// owner type's tokens when the IDs happen to collide (AI.md PART 11 keys the
// table on owner_type+owner_id).
func (s *TokenService) ListTokens(ctx context.Context, ownerType string, ownerID int64) ([]*TokenRecord, error) {
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := s.store.UsersDB.QueryContext(ctx2,
		`SELECT id, owner_type, owner_id, name, scope, expires_at, created_at, last_used_at,
		        COALESCE(token_prefix, '') as token_prefix, COALESCE(token_last4, '') as token_last4
		 FROM tokens WHERE owner_type = ? AND owner_id = ? ORDER BY created_at DESC`,
		ownerType, ownerID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list tokens: %w", err)
	}
	var tokens []*TokenRecord
	for rows.Next() {
		var rec TokenRecord
		var tokenPrefix sql.NullString
		var tokenLast4 sql.NullString
		var expiresAt sql.NullTime
		var lastUsedAt sql.NullTime

		if err := rows.Scan(
			&rec.ID, &rec.OwnerType, &rec.OwnerID, &rec.Name, &rec.Scope,
			&expiresAt, &rec.CreatedAt, &lastUsedAt, &tokenPrefix, &tokenLast4,
		); err != nil {
			return nil, fmt.Errorf("scan token record: %w", errors.Join(err, rows.Close()))
		}
		if expiresAt.Valid {
			t := expiresAt.Time
			rec.ExpiresAt = &t
		}
		if lastUsedAt.Valid {
			t := lastUsedAt.Time
			rec.LastUsedAt = &t
		}
		if tokenPrefix.Valid {
			rec.TokenPrefix = tokenPrefix.String
		}
		if tokenLast4.Valid {
			rec.TokenLast4 = tokenLast4.String
		}
		rec.MaskedToken = rec.Masked()
		tokens = append(tokens, &rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("token row iteration failed: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close token rows: %w", err)
	}

	return tokens, nil
}

func (s *TokenService) AdoptExistingAdminToken(ctx context.Context, adminID int64, plaintext string) error {
	if s == nil || s.store == nil || adminID <= 0 || !strings.HasPrefix(plaintext, "adm_") {
		return ErrTokenNotFound
	}
	wantHash := hashAPIToken(plaintext)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		var tokenID int64
		var ownerType, scope, storedHash string
		var ownerID int64
		var expiresAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT id,owner_type,owner_id,scope,expires_at,token_hash FROM tokens WHERE token_hash=?`, wantHash).Scan(&tokenID, &ownerType, &ownerID, &scope, &expiresAt, &storedHash); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrTokenNotFound
			}
			return nil, fmt.Errorf("find administrator token for adoption: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 || ownerType != "admin" || ownerID != adminID || scope == "agent" || (expiresAt.Valid && !time.Now().UTC().Before(expiresAt.Time)) {
			return nil, ErrTokenNotFound
		}
		var changes []store.RowEvent
		var currentProfileID sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile' ORDER BY created_at DESC,id DESC LIMIT 1`, adminID).Scan(&currentProfileID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("find current profile token: %w", err)
		}
		if currentProfileID.Valid && currentProfileID.Int64 == tokenID {
			return nil, nil
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,token_hash,COALESCE(token_prefix,'') FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`, adminID)
		if err != nil {
			return nil, fmt.Errorf("list current profile tokens: %w", err)
		}
		type oldToken struct {
			id           int64
			hash, prefix string
		}
		var old []oldToken
		for rows.Next() {
			var token oldToken
			if err := rows.Scan(&token.id, &token.hash, &token.prefix); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("read current profile token: %w", err)
			}
			old = append(old, token)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("finish reading current profile tokens: %w", err)
		}
		for _, token := range old {
			if _, err := tx.ExecContext(ctx, `INSERT INTO revoked_tokens(token_hash,token_prefix,revoked_at) VALUES(?,?,?) ON CONFLICT(token_hash) DO NOTHING`, token.hash, token.prefix, time.Now().UTC()); err != nil {
				return nil, fmt.Errorf("revoke previous profile token: %w", err)
			}
			if s.store.MixedModeReplicationEnabled() {
				event, err := captureRevokedTokenUpsert(ctx, s.store, tx, token.hash)
				if err != nil {
					return nil, fmt.Errorf("capture previous profile token revocation: %w", err)
				}
				changes = append(changes, event)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE id=? AND owner_type='admin' AND owner_id=?`, token.id, adminID); err != nil {
				return nil, fmt.Errorf("remove previous profile token: %w", err)
			}
			if s.store.MixedModeReplicationEnabled() {
				changes = append(changes, store.RowEvent{Table: "tokens", Op: "delete", PK: map[string]any{"id": token.id}})
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tokens SET name='profile' WHERE id=? AND owner_type='admin' AND owner_id=?`, tokenID, adminID); err != nil {
			return nil, fmt.Errorf("adopt existing profile token: %w", err)
		}
		if s.store.MixedModeReplicationEnabled() {
			event, err := captureTokenUpsert(ctx, s.store, tx, tokenID)
			if err != nil {
				return nil, fmt.Errorf("capture adopted profile token: %w", err)
			}
			changes = append(changes, event)
		}
		return changes, nil
	})
}

// RevokeToken deletes a token, verifying it belongs to the given owner.
// Scoped by owner_type as well as owner_id so one owner type can never revoke
// another's token when their numeric IDs collide (see ListTokens).
func (s *TokenService) RevokeToken(ctx context.Context, tokenID int64, ownerType string, ownerID int64) error {
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	return s.store.WriteWithRowEvents(ctx2, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		var tokenHash, tokenPrefix string
		if err := tx.QueryRowContext(ctx2, `SELECT token_hash, token_prefix FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ?`, tokenID, ownerType, ownerID).Scan(&tokenHash, &tokenPrefix); err != nil {
			if err == sql.ErrNoRows {
				return nil, fmt.Errorf("%w: token not found or not owned by user", ErrTokenNotFound)
			}
			return nil, fmt.Errorf("failed to read token for revocation: %w", err)
		}
		if _, err := tx.ExecContext(ctx2, `INSERT OR IGNORE INTO revoked_tokens (token_hash, token_prefix, revoked_at) VALUES (?, ?, ?)`, tokenHash, tokenPrefix, time.Now().UTC()); err != nil {
			return nil, fmt.Errorf("failed to record token revocation: %w", err)
		}
		var changes []store.RowEvent
		if s.store.MixedModeReplicationEnabled() {
			event, err := captureRevokedTokenUpsert(ctx2, s.store, tx, tokenHash)
			if err != nil {
				return nil, fmt.Errorf("capture token revocation: %w", err)
			}
			changes = append(changes, event)
		}
		res, err := tx.ExecContext(ctx2, `DELETE FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ?`, tokenID, ownerType, ownerID)
		if err != nil {
			return nil, fmt.Errorf("failed to revoke token: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("failed to confirm token revocation: %w", err)
		}
		if n == 0 {
			return nil, fmt.Errorf("%w: token not found or not owned by user", ErrTokenNotFound)
		}
		if s.store.MixedModeReplicationEnabled() {
			changes = append(changes, store.RowEvent{Table: "tokens", Op: "delete", PK: map[string]any{"id": tokenID}})
		}
		return changes, nil
	})
}

// SetSAMLTokenIdentity binds an API token to the SAML session created by its
// browser handoff so API-mode SLO can revoke the token and contact that IdP.
func (s *TokenService) SetSAMLTokenIdentity(ctx context.Context, token, source, nameID, sessionIndex string) error {
	if s == nil || s.store == nil || !strings.HasPrefix(source, "saml:") || nameID == "" {
		return ErrTokenNotFound
	}
	wantHash := hashAPIToken(token)
	return s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		var id int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM tokens WHERE token_hash=?`, wantHash).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrTokenNotFound
			}
			return nil, err
		}
		result, err := tx.ExecContext(ctx, `UPDATE tokens SET saml_source=?,saml_name_id=?,saml_session_index=? WHERE token_hash=?`, source, nameID, sessionIndex, wantHash)
		if err != nil {
			return nil, err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if updated != 1 {
			return nil, ErrTokenNotFound
		}
		if !s.store.MixedModeReplicationEnabled() {
			return nil, nil
		}
		event, err := captureTokenUpsert(ctx, s.store, tx, id)
		if err != nil {
			return nil, fmt.Errorf("capture SAML token identity: %w", err)
		}
		return []store.RowEvent{event}, nil
	})
}

// SAMLTokenIdentity returns the SAML linkage attached to a bearer token.
func (s *TokenService) SAMLTokenIdentity(ctx context.Context, tokenID int64) (string, string, string, error) {
	var source, nameID, sessionIndex string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT saml_source,saml_name_id,saml_session_index FROM tokens WHERE id=?`, tokenID).Scan(&source, &nameID, &sessionIndex)
	cancelQuery()
	return source, nameID, sessionIndex, err
}

// RotateToken replaces an owner's token atomically and returns the replacement
// plaintext once. The token ID, name, scope, and expiry policy are preserved.
func (s *TokenService) RotateToken(ctx context.Context, tokenID int64, ownerType string, ownerID int64) (string, *TokenRecord, error) {
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	random, err := generateTokenRandom()
	if err != nil {
		return "", nil, fmt.Errorf("failed to generate replacement token: %w", err)
	}
	plaintext := tokenPrefixForType(ownerType) + random
	tokenHash := hashAPIToken(plaintext)
	displayLast4 := plaintext[len(plaintext)-4:]
	displayPrefix := plaintext
	if len(displayPrefix) > 8 {
		displayPrefix = displayPrefix[:8]
	}
	now := time.Now().UTC()
	var record TokenRecord
	err = s.store.WriteWithRowEvents(ctx2, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		var expiresAt sql.NullTime
		var previousHash, previousPrefix string
		if err := tx.QueryRowContext(ctx2, `SELECT id, owner_type, owner_id, name, scope, expires_at, created_at, token_hash, COALESCE(token_prefix, '')
			FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ?`, tokenID, ownerType, ownerID).
			Scan(&record.ID, &record.OwnerType, &record.OwnerID, &record.Name, &record.Scope, &expiresAt, &record.CreatedAt, &previousHash, &previousPrefix); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrTokenNotFound
			}
			return nil, fmt.Errorf("failed to load token for rotation: %w", err)
		}
		if expiresAt.Valid {
			expires := expiresAt.Time.UTC()
			if s.maxExpiry > 0 && expires.After(now.Add(s.maxExpiry)) {
				expires = now.Add(s.maxExpiry)
			}
			record.ExpiresAt = &expires
		} else if s.maxExpiry > 0 {
			expires := now.Add(s.maxExpiry)
			record.ExpiresAt = &expires
		}
		if _, err := tx.ExecContext(ctx2, `INSERT INTO revoked_tokens (token_hash, token_prefix, revoked_at) VALUES (?, ?, ?)`, previousHash, previousPrefix, now); err != nil {
			return nil, fmt.Errorf("failed to record replaced token: %w", err)
		}
		var changes []store.RowEvent
		if s.store.MixedModeReplicationEnabled() {
			event, err := captureRevokedTokenUpsert(ctx2, s.store, tx, previousHash)
			if err != nil {
				return nil, fmt.Errorf("capture replaced token revocation: %w", err)
			}
			changes = append(changes, event)
		}
		var expiryValue any
		if record.ExpiresAt != nil {
			expiryValue = record.ExpiresAt.UTC()
		}
		result, err := tx.ExecContext(ctx2, `UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, created_at = ?, last_used_at = NULL, expires_at = ?
			WHERE id = ? AND owner_type = ? AND owner_id = ?`, tokenHash, displayPrefix, displayLast4, now, expiryValue, tokenID, ownerType, ownerID)
		if err != nil {
			return nil, fmt.Errorf("failed to rotate token: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("failed to verify token rotation: %w", err)
		}
		if updated != 1 {
			return nil, ErrTokenNotFound
		}
		if s.store.MixedModeReplicationEnabled() {
			event, err := captureTokenUpsert(ctx2, s.store, tx, tokenID)
			if err != nil {
				return nil, fmt.Errorf("capture rotated token: %w", err)
			}
			changes = append(changes, event)
		}
		return changes, nil
	})
	if err != nil {
		return "", nil, err
	}
	record.TokenPrefix = displayPrefix
	record.TokenLast4 = displayLast4
	record.MaskedToken = record.Masked()
	record.CreatedAt = now
	record.LastUsedAt = nil
	return plaintext, &record, nil
}

// Masked returns the type prefix, an opaque fixed-length mask and the stored
// final four characters without reconstructing or exposing the token.
func (r TokenRecord) Masked() string {
	prefix, _, ok := strings.Cut(r.TokenPrefix, "_")
	if !ok || len(r.TokenLast4) != 4 {
		return ""
	}
	return prefix + "_" + strings.Repeat("•", tokenRandomLen-4) + r.TokenLast4
}

// hashAPIToken returns the hex-encoded SHA-256 hash of the plaintext token.
func hashAPIToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// generateOrgToken generates a prefixed org_ token and returns
// (plaintext, tokenHash, displayPrefix, error).
// Used by OrgService which is in the same package.
func generateOrgToken() (string, string, string, error) {
	random, err := generateTokenRandom()
	if err != nil {
		return "", "", "", err
	}
	plaintext := "org_" + random
	tokenHash := hashAPIToken(plaintext)
	displayPrefix := plaintext
	if len(displayPrefix) > 8 {
		displayPrefix = displayPrefix[:8]
	}
	return plaintext, tokenHash, displayPrefix, nil
}
