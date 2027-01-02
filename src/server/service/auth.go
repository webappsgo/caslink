package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/validate"
)

// AuthService handles authentication operations
type AuthService struct {
	store             *store.Store
	defaultUserRoleID string
	lockoutPolicy     AccountLockoutPolicy
	webhooks          *notify.WebhookDispatcher
	sessionPolicy     SessionPolicy
	passwordPolicy    config.PasswordPolicyConfig
	reservedNamesMu   sync.RWMutex
	reservedUsernames []string
	allowlist         []config.AllowlistConfigEntry
	allowlistLookup   func(netip.Addr) bool
	auditService      *AuditService
}

var ErrInvalidWebSession = errors.New("invalid or expired session")
var ErrPasswordRecentlyUsed = errors.New("password was used recently")
var ErrAdminInviteConflict = errors.New("administrator invite conflicts with an existing account")
var ErrAdminNotFound = errors.New("administrator not found")
var ErrPrimaryAdminProtected = errors.New("primary administrator cannot be disabled or deleted")
var ErrLastEnabledAdmin = errors.New("cannot disable the last enabled administrator")

func execContextWithTimeout(ctx context.Context, db store.DatabaseAccess, query string, args ...any) (sql.Result, error) {
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return db.ExecContext(writeCtx, query, args...)
}

// SessionPolicy contains the fixed absolute and inactivity limits for web sessions.
type SessionPolicy struct {
	AdminCookieName  string
	UserCookieName   string
	AdminMaxAge      time.Duration
	UserMaxAge       time.Duration
	AdminIdleTimeout time.Duration
	UserIdleTimeout  time.Duration
	ExtendOnActivity bool
}

// DefaultSessionPolicy follows the AI.md admin and user session defaults.
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{
		AdminCookieName:  "admin_session",
		UserCookieName:   "user_session",
		AdminMaxAge:      30 * 24 * time.Hour,
		UserMaxAge:       7 * 24 * time.Hour,
		AdminIdleTimeout: 24 * time.Hour,
		UserIdleTimeout:  24 * time.Hour,
		ExtendOnActivity: true,
	}
}

// SetSessionPolicy configures the fixed lifetime and idle timeout for web sessions.
func (s *AuthService) SetSessionPolicy(policy SessionPolicy) {
	defaults := DefaultSessionPolicy()
	if policy.AdminCookieName == "" {
		policy.AdminCookieName = defaults.AdminCookieName
	}
	if policy.UserCookieName == "" {
		policy.UserCookieName = defaults.UserCookieName
	}
	if policy.AdminMaxAge <= 0 {
		policy.AdminMaxAge = defaults.AdminMaxAge
	}
	if policy.UserMaxAge <= 0 {
		policy.UserMaxAge = defaults.UserMaxAge
	}
	if policy.AdminIdleTimeout <= 0 {
		policy.AdminIdleTimeout = defaults.AdminIdleTimeout
	}
	if policy.UserIdleTimeout <= 0 {
		policy.UserIdleTimeout = defaults.UserIdleTimeout
	}
	s.sessionPolicy = policy
}

// SetSessionIdleTimeout applies the shared web setting to both account types.
func (s *AuthService) SetSessionIdleTimeout(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	s.sessionPolicy.AdminIdleTimeout = timeout
	s.sessionPolicy.UserIdleTimeout = timeout
}

// SetSessionIdleTimeouts updates per-account idle timeouts without changing
// fixed cookie lifetimes or cookie names.
func (s *AuthService) SetSessionIdleTimeouts(admin, user time.Duration, extendOnActivity bool) {
	if admin > 0 {
		s.sessionPolicy.AdminIdleTimeout = admin
	}
	if user > 0 {
		s.sessionPolicy.UserIdleTimeout = user
	}
	s.sessionPolicy.ExtendOnActivity = extendOnActivity
}

// SetPasswordPolicy applies the compliance-derived password history limit.
func (s *AuthService) SetPasswordPolicy(policy config.PasswordPolicyConfig) {
	s.passwordPolicy = policy
}

func (s *AuthService) SetAllowlist(entries []config.AllowlistConfigEntry) {
	s.allowlist = append([]config.AllowlistConfigEntry(nil), entries...)
}

func (s *AuthService) SetAllowlistLookup(lookup func(netip.Addr) bool) {
	s.allowlistLookup = lookup
}

func (s *AuthService) SessionCookieName(userType string) string {
	if userType == "admin" {
		return s.sessionPolicy.AdminCookieName
	}
	return s.sessionPolicy.UserCookieName
}

func (s *AuthService) SessionMaxAge(userType string) time.Duration {
	if userType == "admin" {
		return s.sessionPolicy.AdminMaxAge
	}
	return s.sessionPolicy.UserMaxAge
}

// SignSessionCookie encodes an account-type-bound session token and signs it
// with the cluster-shared cookie signing key.
func (s *AuthService) SignSessionCookie(ctx context.Context, accountType, sessionToken string) (string, error) {
	if s == nil || s.store == nil || (accountType != "admin" && accountType != "user") || sessionToken == "" || strings.Contains(sessionToken, ".") {
		return "", ErrInvalidWebSession
	}
	current, _, err := s.store.CookieSigningSecrets(ctx)
	if err != nil {
		return "", fmt.Errorf("load cookie signing key: %w", err)
	}
	payload := accountType + ":" + sessionToken
	mac := hmac.New(sha256.New, current)
	_, _ = mac.Write([]byte("v1." + payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifySessionCookie checks a signed cookie and resolves its one-way token
// hash to the opaque database session ID.
func (s *AuthService) VerifySessionCookie(ctx context.Context, accountType, cookieValue string) (string, error) {
	if s == nil || s.store == nil || (accountType != "admin" && accountType != "user") {
		return "", ErrInvalidWebSession
	}
	separator := strings.LastIndexByte(cookieValue, '.')
	if separator <= 0 || separator == len(cookieValue)-1 {
		return "", ErrInvalidWebSession
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(cookieValue[:separator])
	if err != nil || base64.RawURLEncoding.EncodeToString(payloadBytes) != cookieValue[:separator] {
		return "", ErrInvalidWebSession
	}
	payload := string(payloadBytes)
	prefix := accountType + ":"
	if !strings.HasPrefix(payload, prefix) || len(payload) == len(prefix) {
		return "", ErrInvalidWebSession
	}
	sessionToken := strings.TrimPrefix(payload, prefix)
	if strings.Contains(sessionToken, ".") {
		return "", ErrInvalidWebSession
	}
	provided, err := base64.RawURLEncoding.DecodeString(cookieValue[separator+1:])
	if err != nil || len(provided) != sha256.Size {
		return "", ErrInvalidWebSession
	}
	current, previous, err := s.store.CookieSigningSecrets(ctx)
	if err != nil {
		return "", fmt.Errorf("load cookie signing keys: %w", err)
	}
	message := []byte("v1." + payload)
	for _, key := range [][]byte{current, previous} {
		if len(key) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(message)
		if hmac.Equal(provided, mac.Sum(nil)) {
			sessionID, err := s.sessionIDForToken(ctx, accountType, sessionToken)
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrInvalidWebSession
			}
			return sessionID, err
		}
	}
	return "", ErrInvalidWebSession
}

func (s *AuthService) sessionIDFromCookie(ctx context.Context, accountType, value string) (string, error) {
	if strings.Contains(value, ".") {
		return s.VerifySessionCookie(ctx, accountType, value)
	}
	sessionID, err := s.sessionIDForToken(ctx, accountType, value)
	if err == nil {
		return sessionID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	db, table, err := s.sessionDatabase(accountType)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var resolvedID string
	if err := db.QueryRowContext(ctx, `SELECT id FROM `+table+` WHERE id=?`, value).Scan(&resolvedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrInvalidWebSession
		}
		return "", err
	}
	return resolvedID, nil
}

func (s *AuthService) sessionIDForToken(ctx context.Context, accountType, sessionToken string) (string, error) {
	if s == nil || s.store == nil || sessionToken == "" {
		return "", ErrInvalidWebSession
	}
	db, table, err := s.sessionDatabase(accountType)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var sessionID string
	if err := db.QueryRowContext(ctx, `SELECT id FROM `+table+` WHERE token_hash=?`, hashToken(sessionToken)).Scan(&sessionID); err != nil {
		return "", err
	}
	return sessionID, nil
}

func (s *AuthService) sessionDatabase(accountType string) (store.DatabaseAccess, string, error) {
	if s == nil || s.store == nil {
		return nil, "", ErrInvalidWebSession
	}
	switch accountType {
	case "admin":
		return s.store.ServerDB, "admin_sessions", nil
	case "user":
		return s.store.UsersDB, "user_sessions", nil
	default:
		return nil, "", ErrInvalidWebSession
	}
}

// SessionIDFromCookie resolves the opaque row ID represented by a session cookie.
func (s *AuthService) SessionIDFromCookie(ctx context.Context, accountType, value string) (string, error) {
	return s.sessionIDFromCookie(ctx, accountType, value)
}

// SetWebhookDispatcher enables queued server-admin security notifications.
func (s *AuthService) SetWebhookDispatcher(dispatcher *notify.WebhookDispatcher) {
	s.webhooks = dispatcher
}

func (s *AuthService) SetAuditService(audit *AuditService) { s.auditService = audit }

// NewAuthService creates a new authentication service
func NewAuthService(st *store.Store) *AuthService {
	return &AuthService{
		store:             st,
		defaultUserRoleID: "user",
		lockoutPolicy:     DefaultAccountLockoutPolicy(),
		sessionPolicy:     DefaultSessionPolicy(),
	}
}

// SetDefaultUserRoleID supplies the YAML-configured default regular-user role.
func (s *AuthService) SetDefaultUserRoleID(roleID string) {
	roleID = strings.ToLower(strings.TrimSpace(roleID))
	if roleID != "" {
		s.defaultUserRoleID = roleID
	}
}

// SetReservedUsernames updates the additional regular-user-only blocklist.
func (s *AuthService) SetReservedUsernames(names []string) {
	s.reservedNamesMu.Lock()
	s.reservedUsernames = append([]string(nil), names...)
	s.reservedNamesMu.Unlock()
}

func (s *AuthService) validateUsername(username string, admin bool) error {
	s.reservedNamesMu.RLock()
	names := append([]string(nil), s.reservedUsernames...)
	s.reservedNamesMu.RUnlock()
	return validate.ValidateUsernameWithCustomNames(username, admin, names)
}

// ExternalUsernameAvailable validates a username in the user or admin namespace.
func (s *AuthService) ExternalUsernameAvailable(ctx context.Context, username string, admin bool) error {
	username = validate.NormalizeNameCandidate(username)
	if err := s.validateUsername(username, admin); err != nil {
		return err
	}
	if !admin {
		return CheckNameAvailable(ctx, s.store, username)
	}
	if err := validate.ValidateAdminRouteUsername(username); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE lower(username) = ?`, username).Scan(&count); err != nil {
		return fmt.Errorf("check admin username: %w", err)
	}
	if count > 0 {
		return errors.New("admin username is already in use")
	}
	return nil
}

// Admin represents an admin account
type Admin struct {
	ID               int64
	Username         string
	Email            string
	InvitedByAdminID int64
	IsPrimary        bool
	Disabled         bool
	TOTPEnabled      bool
	CreatedAt        time.Time
	LastLogin        *time.Time
}

// User represents a regular user account
type User struct {
	ID            int64
	Username      string
	Email         string
	EmailVerified bool
	DisplayName   *string
	Avatar        *string
	AvatarType    string  `json:"-"`
	AvatarURL     *string `json:"-"`
	Bio           *string
	Timezone      string
	Theme         string
	FontSize      string
	ReduceMotion  bool
	DateFormat    string
	TimeFormat    string
	Visibility    string
	OrgVisibility bool
	ShowEmail     bool
	ShowActivity  bool
	ShowOrgs      bool
	Searchable    bool
	TOTPEnabled   bool
	CreatedAt     time.Time
	LastLogin     *time.Time
}

// AuthenticateAdmin authenticates an admin by username and password
func (s *AuthService) AuthenticateAdmin(ctx context.Context, username, password string) (*Admin, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT id, username, email, password_hash, is_primary, COALESCE(disabled, 0), CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login
	          FROM admins WHERE username = ?`

	var admin Admin
	var passwordHash string

	err := s.store.UsersDB.QueryRowContext(ctx, query, username).Scan(
		&admin.ID, &admin.Username, &admin.Email, &passwordHash,
		&admin.IsPrimary, &admin.Disabled, &admin.TOTPEnabled, &admin.CreatedAt, &admin.LastLogin,
	)

	if err == sql.ErrNoRows {
		// Run Argon2id against a dummy hash so timing is identical to
		// the wrong-password path and leaks no admin-existence signal.
		const dummyHash = "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g"
		verifyPasswordArgon2id(password, dummyHash)
		return nil, fmt.Errorf("invalid credentials")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query admin: %w", err)
	}

	// Verify password using Argon2id (SPEC line 129 - NOT bcrypt)
	if !verifyPasswordArgon2id(password, passwordHash) || admin.Disabled {
		return nil, fmt.Errorf("invalid credentials")
	}

	// Update last login
	updateQuery := `UPDATE admins SET last_login = ? WHERE id = ?`
	// Best-effort update — don't fail auth if last_login update fails
	_, _ = execContextWithTimeout(ctx, s.store.UsersDB, updateQuery, time.Now(), admin.ID)

	return &admin, nil
}

// VerifyAdminPassword confirms a server administrator's current password
// before a security-sensitive account change.
func (s *AuthService) VerifyAdminPassword(ctx context.Context, adminID int64, password string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var passwordHash string
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT password_hash FROM admins WHERE id=?`, adminID).Scan(&passwordHash); err != nil {
		return fmt.Errorf("failed to load administrator password: %w", err)
	}
	if !verifyPasswordArgon2id(password, passwordHash) {
		return fmt.Errorf("incorrect password")
	}
	return nil
}

// ChangeAdminPassword stores a new Argon2id password for the authenticated
// administrator. Callers must verify the current password and enabled MFA
// factor before invoking it.
func (s *AuthService) ChangeAdminPassword(ctx context.Context, adminID int64, password string) error {
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return fmt.Errorf("hash administrator password: %w", err)
	}
	if err := s.replacePassword(ctx, "admin", adminID, password, passwordHash); err != nil {
		return err
	}
	if err := s.store.RotateCSRFTokenSecret(ctx, time.Hour); err != nil {
		return fmt.Errorf("rotate CSRF token secret after admin password change: %w", err)
	}
	return s.ClearAuthenticationFailures(ctx, "admin", adminID)
}

func (s *AuthService) replacePassword(ctx context.Context, accountKind string, accountID int64, plaintext, encodedHash string) error {
	if accountKind != "admin" && accountKind != "user" {
		return errors.New("invalid account kind")
	}
	if s.passwordPolicy.HistoryCount > 0 {
		return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
			table := "users"
			if accountKind == "admin" {
				table = "admins"
			}
			var currentHash string
			if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM `+table+` WHERE id=?`, accountID).Scan(&currentHash); err != nil {
				return fmt.Errorf("load current password: %w", err)
			}
			if verifyPasswordArgon2id(plaintext, currentHash) {
				return ErrPasswordRecentlyUsed
			}
			rows, err := tx.QueryContext(ctx, `SELECT hash FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC, id DESC LIMIT ?`, accountKind, accountID, s.passwordPolicy.HistoryCount)
			if err != nil {
				return fmt.Errorf("load password history: %w", err)
			}
			for rows.Next() {
				var oldHash string
				if err := rows.Scan(&oldHash); err != nil {
					return errors.Join(fmt.Errorf("read password history: %w", err), rows.Close())
				}
				if verifyPasswordArgon2id(plaintext, oldHash) {
					if err := rows.Close(); err != nil {
						return fmt.Errorf("close password history: %w", err)
					}
					return ErrPasswordRecentlyUsed
				}
			}
			if err := rows.Err(); err != nil {
				return errors.Join(fmt.Errorf("iterate password history: %w", err), rows.Close())
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("close password history: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES(?,?,?,?)`, accountKind, accountID, currentHash, time.Now().UTC().Unix()); err != nil {
				return fmt.Errorf("record password history: %w", err)
			}
			result, err := tx.ExecContext(ctx, `UPDATE `+table+` SET password_hash=?,password_changed_at=?,must_change_password=0 WHERE id=?`, encodedHash, time.Now().UTC().Unix(), accountID)
			if err != nil {
				return fmt.Errorf("update password: %w", err)
			}
			if affected, err := result.RowsAffected(); err != nil || affected != 1 {
				return errors.New("account not found")
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind=? AND account_id=? AND id NOT IN (SELECT id FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?)`, accountKind, accountID, accountKind, accountID, s.passwordPolicy.HistoryCount); err != nil {
				return fmt.Errorf("prune password history: %w", err)
			}
			return nil
		})
	}
	table := "users"
	if accountKind == "admin" {
		table = "admins"
	}
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE `+table+` SET password_hash=?,password_changed_at=?,must_change_password=0 WHERE id=?`, encodedHash, time.Now().UTC().Unix(), accountID)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.New("account not found")
	}
	return nil
}

func (s *AuthService) passwordWasUsed(ctx context.Context, accountKind string, accountID int64, plaintext string) (bool, error) {
	table := "users"
	if accountKind == "admin" {
		table = "admins"
	}
	var currentHash string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT password_hash FROM `+table+` WHERE id=?`, accountID).Scan(&currentHash)
	cancelQuery()
	if err != nil {
		return false, fmt.Errorf("load current password: %w", err)
	}
	if verifyPasswordArgon2id(plaintext, currentHash) {
		return true, nil
	}
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT hash FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?`, accountKind, accountID, s.passwordPolicy.HistoryCount)
	if err != nil {
		cancelQuery()
		return false, fmt.Errorf("load password history: %w", err)
	}
	defer cancelQuery()
	for rows.Next() {
		var oldHash string
		if err := rows.Scan(&oldHash); err != nil {
			return false, errors.Join(fmt.Errorf("read password history: %w", err), rows.Close())
		}
		if verifyPasswordArgon2id(plaintext, oldHash) {
			if err := rows.Close(); err != nil {
				return false, fmt.Errorf("close password history: %w", err)
			}
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.Join(fmt.Errorf("iterate password history: %w", err), rows.Close())
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("close password history: %w", err)
	}
	return false, nil
}

// CreatePrimaryAdmin creates the first admin account during setup
func (s *AuthService) CreatePrimaryAdmin(ctx context.Context, username, password, email string) error {
	username = validate.NormalizeNameCandidate(username)
	if err := s.validateUsername(username, true); err != nil {
		return err
	}
	if err := validate.ValidateAdminRouteUsername(username); err != nil {
		return err
	}
	// Check if any admin exists
	var count int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, "SELECT COUNT(*) FROM admins").Scan(&count)
	cancelQuery()
	if err != nil {
		return fmt.Errorf("failed to check existing admins: %w", err)
	}

	if count > 0 {
		return fmt.Errorf("admin account already exists")
	}

	// Hash password with Argon2id
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Insert primary admin
	query := `INSERT INTO admins (username, email, password_hash, password_changed_at, is_primary, created_at)
	          VALUES (?, ?, ?, ?, 1, ?)`

	now := time.Now().UTC()
	_, err = execContextWithTimeout(ctx, s.store.UsersDB, query, username, email, passwordHash, now.Unix(), now)
	if err != nil {
		return fmt.Errorf("failed to create admin: %w", err)
	}
	if s.auditService != nil {
		_ = s.auditService.RecordEvent(ctx, nil, "system", "admin.created", "admin:"+username, "admin_username="+username+";created_by=system", "", "")
	}

	return nil
}

// CompleteAdminInvite atomically consumes one invitation and creates its
// administrator account. Only the password hash is persisted.
func (s *AuthService) CompleteAdminInvite(ctx context.Context, invites *InviteService, token, username, email, password string) (*Admin, error) {
	username = validate.NormalizeNameCandidate(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if err := s.validateUsername(username, true); err != nil {
		return nil, err
	}
	if err := validate.ValidateAdminRouteUsername(username); err != nil {
		return nil, err
	}
	if err := validate.ValidateEmail(email); err != nil {
		return nil, err
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("hash administrator password: %w", err)
	}
	if invites == nil {
		return nil, ErrInviteInvalid
	}
	hash := hashAPIToken(token)
	var createdAdmin *Admin
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var invite Invite
		var expiresAt sql.NullInt64
		var revoked int
		if err := tx.QueryRowContext(ctx, `SELECT id, kind, max_uses, use_count, expires_at, revoked, created_by FROM invites WHERE token_hash = ?`, hash).Scan(
			&invite.ID, &invite.Kind, &invite.MaxUses, &invite.UseCount, &expiresAt, &revoked, &invite.CreatedBy,
		); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInviteInvalid
			}
			return fmt.Errorf("load administrator invite: %w", err)
		}
		if invite.Kind != InviteKindAdminRegistration {
			return ErrInviteKindMismatch
		}
		if expiresAt.Valid {
			invite.ExpiresAt = time.Unix(expiresAt.Int64, 0)
			invite.HasExpiry = true
		}
		invite.Revoked = revoked != 0
		if err := invite.checkUsable(time.Now()); err != nil {
			return err
		}
		var duplicate int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE lower(username) = ? OR lower(email) = ?`, username, email).Scan(&duplicate); err != nil {
			return fmt.Errorf("check administrator invite uniqueness: %w", err)
		}
		if duplicate > 0 {
			return ErrAdminInviteConflict
		}
		now := time.Now().UTC()
		result, err := tx.ExecContext(ctx, `INSERT INTO admins (username, email, password_hash, password_changed_at, is_primary, created_at) VALUES (?, ?, ?, ?, 0, ?)`, username, email, passwordHash, now.Unix(), now)
		if err != nil {
			return fmt.Errorf("create invited administrator: %w", err)
		}
		adminID, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("read invited administrator ID: %w", err)
		}
		consumed, err := tx.ExecContext(ctx, `UPDATE invites SET use_count = use_count + 1, used_at = COALESCE(used_at, ?), used_by = ? WHERE id = ? AND token_hash = ? AND kind = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)`, now.Unix(), adminID, invite.ID, hash, InviteKindAdminRegistration, now.Unix())
		if err != nil {
			return fmt.Errorf("consume administrator invite: %w", err)
		}
		rows, err := consumed.RowsAffected()
		if err != nil {
			return fmt.Errorf("check administrator invite consumption: %w", err)
		}
		if rows != 1 {
			return ErrInviteUsed
		}
		createdAdmin = &Admin{ID: adminID, Username: username, Email: email, InvitedByAdminID: invite.CreatedBy, CreatedAt: now}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return createdAdmin, nil
}

// PrimaryAdminID returns the database ID for the primary administrator.
func (s *AuthService) PrimaryAdminID(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var id int64
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE is_primary = 1 LIMIT 1`).Scan(&id)
	return id, err
}

// AuthenticateLogin resolves an identifier across regular users and server
// administrators, preserving the distinct account types after credentials
// are verified.
func (s *AuthService) AuthenticateLogin(ctx context.Context, identifier, password string) (string, int64, bool, error) {
	if user, err := s.AuthenticateUser(ctx, identifier, password); err == nil {
		return "user", user.ID, user.TOTPEnabled, nil
	}
	admin, err := s.authenticateAdminIdentifier(ctx, identifier, password)
	if err != nil {
		return "", 0, false, fmt.Errorf("invalid credentials")
	}
	return "admin", admin.ID, admin.TOTPEnabled, nil
}

func passwordChangedAtUnix(value any) (int64, bool, error) {
	switch typed := value.(type) {
	case nil:
		return 0, false, nil
	case int64:
		return typed, true, nil
	case int:
		return int64(typed), true, nil
	case float64:
		return int64(typed), true, nil
	case []byte:
		return passwordChangedAtUnix(string(typed))
	case string:
		if timestamp, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64); err == nil {
			return timestamp, true, nil
		}
		return 0, false, fmt.Errorf("unsupported timestamp %q", typed)
	default:
		return 0, false, fmt.Errorf("unsupported timestamp type %T", value)
	}
}

// PasswordChangeRequired reports whether an account must replace its password
// before receiving a normal authenticated session.
func (s *AuthService) PasswordChangeRequired(ctx context.Context, accountKind string, accountID int64) (bool, error) {
	if accountKind != "admin" && accountKind != "user" {
		return false, fmt.Errorf("invalid account kind")
	}
	table := "users"
	if accountKind == "admin" {
		table = "admins"
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var changedAt any
	var required bool
	if err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT password_changed_at,must_change_password FROM `+table+` WHERE id=?`, accountID).Scan(&changedAt, &required); err != nil {
		return false, fmt.Errorf("load password lifecycle: %w", err)
	}
	changedAtUnix, changedAtSet, err := passwordChangedAtUnix(changedAt)
	if err != nil {
		return false, fmt.Errorf("parse password change time: %w", err)
	}
	if s.passwordPolicy.MaxAgeDays > 0 {
		if !changedAtSet {
			required = true
		} else if !time.Unix(changedAtUnix, 0).Add(time.Duration(s.passwordPolicy.MaxAgeDays) * 24 * time.Hour).After(time.Now()) {
			required = true
		}
	}
	if required {
		if _, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE `+table+` SET must_change_password=1 WHERE id=?`, accountID); err != nil {
			return false, fmt.Errorf("persist required password change: %w", err)
		}
	}
	return required, nil
}

// SessionMustChangePassword reports whether a web session is restricted to
// the forced password-change flow.
func (s *AuthService) SessionMustChangePassword(ctx context.Context, accountKind, sessionID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, accountKind, sessionID)
	if err != nil {
		return false, err
	}
	var accountID int64
	switch accountKind {
	case "admin":
		err := s.store.ServerDB.QueryRowContext(ctx, `SELECT admin_id FROM admin_sessions WHERE id=?`, sessionID).Scan(&accountID)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrInvalidWebSession
		}
		if err != nil {
			return false, err
		}
	case "user":
		err := s.store.UsersDB.QueryRowContext(ctx, `SELECT user_id FROM user_sessions WHERE id=?`, sessionID).Scan(&accountID)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrInvalidWebSession
		}
		if err != nil {
			return false, err
		}
	default:
		return false, fmt.Errorf("invalid account kind")
	}
	table := "users"
	if accountKind == "admin" {
		table = "admins"
	}
	var required bool
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT must_change_password FROM `+table+` WHERE id=?`, accountID).Scan(&required); errors.Is(err, sql.ErrNoRows) {
		return false, ErrInvalidWebSession
	} else if err != nil {
		return false, fmt.Errorf("load session password restriction: %w", err)
	}
	return required, nil
}

func (s *AuthService) authenticateAdminIdentifier(ctx context.Context, identifier, password string) (*Admin, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	var admin Admin
	var passwordHash string
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id,username,email,password_hash,is_primary,CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END,created_at,last_login FROM admins WHERE lower(username)=? OR lower(email)=?`, identifier, identifier).Scan(
		&admin.ID, &admin.Username, &admin.Email, &passwordHash, &admin.IsPrimary, &admin.TOTPEnabled, &admin.CreatedAt, &admin.LastLogin)
	if err == sql.ErrNoRows {
		const dummyHash = "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g"
		verifyPasswordArgon2id(password, dummyHash)
		return nil, fmt.Errorf("invalid credentials")
	}
	if err != nil || !verifyPasswordArgon2id(password, passwordHash) {
		return nil, fmt.Errorf("invalid credentials")
	}
	_, _ = execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE admins SET last_login=? WHERE id=?`, time.Now(), admin.ID)
	return &admin, nil
}

// IssuePartialSession stores only the SHA-256 digest of a single-use 2FA
// continuation and returns its plaintext once to the caller.
func (s *AuthService) IssuePartialSession(ctx context.Context, userType string, userID int64) (string, error) {
	return s.IssuePartialSessionWithAuthMethod(ctx, userType, userID, "password")
}

// IssuePartialSessionWithAuthMethod records login provenance while a user
// completes the required second factor.
func (s *AuthService) IssuePartialSessionWithAuthMethod(ctx context.Context, userType string, userID int64, authMethod string) (string, error) {
	if userType != "admin" && userType != "user" {
		return "", fmt.Errorf("invalid account type")
	}
	if authMethod != "password" && authMethod != "server_token" {
		return "", fmt.Errorf("invalid authentication method")
	}
	token, err := generateSessionID()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Unix()
	_, err = execContextWithTimeout(ctx, s.store.UsersDB, `INSERT INTO partial_sessions(id,user_type,user_id,auth_method,created_at,expires_at) VALUES(?,?,?,?,?,?)`, hash, userType, userID, authMethod, now, now+300)
	if err != nil {
		return "", fmt.Errorf("create partial session: %w", err)
	}
	return token, nil
}

// PartialSessionAuthMethod returns the verified login method for a pending
// second-factor flow without consuming the flow token.
func (s *AuthService) PartialSessionAuthMethod(ctx context.Context, token string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var method string
	var expires int64
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT auth_method,expires_at FROM partial_sessions WHERE id=?`, hash).Scan(&method, &expires)
	if err != nil || expires <= time.Now().UTC().Unix() || (method != "password" && method != "server_token") {
		return "", fmt.Errorf("invalid or expired partial session")
	}
	return method, nil
}

// ConsumePartialSession validates and atomically consumes a five-minute
// single-use 2FA continuation.
func (s *AuthService) ConsumePartialSession(ctx context.Context, token string) (string, int64, error) {
	userType, userID, _, err := s.LookupPartialSession(ctx, token)
	if err != nil {
		return "", 0, err
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM partial_sessions WHERE id=? AND expires_at>?`, hash, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return fmt.Errorf("invalid or expired partial session")
		}
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return userType, userID, nil
}

// LookupPartialSession validates a continuation without consuming it, allowing
// the caller to verify the second factor before the one-use delete.
func (s *AuthService) LookupPartialSession(ctx context.Context, token string) (string, int64, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var userType string
	var userID, expires int64
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT user_type,user_id,expires_at FROM partial_sessions WHERE id=?`, hash).Scan(&userType, &userID, &expires)
	if err != nil || expires <= time.Now().UTC().Unix() || (userType != "admin" && userType != "user") {
		return "", 0, time.Time{}, fmt.Errorf("invalid or expired partial session")
	}
	return userType, userID, time.Unix(expires, 0).UTC(), nil
}

// GetAdminByID loads an administrator after a partial-session resolves its type.
func (s *AuthService) GetAdminByID(ctx context.Context, id int64) (*Admin, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var admin Admin
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id,username,email,is_primary,COALESCE(disabled,0),CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END,created_at,last_login FROM admins WHERE id=?`, id).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.IsPrimary, &admin.Disabled, &admin.TOTPEnabled, &admin.CreatedAt, &admin.LastLogin)
	if err != nil {
		return nil, err
	}
	return &admin, nil
}

func (s *AuthService) GetAdminByUsername(ctx context.Context, username string) (*Admin, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var admin Admin
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id,username,email,is_primary,COALESCE(disabled,0),CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END,created_at,last_login FROM admins WHERE lower(username)=lower(?)`, strings.TrimSpace(username)).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.IsPrimary, &admin.Disabled, &admin.TOTPEnabled, &admin.CreatedAt, &admin.LastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAdminNotFound
	}
	if err != nil {
		return nil, err
	}
	return &admin, nil
}

func (s *AuthService) SetAdminDisabled(ctx context.Context, username string, disabled bool) (*Admin, bool, int, error) {
	admin, err := s.GetAdminByUsername(ctx, username)
	if err != nil {
		return nil, false, 0, err
	}
	changed := admin.Disabled != disabled
	if disabled {
		var enabled int
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM admins WHERE COALESCE(disabled,0)=0 AND id<>?`, admin.ID).Scan(&enabled)
		cancelQuery()
		if err != nil {
			return nil, false, 0, err
		}
		if enabled == 0 {
			return nil, false, 0, ErrLastEnabledAdmin
		}
	}
	if !changed {
		return admin, false, 0, nil
	}
	if _, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE admins SET disabled=? WHERE id=?`, disabled, admin.ID); err != nil {
		return nil, false, 0, err
	}
	revoked := 0
	if disabled {
		if err := s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
			events, err := tokenDeleteEvents(ctx, s.store, tx, `owner_type='admin' AND owner_id=?`, admin.ID)
			if err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=?`, admin.ID); err != nil {
				return nil, err
			}
			return events, nil
		}); err != nil {
			return nil, false, 0, err
		}
		result, err := execContextWithTimeout(ctx, s.store.ServerDB, `DELETE FROM admin_sessions WHERE admin_id=?`, admin.ID)
		if err != nil {
			return nil, false, 0, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return nil, false, 0, err
		}
		revoked = int(count)
	}
	admin.Disabled = disabled
	return admin, true, revoked, nil
}

func (s *AuthService) DeleteAdmin(ctx context.Context, username string) (*Admin, error) {
	admin, err := s.GetAdminByUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	if admin.IsPrimary {
		return nil, ErrPrimaryAdminProtected
	}
	if err := s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_security_pubkeys WHERE admin_id=?`, admin.ID); err != nil {
			return nil, fmt.Errorf("delete administrator public keys: %w", err)
		}
		events, err := tokenDeleteEvents(ctx, s.store, tx, `owner_type='admin' AND owner_id=?`, admin.ID)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=?`, admin.ID); err != nil {
			return nil, err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admins WHERE id=? AND is_primary=0`, admin.ID)
		if err != nil {
			return nil, err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if rows != 1 {
			return nil, ErrPrimaryAdminProtected
		}
		return events, nil
	}); err != nil {
		return nil, err
	}
	if _, err := execContextWithTimeout(ctx, s.store.ServerDB, `DELETE FROM admin_sessions WHERE admin_id=?`, admin.ID); err != nil {
		return nil, err
	}
	return admin, nil
}

// AdminCount returns only the number of server administrators, never their identities.
func (s *AuthService) AdminCount(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int64
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count server administrators: %w", err)
	}
	return count, nil
}

// HasPasskeyCredentials reports whether a login account has an active passkey.
func (s *AuthService) HasPasskeyCredentials(ctx context.Context, userType string, id int64) (bool, error) {
	if (userType != "admin" && userType != "user") || id <= 0 {
		return false, fmt.Errorf("invalid account type")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'`, userType, id).Scan(&count)
	return count > 0, err
}

// CreateSession creates a new admin session in server.db (admin_sessions table).
func (s *AuthService) CreateSession(ctx context.Context, adminID int64, _ bool) (string, error) {
	return s.CreateSessionWithMetadata(ctx, adminID, "", "")
}

// CreateSessionWithMetadata stores the remote address and client string needed
// to review the administrator's active sessions.
func (s *AuthService) CreateSessionWithMetadata(ctx context.Context, adminID int64, ipAddress, userAgent string) (string, error) {
	return s.CreateSessionWithAuthMethod(ctx, adminID, ipAddress, userAgent, "password")
}

// CreateSessionWithAuthMethod records which built-in credential established
// an administrator session so sensitive operations can reauthenticate it.
func (s *AuthService) CreateSessionWithAuthMethod(ctx context.Context, adminID int64, ipAddress, userAgent, authMethod string) (string, error) {
	if authMethod != "password" && authMethod != "server_token" && authMethod != "passkey" {
		return "", fmt.Errorf("invalid administrator session authentication method")
	}
	var disabled bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COALESCE(disabled,0) FROM admins WHERE id=?`, adminID).Scan(&disabled)
	cancelQuery()
	if err != nil {
		return "", err
	}
	if disabled {
		return "", ErrInvalidWebSession
	}
	sessionID, err := generateSessionID()
	if err != nil {
		return "", fmt.Errorf("failed to generate session ID: %w", err)
	}
	sessionToken, err := generateSessionID()
	if err != nil {
		return "", fmt.Errorf("failed to generate session token: %w", err)
	}

	expiresAt := time.Now().Add(s.sessionPolicy.AdminMaxAge).Unix()

	_, err = s.PasswordChangeRequired(ctx, "admin", adminID)
	if err != nil {
		return "", fmt.Errorf("check admin password lifecycle: %w", err)
	}
	_, err = execContextWithTimeout(ctx, s.store.ServerDB,
		`INSERT INTO admin_sessions (id, token_hash, admin_id, ip_address, user_agent, expires_at, auth_method) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sessionID, hashToken(sessionToken), adminID, ipAddress, userAgent, expiresAt, authMethod,
	)
	if err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}

	return sessionToken, nil
}

// AdminSessionAuthMethod returns the authentication method for a live admin
// session. Unknown or expired sessions fail closed.
func (s *AuthService) AdminSessionAuthMethod(ctx context.Context, sessionID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sessionID, err := s.sessionIDFromCookie(ctx, "admin", sessionID)
	if err != nil {
		return "", err
	}
	var method string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.ServerDB.QueryRowContext(queryCtx, `SELECT auth_method FROM admin_sessions WHERE id=? AND expires_at>?`, sessionID, time.Now().Unix()).Scan(&method)
	cancelQuery()
	if err != nil {
		if err == sql.ErrNoRows {
			return "", ErrInvalidWebSession
		}
		return "", err
	}
	if method != "password" && method != "server_token" && method != "passkey" {
		return "", ErrInvalidWebSession
	}
	return method, nil
}

// RevokeAdminSessionsByAuthMethod invalidates all sessions established with a
// credential that has just been rotated.
func (s *AuthService) RevokeAdminSessionsByAuthMethod(ctx context.Context, authMethod string) (int64, error) {
	if authMethod != "password" && authMethod != "server_token" {
		return 0, fmt.Errorf("invalid administrator session authentication method")
	}
	result, err := execContextWithTimeout(ctx, s.store.ServerDB, `DELETE FROM admin_sessions WHERE auth_method=?`, authMethod)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ValidateSession validates an admin session from server.db and returns the admin
// from users.db. SQLite does not support cross-file JOINs, so two queries are used.
func (s *AuthService) ValidateSession(ctx context.Context, sessionID string) (*Admin, error) {
	return s.validateSession(ctx, sessionID, !routecontract.IsHeadRequest(ctx))
}

// ValidateSessionReadOnly validates an administrator session without updating
// its activity or cleaning up expired or disabled session records.
func (s *AuthService) ValidateSessionReadOnly(ctx context.Context, sessionID string) (*Admin, error) {
	return s.validateSession(ctx, sessionID, false)
}

func (s *AuthService) validateSession(ctx context.Context, sessionID string, updateActivity bool) (*Admin, error) {
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, "admin", sessionID)
	if err != nil {
		return nil, err
	}
	// Step 1: check both the absolute expiry and inactivity limit in server.db.
	var adminID, expiresAt, lastActive int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.ServerDB.QueryRowContext(queryCtx,
		`SELECT admin_id, expires_at, last_active FROM admin_sessions WHERE id = ?`,
		sessionID,
	).Scan(&adminID, &expiresAt, &lastActive)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, ErrInvalidWebSession
	}
	if err != nil {
		return nil, fmt.Errorf("failed to validate session: %w", err)
	}
	now := time.Now().Unix()
	if expiresAt <= now || now-lastActive >= int64(s.sessionPolicy.AdminIdleTimeout.Seconds()) {
		if updateActivity {
			if admin, err := s.GetAdminByID(ctx, adminID); err == nil && s.auditService != nil {
				details := "admin_username=" + admin.Username + ";session_id=" + sessionID
				if err := s.auditService.RecordEvent(ctx, &adminID, "admin", "admin.session_expired", "admin:"+admin.Username, details, "", ""); err != nil {
					return nil, fmt.Errorf("record expired administrator session: %w", err)
				}
			}
			if _, err := execContextWithTimeout(ctx, s.store.ServerDB, `DELETE FROM admin_sessions WHERE id=?`, sessionID); err != nil {
				return nil, fmt.Errorf("remove expired administrator session: %w", err)
			}
		}
		return nil, ErrInvalidWebSession
	}
	if updateActivity && s.sessionPolicy.ExtendOnActivity {
		if _, err := execContextWithTimeout(ctx, s.store.ServerDB,
			`UPDATE admin_sessions SET last_active = ? WHERE id = ? AND expires_at > ?`, now, sessionID, now); err != nil {
			return nil, fmt.Errorf("failed to update session activity: %w", err)
		}
	}

	// Step 2: fetch admin from users.db
	var admin Admin
	queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT id, username, email, is_primary, COALESCE(disabled,0), CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login
		 FROM admins WHERE id = ?`,
		adminID,
	).Scan(&admin.ID, &admin.Username, &admin.Email,
		&admin.IsPrimary, &admin.Disabled, &admin.TOTPEnabled, &admin.CreatedAt, &admin.LastLogin)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, ErrInvalidWebSession
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load admin: %w", err)
	}
	if admin.Disabled {
		if updateActivity {
			_ = s.DeleteSession(ctx, sessionID)
		}
		return nil, ErrInvalidWebSession
	}

	return &admin, nil
}

// RateLimitSessionIdentity returns an active session's account bucket without
// extending its idle timeout or changing any session state.
func (s *AuthService) RateLimitSessionIdentity(ctx context.Context, accountType, cookieValue string) (string, bool) {
	if s == nil || s.store == nil || cookieValue == "" {
		return "", false
	}
	sessionID, err := s.VerifySessionCookie(ctx, accountType, cookieValue)
	if err != nil {
		return "", false
	}
	now := time.Now().Unix()
	switch accountType {
	case "admin":
		var adminID, expiresAt, lastActive int64
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.ServerDB.QueryRowContext(queryCtx,
			`SELECT admin_id, expires_at, last_active FROM admin_sessions WHERE id = ?`, sessionID,
		).Scan(&adminID, &expiresAt, &lastActive)
		cancelQuery()
		if err != nil || expiresAt <= now || now-lastActive >= int64(s.sessionPolicy.AdminIdleTimeout.Seconds()) {
			return "", false
		}
		var disabled bool
		queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
		err = s.store.UsersDB.QueryRowContext(queryCtx,
			`SELECT COALESCE(disabled, 0) FROM admins WHERE id = ?`, adminID,
		).Scan(&disabled)
		cancelQuery()
		if err != nil || disabled {
			return "", false
		}
		return fmt.Sprintf("account:admin:%d", adminID), true
	case "user":
		var userID int64
		var suspended bool
		idleCutoff := now - int64(s.sessionPolicy.UserIdleTimeout.Seconds())
		queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx,
			`SELECT u.id, COALESCE(u.suspended, 0)
			 FROM user_sessions s
			 JOIN users u ON s.user_id = u.id
			 WHERE s.id = ? AND s.expires_at > ? AND s.last_active > ?`,
			sessionID, now, idleCutoff,
		).Scan(&userID, &suspended)
		cancelQuery()
		if err != nil || suspended {
			return "", false
		}
		return fmt.Sprintf("account:user:%d", userID), true
	default:
		return "", false
	}
}

// RefreshedSession is the rotated cookie identifier and its effective and
// absolute expiration times.
type RefreshedSession struct {
	ID                string
	Token             string
	UserType          string
	UserID            int64
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
}

// RefreshWebSession atomically rotates a valid web session ID and refreshes
// its idle expiry without changing its absolute expiry.
func (s *AuthService) RefreshWebSession(ctx context.Context, userType, sessionID string) (*RefreshedSession, error) {
	return s.rotateWebSession(ctx, userType, sessionID)
}

// CompletePasswordChangeSession rotates a restricted session and removes its
// forced-change restriction after the account password has been updated.
func (s *AuthService) CompletePasswordChangeSession(ctx context.Context, userType, sessionID string) (*RefreshedSession, error) {
	return s.rotateWebSession(ctx, userType, sessionID)
}

func (s *AuthService) rotateWebSession(ctx context.Context, userType, sessionID string) (*RefreshedSession, error) {
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, userType, sessionID)
	if err != nil {
		return nil, err
	}
	if sessionID == "" || (userType != "admin" && userType != "user") {
		return nil, ErrInvalidWebSession
	}
	newID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("generate refreshed session ID: %w", err)
	}
	newToken, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("generate refreshed session token: %w", err)
	}
	idleTimeout := s.sessionPolicy.UserIdleTimeout
	role := store.UsersRole
	if userType == "admin" {
		idleTimeout = s.sessionPolicy.AdminIdleTimeout
		role = store.ServerRole
	}
	result := &RefreshedSession{ID: newID, Token: newToken, UserType: userType}
	err = s.store.Write(ctx, role, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		idleCutoff := now - int64(idleTimeout.Seconds())
		var userID, absoluteExpiry, lastActive int64
		if userType == "admin" {
			err := tx.QueryRowContext(ctx,
				`SELECT admin_id, expires_at, last_active FROM admin_sessions WHERE id = ? AND expires_at > ? AND last_active > ?`,
				sessionID, now, idleCutoff).Scan(&userID, &absoluteExpiry, &lastActive)
			if err != nil {
				if err == sql.ErrNoRows {
					return ErrInvalidWebSession
				}
				return err
			}
		} else {
			var suspended bool
			err := tx.QueryRowContext(ctx,
				`SELECT s.user_id, s.expires_at, s.last_active, COALESCE(u.suspended, 0)
				 FROM user_sessions s JOIN users u ON u.id = s.user_id
				 WHERE s.id = ? AND s.expires_at > ? AND s.last_active > ?`,
				sessionID, now, idleCutoff).Scan(&userID, &absoluteExpiry, &lastActive, &suspended)
			if err != nil {
				if err == sql.ErrNoRows {
					return ErrInvalidWebSession
				}
				return err
			}
			if suspended {
				return ErrInvalidWebSession
			}
		}
		var update sql.Result
		if userType == "admin" {
			update, err = tx.ExecContext(ctx, `UPDATE admin_sessions SET id = ?, token_hash = ?, last_active = ? WHERE id = ? AND expires_at > ? AND last_active = ?`, newID, hashToken(newToken), now, sessionID, now, lastActive)
		} else {
			update, err = tx.ExecContext(ctx, `UPDATE user_sessions SET id = ?, token_hash = ?, last_active = ? WHERE id = ? AND expires_at > ? AND last_active = ?`, newID, hashToken(newToken), now, sessionID, now, lastActive)
		}
		if err != nil {
			return err
		}
		updated, err := update.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrInvalidWebSession
		}
		absolute := time.Unix(absoluteExpiry, 0).UTC()
		idleExpiry := time.Unix(now, 0).UTC().Add(idleTimeout)
		if absolute.Before(idleExpiry) {
			idleExpiry = absolute
		}
		result.UserID = userID
		result.AbsoluteExpiresAt = absolute
		result.ExpiresAt = idleExpiry
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// DeleteSession deletes an admin session from server.db (logout).
func (s *AuthService) DeleteSession(ctx context.Context, sessionID string) error {
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, "admin", sessionID)
	if err != nil {
		return err
	}
	_, err = execContextWithTimeout(ctx, s.store.ServerDB,
		`DELETE FROM admin_sessions WHERE id = ?`, sessionID)
	return err
}

// SetSAMLSessionIdentity binds a browser session to the verified SAML identity
// used to create it so IdP-initiated logout can revoke only matching sessions.
func (s *AuthService) SetSAMLSessionIdentity(ctx context.Context, userType, sessionID, source, nameID, sessionIndex string) error {
	if s == nil || s.store == nil || sessionID == "" || !strings.HasPrefix(source, "saml:") || nameID == "" {
		return ErrInvalidWebSession
	}
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, userType, sessionID)
	if err != nil {
		return err
	}
	var db store.DatabaseAccess
	var table string
	switch userType {
	case "admin":
		db, table = s.store.ServerDB, "admin_sessions"
	case "user":
		db, table = s.store.UsersDB, "user_sessions"
	default:
		return fmt.Errorf("unsupported session account type %q", userType)
	}
	result, err := execContextWithTimeout(ctx, db, `UPDATE `+table+` SET source=?,auth_source=?,saml_name_id=?,saml_session_index=? WHERE id=?`, source, source, nameID, sessionIndex, sessionID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrInvalidWebSession
	}
	return nil
}

// SetOIDCSessionIdentity records the verified provider and IdP claims on a
// newly created browser session. API bearer tokens do not use session rows.
func (s *AuthService) SetOIDCSessionIdentity(ctx context.Context, userType, sessionID, provider, sid, sub string) error {
	if s == nil || s.store == nil || sessionID == "" || provider == "" || sub == "" {
		return ErrInvalidWebSession
	}
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, userType, sessionID)
	if err != nil {
		return err
	}
	var db store.DatabaseAccess
	var table string
	switch userType {
	case "admin":
		db, table = s.store.ServerDB, "admin_sessions"
	case "user":
		db, table = s.store.UsersDB, "user_sessions"
	default:
		return fmt.Errorf("unsupported session account type %q", userType)
	}
	source := "oidc:" + provider
	result, err := execContextWithTimeout(ctx, db, `UPDATE `+table+` SET source=?,idp_sid=?,idp_sub=? WHERE id=?`, source, nullableSessionClaim(sid), sub, sessionID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrInvalidWebSession
	}
	return nil
}

// OIDCLogoutSession returns the provider and account identity bound to a
// verified browser session before that session is removed.
func (s *AuthService) OIDCLogoutSession(ctx context.Context, userType, cookieValue string) (string, int64, error) {
	if s == nil || s.store == nil {
		return "", 0, ErrInvalidWebSession
	}
	sessionID, err := s.sessionIDFromCookie(ctx, userType, cookieValue)
	if err != nil {
		return "", 0, err
	}
	var db store.DatabaseAccess
	var table, owner string
	switch userType {
	case "admin":
		db, table, owner = s.store.ServerDB, "admin_sessions", "admin_id"
	case "user":
		db, table, owner = s.store.UsersDB, "user_sessions", "user_id"
	default:
		return "", 0, ErrInvalidWebSession
	}
	var source string
	var accountID int64
	query := `SELECT source,` + owner + ` FROM ` + table + ` WHERE id=? AND expires_at>?`
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = db.QueryRowContext(queryCtx, query, sessionID, time.Now().Unix()).Scan(&source, &accountID)
	cancelQuery()
	if err != nil {
		return "", 0, err
	}
	if !strings.HasPrefix(source, "oidc:") {
		return "", 0, ErrInvalidWebSession
	}
	return strings.TrimPrefix(source, "oidc:"), accountID, nil
}

func nullableSessionClaim(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// ConsumeOIDCBackchannelJTI stores each provider-scoped logout token ID once
// for the protocol's ten-minute replay window.
func (s *AuthService) ConsumeOIDCBackchannelJTI(ctx context.Context, provider, jti string) (bool, error) {
	if s == nil || s.store == nil || s.store.Cache == nil || provider == "" || jti == "" {
		return false, errors.New("OIDC logout replay cache is unavailable")
	}
	digest := sha256.Sum256([]byte(jti))
	key := "oidc:bcl:" + provider + ":" + hex.EncodeToString(digest[:])
	return s.store.Cache.SetNX(ctx, key, "1", 10*time.Minute).Result()
}

// RevokeOIDCIdentitySessions removes browser sessions matching the verified
// provider and either the IdP session ID or, when absent, the subject.
func (s *AuthService) RevokeOIDCIdentitySessions(ctx context.Context, provider, sid, sub string) (int64, error) {
	if s == nil || s.store == nil || provider == "" || (sid == "" && sub == "") {
		return 0, ErrInvalidWebSession
	}
	identityColumn, identityValue := "idp_sub", sub
	if sid != "" {
		identityColumn, identityValue = "idp_sid", sid
	}
	var total int64
	for _, target := range []struct {
		db    store.DatabaseAccess
		table string
	}{{s.store.ServerDB, "admin_sessions"}, {s.store.UsersDB, "user_sessions"}} {
		result, err := execContextWithTimeout(ctx, target.db, `DELETE FROM `+target.table+` WHERE source=? AND `+identityColumn+`=?`, "oidc:"+provider, identityValue)
		if err != nil {
			return total, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return total, err
		}
		total += count
	}
	return total, nil
}

// SetOIDCPartialSessionIdentity carries verified IdP identifiers across the
// browser's required MFA step without storing the plaintext continuation.
func (s *AuthService) SetOIDCPartialSessionIdentity(ctx context.Context, token, provider, sid, sub string) error {
	if s == nil || s.store == nil || token == "" || provider == "" || sub == "" {
		return errors.New("invalid OIDC partial session identity")
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE partial_sessions SET source=?,idp_sid=?,idp_sub=? WHERE id=? AND expires_at>?`, "oidc:"+provider, nullableSessionClaim(sid), sub, hash, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("invalid or expired partial session")
	}
	return nil
}

// OIDCPartialSessionIdentity returns verified IdP claims for a live MFA flow.
func (s *AuthService) OIDCPartialSessionIdentity(ctx context.Context, token string) (string, string, string, error) {
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var source string
	var sid, sub sql.NullString
	var expires int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT source,idp_sid,idp_sub,expires_at FROM partial_sessions WHERE id=?`, hash).Scan(&source, &sid, &sub, &expires)
	cancelQuery()
	if err != nil || expires <= time.Now().UTC().Unix() {
		return "", "", "", errors.New("invalid or expired OIDC partial session")
	}
	if source == "local" {
		return "", "", "", nil
	}
	if !strings.HasPrefix(source, "oidc:") || !sub.Valid {
		return "", "", "", errors.New("invalid OIDC partial session identity")
	}
	return strings.TrimPrefix(source, "oidc:"), sid.String, sub.String, nil
}

// RevokeSAMLIdentitySessions terminates active local sessions matching the
// provider, NameID, and optional IdP SessionIndex from a verified LogoutRequest.
func (s *AuthService) RevokeSAMLIdentitySessions(ctx context.Context, source, nameID, sessionIndex string) error {
	if s == nil || s.store == nil || !strings.HasPrefix(source, "saml:") || nameID == "" {
		return ErrInvalidWebSession
	}
	for _, target := range []struct {
		db    store.DatabaseAccess
		table string
	}{
		{s.store.ServerDB, "admin_sessions"},
		{s.store.UsersDB, "user_sessions"},
	} {
		query := `DELETE FROM ` + target.table + ` WHERE auth_source=? AND saml_name_id=?`
		args := []any{source, nameID}
		if sessionIndex != "" {
			query += ` AND saml_session_index=?`
			args = append(args, sessionIndex)
		}
		if _, err := execContextWithTimeout(ctx, target.db, query, args...); err != nil {
			return err
		}
	}
	return nil
}

// SAMLSessionIdentity returns the IdP identity linkage stored on one browser session.
func (s *AuthService) SAMLSessionIdentity(ctx context.Context, userType, sessionID string) (string, string, string, error) {
	var db store.DatabaseAccess
	var table string
	switch userType {
	case "admin":
		db, table = s.store.ServerDB, "admin_sessions"
	case "user":
		db, table = s.store.UsersDB, "user_sessions"
	default:
		return "", "", "", fmt.Errorf("unsupported session account type %q", userType)
	}
	rawID, err := s.sessionIDFromCookie(ctx, userType, sessionID)
	if err != nil {
		return "", "", "", err
	}
	var source, nameID, sessionIndex string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = db.QueryRowContext(queryCtx, `SELECT auth_source,saml_name_id,saml_session_index FROM `+table+` WHERE id=?`, rawID).Scan(&source, &nameID, &sessionIndex)
	cancelQuery()
	return source, nameID, sessionIndex, err
}

// NeedsSetup checks if the application needs first-run setup
// Returns true if no admin accounts exist
func (s *AuthService) NeedsSetup(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	err := s.store.UsersDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM admins").Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check admin count: %w", err)
	}
	return count == 0, nil
}

// generateSessionID generates a cryptographically secure session ID
func generateSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// RegisterUser creates a new regular user account
func (s *AuthService) RegisterUser(ctx context.Context, username, email, password string) (*User, error) {
	// Normalize username and email (case-insensitive per PART 23)
	username = validate.NormalizeNameCandidate(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if err := s.validateUsername(username, false); err != nil {
		return nil, fmt.Errorf("unable to complete registration")
	}

	// Enforce the shared username/org-slug namespace (AI.md "Global
	// uniqueness"): the username must not already exist as a username OR an org
	// slug. A generic error is returned to avoid account enumeration.
	if err := CheckNameAvailable(ctx, s.store, username); err != nil {
		if errors.Is(err, ErrNameTaken) || errors.Is(err, ErrNameReserved) {
			return nil, fmt.Errorf("unable to complete registration")
		}
		return nil, err
	}

	// Check if email already exists
	var count int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, "SELECT COUNT(*) FROM users WHERE email = ?", email).Scan(&count)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("failed to check email: %w", err)
	}
	if count > 0 {
		return nil, fmt.Errorf("unable to complete registration")
	}

	// Hash password with Argon2id (per spec - NOT bcrypt)
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Insert user
	query := `INSERT INTO users (username, email, password_hash, password_changed_at, email_verified, role_id, created_at)
	          VALUES (?, ?, ?, ?, 0, ?, ?)`

	now := time.Now().UTC()
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, query, username, email, passwordHash, now.Unix(), s.defaultUserRoleID, now)
	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	userID, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to get user ID: %w", err)
	}

	// Return created user
	user := &User{
		ID:            userID,
		Username:      username,
		Email:         email,
		EmailVerified: false,
		Visibility:    "public",
		AvatarType:    "gravatar",
		OrgVisibility: true,
		ShowActivity:  true,
		ShowOrgs:      true,
		Searchable:    true,
		TOTPEnabled:   false,
		CreatedAt:     time.Now(),
	}

	return user, nil
}

// AuthenticateUser authenticates a regular user by username/email and password
func (s *AuthService) AuthenticateUser(ctx context.Context, identifier, password string) (*User, error) {
	// Normalize identifier (case-insensitive)
	identifier = strings.ToLower(strings.TrimSpace(identifier))

	// Try username or email
	query := `SELECT id, username, email, email_verified, display_name, bio, timezone, avatar_type, avatar_url, visibility, org_visibility, show_email, show_activity, show_orgs, searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login, password_hash, COALESCE(suspended, 0), account_status
	          FROM users WHERE (username = ? OR email = ?)`

	var user User
	var passwordHash string
	var suspended bool
	var accountStatus string

	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, identifier, identifier).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin, &passwordHash, &suspended, &accountStatus,
	)
	cancelQuery()

	if err == sql.ErrNoRows {
		// Run Argon2id against a dummy hash so timing is identical to
		// the wrong-password path and leaks no account-existence signal.
		const dummyHash = "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g"
		verifyPasswordArgon2id(password, dummyHash)
		return nil, fmt.Errorf("invalid credentials")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}

	if !verifyPasswordArgon2id(password, passwordHash) || suspended || accountStatus != "active" {
		return nil, fmt.Errorf("invalid credentials")
	}

	// Update last login
	updateQuery := `UPDATE users SET last_login = ? WHERE id = ?`
	// Best-effort update — don't fail auth if last_login update fails
	_, _ = execContextWithTimeout(ctx, s.store.UsersDB, updateQuery, time.Now(), user.ID)

	return &user, nil
}

// CreateUserSession creates a new regular user session in users.db (user_sessions table).
func (s *AuthService) CreateUserSession(ctx context.Context, userID int64, _ bool) (string, error) {
	sessionID, _, err := s.CreateUserSessionWithMetadata(ctx, userID, false, "", "")
	return sessionID, err
}

// CreateUserSessionWithMetadata stores the request metadata required for
// session review and reports whether the account has not used this IP or
// browser before.
func (s *AuthService) CreateUserSessionWithMetadata(ctx context.Context, userID int64, _ bool, ipAddress, userAgent string) (string, bool, error) {
	sessionID, err := generateSessionID()
	if err != nil {
		return "", false, fmt.Errorf("failed to generate session ID: %w", err)
	}
	sessionToken, err := generateSessionID()
	if err != nil {
		return "", false, fmt.Errorf("failed to generate session token: %w", err)
	}
	var priorSessions, knownIP, knownAgent int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN ip_address=? AND ip_address<>'' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN user_agent=? AND user_agent<>'' THEN 1 ELSE 0 END),0)
		FROM user_sessions WHERE user_id=?`, ipAddress, userAgent, userID).Scan(&priorSessions, &knownIP, &knownAgent)
	cancelQuery()
	if err != nil {
		return "", false, fmt.Errorf("failed to inspect previous sessions: %w", err)
	}
	newLogin := priorSessions > 0 && ((ipAddress != "" && knownIP == 0) || (userAgent != "" && knownAgent == 0))

	expiresAt := time.Now().Add(s.sessionPolicy.UserMaxAge).Unix()

	_, err = s.PasswordChangeRequired(ctx, "user", userID)
	if err != nil {
		return "", false, fmt.Errorf("check user password lifecycle: %w", err)
	}
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_sessions (id, token_hash, user_id, ip_address, user_agent, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			sessionID, hashToken(sessionToken), userID, ipAddress, userAgent, expiresAt,
		); err != nil {
			return fmt.Errorf("insert user session: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login=? WHERE id=?`, time.Now().UTC(), userID); err != nil {
			return fmt.Errorf("update user last login: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_failures WHERE user_type='user' AND user_id=?`, userID); err != nil {
			return fmt.Errorf("reset user authentication failures: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_lockouts WHERE user_type='user' AND user_id=?`, userID); err != nil {
			return fmt.Errorf("clear user authentication lockout: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_activity(user_id,event_type,result) VALUES(?,'login','success')`, userID); err != nil {
			return fmt.Errorf("record successful user login: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", false, fmt.Errorf("failed to create session: %w", err)
	}

	return sessionToken, newLogin, nil
}

// ValidateUserSession validates a user session from user_sessions and returns the user.
// Both tables are in users.db so a JOIN is used.
func (s *AuthService) ValidateUserSession(ctx context.Context, sessionID string) (*User, error) {
	return s.validateUserSession(ctx, sessionID, !routecontract.IsHeadRequest(ctx))
}

// ValidateUserSessionReadOnly validates a regular-user session without
// updating its activity timestamp.
func (s *AuthService) ValidateUserSessionReadOnly(ctx context.Context, sessionID string) (*User, error) {
	return s.validateUserSession(ctx, sessionID, false)
}

func (s *AuthService) validateUserSession(ctx context.Context, sessionID string, updateActivity bool) (*User, error) {
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, "user", sessionID)
	if err != nil {
		return nil, err
	}
	query := `SELECT u.id, u.username, u.email, u.email_verified, u.display_name, u.bio, u.timezone, u.avatar_type, u.avatar_url, u.visibility, u.org_visibility, u.show_email, u.show_activity, u.show_orgs, u.searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=u.id AND t.state='active') THEN 1 ELSE 0 END, u.created_at, u.last_login, COALESCE(u.suspended, 0)
	          FROM user_sessions s
	          JOIN users u ON s.user_id = u.id
	          WHERE s.id = ? AND s.expires_at > ? AND s.last_active > ?`

	var user User
	var suspended bool
	now := time.Now().Unix()
	idleCutoff := now - int64(s.sessionPolicy.UserIdleTimeout.Seconds())
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, query, sessionID, now, idleCutoff).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin, &suspended,
	)
	cancelQuery()

	if err == sql.ErrNoRows {
		return nil, ErrInvalidWebSession
	}
	if err != nil {
		return nil, fmt.Errorf("failed to validate session: %w", err)
	}
	if suspended {
		return nil, ErrInvalidWebSession
	}
	if updateActivity && s.sessionPolicy.ExtendOnActivity {
		if _, err := execContextWithTimeout(ctx, s.store.UsersDB,
			`UPDATE user_sessions SET last_active = ? WHERE id = ? AND expires_at > ? AND last_active > ?`, now, sessionID, now, idleCutoff); err != nil {
			return nil, fmt.Errorf("failed to update session activity: %w", err)
		}
	}
	if err := s.populateUserAppearance(ctx, &user); err != nil {
		return nil, fmt.Errorf("failed to load user appearance preferences: %w", err)
	}

	return &user, nil
}

// GetUserByID loads a user by ID — used to resolve the caller of a
// Bearer-authenticated API request, where BearerAuthMiddleware only
// attaches the TokenRecord (owner ID/type), not a full User.
func (s *AuthService) GetUserByID(ctx context.Context, userID int64) (*User, error) {
	query := `SELECT id, username, email, email_verified, display_name, bio, timezone, avatar_type, avatar_url, visibility, org_visibility, show_email, show_activity, show_orgs, searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login, COALESCE(suspended, 0)
	          FROM users WHERE id = ?`
	var user User
	var suspended bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, userID).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin, &suspended,
	)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	if suspended {
		return nil, fmt.Errorf("user is disabled")
	}
	if err := s.populateUserAppearance(ctx, &user); err != nil {
		return nil, fmt.Errorf("failed to load user appearance preferences: %w", err)
	}
	return &user, nil
}

// GetUserByIdentifier loads a regular user by username or email without
// verifying a password. The identifier is normalized case-insensitively, matching
// AuthenticateUser's lookup. Used by admin-side flows that must resolve an
// existing user by handle (PART 35 admin_only org creation).
func (s *AuthService) GetUserByIdentifier(ctx context.Context, identifier string) (*User, error) {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	if identifier == "" {
		return nil, fmt.Errorf("user not found")
	}
	query := `SELECT id, username, email, email_verified, display_name, bio, timezone, avatar_type, avatar_url, visibility, org_visibility, show_email, show_activity, show_orgs, searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login
	          FROM users WHERE (username = ? OR email = ?)`
	var user User
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, identifier, identifier).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin,
	)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	return &user, nil
}

// GetUserByUsername resolves only a username for public profile lookups; email
// addresses are never accepted as public resource identifiers.
func (s *AuthService) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return nil, fmt.Errorf("user not found")
	}
	query := `SELECT id, username, email, email_verified, display_name, bio, timezone, avatar_type, avatar_url, visibility, org_visibility, show_email, show_activity, show_orgs, searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login
	          FROM users WHERE lower(username)=?`
	var user User
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, username).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable,
		&user.TOTPEnabled, &user.CreatedAt, &user.LastLogin,
	)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	return &user, nil
}

// CreatePasswordResetToken creates a password reset token for a user
// Per PART 23: expires in 1 hour (actually 24 hours per PART 26 line 22750)
func (s *AuthService) CreatePasswordResetToken(ctx context.Context, email string, userType string) (string, error) {
	return s.createPasswordResetToken(ctx, email, userType, 24*time.Hour)
}

func (s *AuthService) CreateAdminPasswordResetToken(ctx context.Context, email string) (string, error) {
	return s.createPasswordResetToken(ctx, email, "user", time.Hour)
}

func (s *AuthService) createPasswordResetToken(ctx context.Context, email string, userType string, lifetime time.Duration) (string, error) {
	// Find user by email (case-insensitive per PART 23)
	email = strings.ToLower(strings.TrimSpace(email))

	var userID int64
	var query string
	if userType == "admin" {
		query = "SELECT id FROM admins WHERE email = ?"
	} else {
		query = "SELECT id FROM users WHERE email = ?"
	}

	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, email).Scan(&userID)
	cancelQuery()
	if err == sql.ErrNoRows {
		// Don't reveal if email exists per PART 23 (generic error)
		// Still return success to prevent enumeration
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to query user: %w", err)
	}

	// Generate token (32 random bytes)
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	token := base64.URLEncoding.EncodeToString(tokenBytes)

	// Hash token for storage (SHA256 per spec line 6975)
	tokenHash := hashToken(token)

	// Insert reset token with the flow-specific expiry.
	insertQuery := `INSERT INTO password_resets (token_hash, user_type, user_id, expires_at)
	                VALUES (?, ?, ?, ?)`

	expiresAt := time.Now().Add(lifetime).Unix()
	_, err = execContextWithTimeout(ctx, s.store.UsersDB, insertQuery, tokenHash, userType, userID, expiresAt)
	if err != nil {
		return "", fmt.Errorf("failed to create reset token: %w", err)
	}

	return token, nil
}

// ValidatePasswordResetToken validates a reset token and returns the user ID
func (s *AuthService) ValidatePasswordResetToken(ctx context.Context, token string) (int64, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tokenHash := hashToken(token)

	query := `SELECT user_id, user_type FROM password_resets
	          WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`

	var userID int64
	var userType string
	err := s.store.UsersDB.QueryRowContext(ctx, query, tokenHash, time.Now().Unix()).Scan(&userID, &userType)

	if err == sql.ErrNoRows {
		return 0, "", fmt.Errorf("invalid or expired reset token")
	}
	if err != nil {
		return 0, "", fmt.Errorf("failed to validate token: %w", err)
	}

	return userID, userType, nil
}

// ResetPassword resets a user's password using a valid token
// Per PART 23: invalidates all existing sessions
func (s *AuthService) ResetPassword(ctx context.Context, token, newPassword string) error {
	// Validate token
	userID, userType, err := s.ValidatePasswordResetToken(ctx, token)
	if err != nil {
		return err
	}

	// Hash new password with Argon2id (per spec - NOT bcrypt)
	passwordHash, err := hashPasswordArgon2id(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}
	if s.passwordPolicy.HistoryCount > 0 {
		used, err := s.passwordWasUsed(ctx, userType, userID, newPassword)
		if err != nil {
			return err
		}
		if used {
			return ErrPasswordRecentlyUsed
		}
	}

	// Consume the token atomically FIRST: gate on used_at IS NULL so two
	// concurrent resets cannot both spend the same token. If no row is
	// affected the token was already used (or lost the race), so abort
	// before touching the password.
	tokenHash := hashToken(token)
	markUsedQuery := `UPDATE password_resets SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`
	res, err := execContextWithTimeout(ctx, s.store.UsersDB, markUsedQuery, time.Now().Unix(), tokenHash)
	if err != nil {
		return fmt.Errorf("failed to consume reset token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("reset token already used or invalid")
	}

	if err := s.replacePassword(ctx, userType, userID, newPassword, passwordHash); err != nil {
		return err
	}
	if userType == "admin" {
		if err := s.store.RotateCSRFTokenSecret(ctx, time.Hour); err != nil {
			return fmt.Errorf("rotate CSRF token secret after admin password reset: %w", err)
		}
	}

	// Invalidate all existing sessions per PART 23 line 20534.
	// Admin sessions live in server.db; user sessions live in users.db.
	if userType == "admin" {
		_, _ = execContextWithTimeout(ctx, s.store.ServerDB,
			`DELETE FROM admin_sessions WHERE admin_id = ?`, userID)
	} else {
		_, _ = execContextWithTimeout(ctx, s.store.UsersDB,
			`DELETE FROM user_sessions WHERE user_id = ?`, userID)
	}
	if err := s.ClearAuthenticationFailures(ctx, userType, userID); err != nil {
		return fmt.Errorf("clear account lockout after password reset: %w", err)
	}

	return nil
}

// VerifyPassword verifies a user's current password
func (s *AuthService) VerifyPassword(userID int64, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `SELECT password_hash FROM users WHERE id = ?`

	var passwordHash string
	err := s.store.UsersDB.QueryRowContext(ctx, query, userID).Scan(&passwordHash)
	if err != nil {
		return fmt.Errorf("failed to get password hash: %w", err)
	}

	if !verifyPasswordArgon2id(password, passwordHash) {
		return fmt.Errorf("incorrect password")
	}

	return nil
}

// ChangePassword changes a user's password
func (s *AuthService) ChangePassword(userID int64, newPassword string) error {
	// Hash new password with Argon2id
	passwordHash, err := hashPasswordArgon2id(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	if err := s.replacePassword(context.Background(), "user", userID, newPassword, passwordHash); err != nil {
		return err
	}

	return nil
}

// UserPrivacyUpdate contains privacy controls a user may change themselves.
type UserPrivacyUpdate struct {
	Timezone      *string `json:"timezone"`
	Visibility    *string `json:"visibility"`
	OrgVisibility *bool   `json:"org_visibility"`
	ShowEmail     *bool   `json:"show_email"`
	ShowOrgs      *bool   `json:"show_orgs"`
}

// UpdateUserPrivacy stores the caller's validated profile visibility settings.
func (s *AuthService) UpdateUserPrivacy(ctx context.Context, userID int64, update UserPrivacyUpdate) (*User, error) {
	if update.Visibility == nil && update.OrgVisibility == nil && update.ShowEmail == nil && update.ShowOrgs == nil && update.Timezone == nil {
		return nil, fmt.Errorf("no privacy settings provided")
	}
	if update.Visibility != nil && *update.Visibility != "public" && *update.Visibility != "private" {
		return nil, fmt.Errorf("visibility must be public or private")
	}
	fields := make([]string, 0, 7)
	args := make([]any, 0, 8)
	if update.Timezone != nil {
		zone := strings.TrimSpace(*update.Timezone)
		if zone != "" {
			if _, err := time.LoadLocation(zone); err != nil {
				return nil, fmt.Errorf("invalid timezone")
			}
		}
		fields = append(fields, "timezone=?")
		args = append(args, zone)
	}
	if update.Visibility != nil {
		fields = append(fields, "visibility=?")
		args = append(args, *update.Visibility)
	}
	for _, setting := range []struct {
		name  string
		value *bool
	}{{"org_visibility", update.OrgVisibility}, {"show_email", update.ShowEmail}, {"show_orgs", update.ShowOrgs}} {
		if setting.value != nil {
			fields = append(fields, setting.name+"=?")
			args = append(args, *setting.value)
		}
	}
	args = append(args, userID)
	if _, err := execContextWithTimeout(ctx, s.store.UsersDB, "UPDATE users SET "+strings.Join(fields, ", ")+" WHERE id=?", args...); err != nil {
		return nil, fmt.Errorf("failed to update privacy settings: %w", err)
	}
	return s.GetUserByID(ctx, userID)
}

// ErrEmailAlreadyInUse is returned by UpdateUserProfile when the requested
// email belongs to a different account.
var ErrEmailAlreadyInUse = fmt.Errorf("email already in use")

// UpdateUserProfile applies a partial update to a user's profile for
// PATCH /api/{api_version}/users (AI.md PART 14). Only non-nil fields are
// changed. Changing the email re-flags it as unverified (spec: identity
// changes must be re-confirmed); it never persists a plaintext password.
func (s *AuthService) UpdateUserProfile(ctx context.Context, userID int64, displayName, bio, email *string) (*User, error) {
	if email != nil {
		normalized := strings.ToLower(strings.TrimSpace(*email))
		var count int
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx,
			`SELECT COUNT(*) FROM users WHERE email = ? AND id != ?`, normalized, userID).Scan(&count)
		cancelQuery()
		if err != nil {
			return nil, fmt.Errorf("failed to check email: %w", err)
		}
		if count > 0 {
			return nil, ErrEmailAlreadyInUse
		}
		if _, err := execContextWithTimeout(ctx, s.store.UsersDB,
			`UPDATE users SET email = ?, email_verified = 0 WHERE id = ?`, normalized, userID); err != nil {
			return nil, fmt.Errorf("failed to update email: %w", err)
		}
	}
	if displayName != nil {
		trimmed := strings.TrimSpace(*displayName)
		if _, err := execContextWithTimeout(ctx, s.store.UsersDB,
			`UPDATE users SET display_name = ? WHERE id = ?`, trimmed, userID); err != nil {
			return nil, fmt.Errorf("failed to update display name: %w", err)
		}
	}
	if bio != nil {
		trimmed := strings.TrimSpace(*bio)
		if _, err := execContextWithTimeout(ctx, s.store.UsersDB,
			`UPDATE users SET bio = ? WHERE id = ?`, trimmed, userID); err != nil {
			return nil, fmt.Errorf("failed to update bio: %w", err)
		}
	}

	query := `SELECT id, username, email, email_verified, display_name, bio, timezone, avatar_type, avatar_url, visibility, org_visibility, show_email, show_activity, show_orgs, searchable, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login
	          FROM users WHERE id = ?`
	var user User
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, query, userID).Scan(
		&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.Timezone, &user.AvatarType, &user.AvatarURL,
		&user.Visibility, &user.OrgVisibility, &user.ShowEmail, &user.ShowActivity, &user.ShowOrgs, &user.Searchable, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin,
	)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("failed to reload user: %w", err)
	}
	return &user, nil
}

// UpdateUserTimezone stores a validated IANA timezone preference.
func (s *AuthService) UpdateUserTimezone(ctx context.Context, userID int64, zone string) error {
	zone = strings.TrimSpace(zone)
	if zone != "" {
		if _, err := time.LoadLocation(zone); err != nil {
			return fmt.Errorf("invalid timezone")
		}
	}
	if _, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET timezone = ? WHERE id = ?`, zone, userID); err != nil {
		return fmt.Errorf("failed to update timezone: %w", err)
	}
	return nil
}

func (s *AuthService) populateUserAppearance(ctx context.Context, user *User) error {
	prefs, err := s.GetUserAppearancePreferences(ctx, user.ID)
	if err != nil {
		return err
	}
	user.Theme, user.FontSize, user.ReduceMotion = prefs.Theme, prefs.FontSize, prefs.ReduceMotion
	user.DateFormat, user.TimeFormat = prefs.DateFormat, prefs.TimeFormat
	return nil
}

// hashToken hashes a token using SHA256 for storage per PART 23
func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// Session represents an active session with metadata.
type Session struct {
	ID         string
	UserID     int64
	UserType   string
	IPAddress  string
	UserAgent  string
	Source     string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastActive time.Time
}

// SessionCreatedAt returns the immutable start time for one admin or user
// session, including a session that has already expired but is not yet purged.
func (s *AuthService) SessionCreatedAt(ctx context.Context, userType, sessionID string) (time.Time, error) {
	if s == nil || s.store == nil {
		return time.Time{}, fmt.Errorf("session store is unavailable")
	}
	var db store.DatabaseAccess
	var table string
	switch userType {
	case "admin":
		db, table = s.store.ServerDB, "admin_sessions"
	case "user":
		db, table = s.store.UsersDB, "user_sessions"
	default:
		return time.Time{}, fmt.Errorf("unsupported session account type %q", userType)
	}
	if sessionID == "" {
		return time.Time{}, ErrInvalidWebSession
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, userType, sessionID)
	if err != nil {
		return time.Time{}, err
	}
	var createdAt int64
	err = db.QueryRowContext(ctx, `SELECT created_at FROM `+table+` WHERE id=?`, sessionID).Scan(&createdAt)
	if err == sql.ErrNoRows {
		return time.Time{}, ErrInvalidWebSession
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read %s session creation time: %w", userType, err)
	}
	if createdAt <= 0 {
		return time.Time{}, fmt.Errorf("%s session has an invalid creation time", userType)
	}
	return time.Unix(createdAt, 0).UTC(), nil
}

// GetUserSessions retrieves all active sessions for a user.
// Admin sessions are read from server.db; user sessions from users.db.
func (s *AuthService) GetUserSessions(ctx context.Context, userID int64, userType string) ([]Session, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	now := time.Now().Unix()

	var rows *sql.Rows
	var err error

	if userType == "admin" {
		rows, err = s.store.ServerDB.QueryContext(ctx,
			`SELECT id, admin_id, ip_address, COALESCE(user_agent,''), expires_at, created_at, last_active
			 FROM admin_sessions
			 WHERE admin_id = ? AND expires_at > ?
			 ORDER BY created_at DESC`,
			userID, now)
	} else {
		rows, err = s.store.UsersDB.QueryContext(ctx,
			`SELECT id, user_id, ip_address, COALESCE(user_agent,''), expires_at, created_at, last_active
			 FROM user_sessions
			 WHERE user_id = ? AND expires_at > ?
			 ORDER BY created_at DESC`,
			userID, now)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var sessions []Session
	for rows.Next() {
		var sess Session
		var expiresUnix, createdUnix, lastActiveUnix int64
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.IPAddress, &sess.UserAgent, &expiresUnix, &createdUnix, &lastActiveUnix); err != nil {
			continue
		}
		sess.UserType = userType
		sess.ExpiresAt = time.Unix(expiresUnix, 0)
		sess.CreatedAt = time.Unix(createdUnix, 0)
		sess.LastActive = time.Unix(lastActiveUnix, 0)
		sessions = append(sessions, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("session row iteration failed: %w", err)
	}

	return sessions, nil
}

// GetUserSessionsPage returns one owner's active user sessions ordered by
// last activity, together with the total number of active sessions.
func (s *AuthService) GetUserSessionsPage(ctx context.Context, userID int64, page, limit int) ([]Session, int, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return nil, 0, fmt.Errorf("user session store is unavailable")
	}
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 250 {
		limit = 250
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	now := time.Now().Unix()
	var total int
	if err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`,
		userID, now).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count active user sessions: %w", err)
	}
	rows, err := s.store.UsersDB.QueryContext(ctx,
		`SELECT id, user_id, ip_address, COALESCE(user_agent,''), source, expires_at, created_at, last_active
		 FROM user_sessions
		 WHERE user_id = ? AND expires_at > ?
		 ORDER BY last_active DESC
		 LIMIT ? OFFSET ?`,
		userID, now, limit, int64(page-1)*int64(limit))
	if err != nil {
		return nil, 0, fmt.Errorf("query active user sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]Session, 0, limit)
	for rows.Next() {
		var session Session
		var expiresUnix, createdUnix, lastActiveUnix int64
		if err := rows.Scan(&session.ID, &session.UserID, &session.IPAddress, &session.UserAgent, &session.Source, &expiresUnix, &createdUnix, &lastActiveUnix); err != nil {
			return nil, 0, fmt.Errorf("scan active user session: %w", err)
		}
		session.UserType = "user"
		session.ExpiresAt = time.Unix(expiresUnix, 0).UTC()
		session.CreatedAt = time.Unix(createdUnix, 0).UTC()
		session.LastActive = time.Unix(lastActiveUnix, 0).UTC()
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate active user sessions: %w", err)
	}
	return sessions, total, nil
}

// RevokeAdminSessionForOwner removes one active session only when it belongs
// to the acting administrator and is not the session making the request.
func (s *AuthService) RevokeAdminSessionForOwner(ctx context.Context, adminID int64, sessionID, currentSessionID string) (bool, error) {
	if s == nil || s.store == nil || adminID <= 0 || strings.TrimSpace(sessionID) == "" {
		return false, ErrInvalidWebSession
	}
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, "admin", sessionID)
	if err != nil {
		return false, err
	}
	if currentSessionID != "" {
		currentSessionID, err = s.sessionIDFromCookie(ctx, "admin", currentSessionID)
		if err != nil {
			return false, err
		}
	}
	if sessionID == currentSessionID {
		return false, nil
	}
	result, err := execContextWithTimeout(ctx, s.store.ServerDB,
		`DELETE FROM admin_sessions WHERE id=? AND admin_id=? AND expires_at>?`, sessionID, adminID, time.Now().Unix())
	if err != nil {
		return false, fmt.Errorf("revoke administrator session: %w", err)
	}
	deleted, err := result.RowsAffected()
	return deleted == 1, err
}

// RevokeSession revokes a specific user session from users.db.
// For admin session revocation use DeleteSession.
func (s *AuthService) RevokeSession(ctx context.Context, sessionID string) error {
	var err error
	sessionID, err = s.sessionIDFromCookie(ctx, "user", sessionID)
	if err != nil {
		return err
	}
	_, err = execContextWithTimeout(ctx, s.store.UsersDB,
		`DELETE FROM user_sessions WHERE id = ?`, sessionID)
	return err
}

// RevokeAllUserSessions revokes all sessions for a user except the current one.
// Routes to admin_sessions (server.db) or user_sessions (users.db) based on userType.
func (s *AuthService) RevokeAllUserSessions(ctx context.Context, userID int64, userType string, exceptSessionID string) error {
	if userType != "admin" && userType != "user" {
		return fmt.Errorf("unsupported session account type %q", userType)
	}
	if exceptSessionID != "" {
		resolvedID, err := s.sessionIDFromCookie(ctx, userType, exceptSessionID)
		if err != nil {
			return err
		}
		exceptSessionID = resolvedID
	}
	if userType == "admin" {
		_, err := execContextWithTimeout(ctx, s.store.ServerDB,
			`DELETE FROM admin_sessions WHERE admin_id = ? AND id != ?`,
			userID, exceptSessionID)
		return err
	}
	_, err := execContextWithTimeout(ctx, s.store.UsersDB,
		`DELETE FROM user_sessions WHERE user_id = ? AND id != ?`,
		userID, exceptSessionID)
	return err
}
