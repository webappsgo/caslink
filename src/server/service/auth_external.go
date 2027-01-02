package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/validate"
)

// ExternalAccount is a local account resolved through a configured identity provider.
type ExternalAccount struct {
	User  *User
	Admin *Admin
}

// FindExternalAccount looks up a provider identity by its stable source and subject.
func (s *AuthService) FindExternalAccount(ctx context.Context, source, externalID string) (ExternalAccount, error) {
	if strings.TrimSpace(source) == "" || strings.TrimSpace(externalID) == "" {
		return ExternalAccount{}, errors.New("external identity is incomplete")
	}
	var account ExternalAccount
	var admin Admin
	var last sql.NullTime
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id, username, email, is_primary, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login FROM admins WHERE source = ? AND external_id = ?`, source, externalID).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.IsPrimary, &admin.TOTPEnabled, &admin.CreatedAt, &last)
	cancelQuery()
	if err == nil {
		if last.Valid {
			admin.LastLogin = &last.Time
		}
		account.Admin = &admin
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ExternalAccount{}, fmt.Errorf("find external administrator: %w", err)
	}
	var user User
	queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id, username, email, email_verified, display_name, bio, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login FROM users WHERE source = ? AND external_id = ?`, source, externalID).Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.DisplayName, &user.Bio, &user.TOTPEnabled, &user.CreatedAt, &user.LastLogin)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return account, nil
	}
	if err != nil {
		return ExternalAccount{}, fmt.Errorf("find external user: %w", err)
	}
	account.User = &user
	return account, nil
}

// SyncExternalAccount refreshes mapped contact, display-name and group claims after a verified login.
func (s *AuthService) SyncExternalAccount(ctx context.Context, source, externalID, email, displayName, role string, groups []string) error {
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode external groups: %w", err)
	}
	updated := time.Now().UTC()
	roleID := s.defaultUserRoleID
	if role != "" {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id FROM server_roles WHERE name=?`, role).Scan(&roleID)
		cancelQuery()
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("resolve external user role: %w", err)
		}
	}
	_, err = execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE admins SET email = COALESCE(?, email), groups = ?, last_sync = ? WHERE source = ? AND external_id = ?`, nullableTrimmed(email), string(groupJSON), updated.Unix(), source, externalID)
	if err != nil {
		return fmt.Errorf("sync external administrator: %w", err)
	}
	if _, err = execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET email = COALESCE(?, email), display_name = COALESCE(?, display_name), role_id = ?, groups = ?, last_sync = ? WHERE source = ? AND external_id = ?`, nullableTrimmed(email), nullableTrimmed(displayName), roleID, string(groupJSON), updated.Unix(), source, externalID); err != nil {
		return fmt.Errorf("sync external user: %w", err)
	}
	return nil
}

// CreateExternalUser creates a local user linked to a verified external identity.
func (s *AuthService) CreateExternalUser(ctx context.Context, source, externalID, username, email, displayName, role string, emailVerified bool, groups []string) (*User, error) {
	username = validate.NormalizeNameCandidate(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if strings.TrimSpace(source) == "" || strings.TrimSpace(externalID) == "" || email == "" {
		return nil, errors.New("external identity requires a source, stable subject, and email")
	}
	if err := s.validateUsername(username, false); err != nil {
		return nil, err
	}
	if err := validate.ValidateEmail(email); err != nil {
		return nil, err
	}
	if err := CheckNameAvailable(ctx, s.store, username); err != nil {
		return nil, err
	}
	password, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("generate unusable local credential: %w", err)
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("hash unusable local credential: %w", err)
	}
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return nil, fmt.Errorf("encode external groups: %w", err)
	}
	now := time.Now().UTC()
	if role == "" {
		role = "user"
	}
	roleID := s.defaultUserRoleID
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id FROM server_roles WHERE name=?`, role).Scan(&roleID)
	cancelQuery()
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("resolve external user role: %w", err)
	}
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `INSERT INTO users (username, email, password_hash, email_verified, display_name, role_id, source, external_id, groups, last_sync, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, username, email, passwordHash, emailVerified, nullableTrimmed(displayName), roleID, source, externalID, string(groupJSON), now.Unix(), now)
	if err != nil {
		return nil, fmt.Errorf("create external user: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("read external user ID: %w", err)
	}
	return &User{ID: id, Username: username, Email: email, EmailVerified: emailVerified, DisplayName: optionalString(displayName), CreatedAt: now}, nil
}

// CreateExternalAdmin creates a non-primary Server Admin linked to a verified external identity.
func (s *AuthService) CreateExternalAdmin(ctx context.Context, source, externalID, username, email, password string, groups []string) (*Admin, error) {
	username = validate.NormalizeNameCandidate(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if strings.TrimSpace(source) == "" || strings.TrimSpace(externalID) == "" || password == "" || strings.TrimSpace(password) != password {
		return nil, errors.New("external identity is incomplete")
	}
	if email == "" {
		return nil, errors.New("external administrator requires an email")
	}
	if err := validate.ValidateEmail(email); err != nil {
		return nil, err
	}
	if err := s.validateUsername(username, true); err != nil {
		return nil, err
	}
	if err := validate.ValidateAdminRouteUsername(username); err != nil {
		return nil, err
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("hash external administrator password: %w", err)
	}
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return nil, fmt.Errorf("encode external groups: %w", err)
	}
	now := time.Now().UTC()
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `INSERT INTO admins (username, email, password_hash, is_primary, source, external_id, groups, last_sync, created_at) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)`, username, email, passwordHash, source, externalID, string(groupJSON), now.Unix(), now)
	if err != nil {
		return nil, fmt.Errorf("create external administrator: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("read external administrator ID: %w", err)
	}
	if s.auditService != nil {
		details := "admin_username=" + username + ";created_by=external:" + source
		_ = s.auditService.RecordEvent(ctx, nil, "system", "admin.created", "admin:"+username, details, "", "")
	}
	return &Admin{ID: id, Username: username, Email: email, CreatedAt: now}, nil
}

func nullableTrimmed(value string) any {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return value
}

func optionalString(value string) *string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return &value
}
