package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalidActivation represents every invalid, expired, or consumed
// activation token so callers can return one generic response.
var ErrInvalidActivation = errors.New("invalid activation")
var ErrPendingUserConflict = errors.New("username or email already exists")

// PendingUserActivation contains the new account ID and the one-time token
// returned only to the caller that created the account.
type PendingUserActivation struct {
	ID          int64
	Username    string
	Email       string
	MaskedEmail string
	Role        string
	Token       string
}

// CreatePendingUserActivation atomically creates a passwordless account and
// its single-use activation token.
func (s *UserAdminService) CreatePendingUserActivation(ctx context.Context, username, email, role string, expiresAt time.Time) (*PendingUserActivation, error) {
	token, err := generateTokenRandom()
	if err != nil {
		return nil, fmt.Errorf("generate user activation token: %w", err)
	}
	created := &PendingUserActivation{Username: username, Email: email, MaskedEmail: maskAdminUserEmail(email), Role: role, Token: token}
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var roleID sql.NullString
		roleErr := tx.QueryRowContext(ctx,
			`SELECT id FROM server_roles WHERE id = ? OR name = ? LIMIT 1`, role, role).Scan(&roleID)
		if roleErr != nil && !errors.Is(roleErr, sql.ErrNoRows) {
			return fmt.Errorf("load pending user's role: %w", roleErr)
		}
		if errors.Is(roleErr, sql.ErrNoRows) && role != "user" {
			return ErrRoleNotFound
		}
		var existing int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE lower(username) = lower(?) OR lower(email) = lower(?)`,
			username, email).Scan(&existing); err != nil {
			return fmt.Errorf("check pending user uniqueness: %w", err)
		}
		if existing > 0 {
			return ErrPendingUserConflict
		}
		result, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, email, password_hash, email_verified, role_id, account_status, created_at)
			 VALUES (?, ?, '', 1, ?, 'pending_activation', ?)`, username, email, roleID, time.Now().UTC())
		if err != nil {
			if isUserConflict(err) {
				return ErrPendingUserConflict
			}
			return fmt.Errorf("create pending user: %w", err)
		}
		created.ID, err = result.LastInsertId()
		if err != nil {
			return fmt.Errorf("read pending user ID: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_activations (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
			hashToken(token), created.ID, expiresAt.Unix()); err != nil {
			return fmt.Errorf("create user activation record: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func isUserConflict(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry")
}

// ValidateUserActivationToken checks a direct-user activation token without
// consuming it.
func (s *AuthService) ValidateUserActivationToken(ctx context.Context, token string) error {
	if token == "" {
		return ErrInvalidActivation
	}
	var valid int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT 1 FROM user_activations
		 WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`,
		hashToken(token), time.Now().Unix(),
	).Scan(&valid)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidActivation
	}
	if err != nil {
		return fmt.Errorf("validate user activation: %w", err)
	}
	return nil
}

// ActivateUser consumes a direct-user activation token and sets the password
// in the same transaction.
func (s *AuthService) ActivateUser(ctx context.Context, token, password string) error {
	if err := s.ValidateUserActivationToken(ctx, token); err != nil {
		return err
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return fmt.Errorf("hash activation password: %w", err)
	}
	tokenHash := hashToken(token)
	now := time.Now().UTC()
	nowUnix := now.Unix()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var userID int64
		err := tx.QueryRowContext(ctx,
			`SELECT user_id FROM user_activations
			 WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`,
			tokenHash, nowUnix,
		).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidActivation
		}
		if err != nil {
			return fmt.Errorf("load activation token: %w", err)
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ?, password_changed_at = ?, account_status = 'active'
			 WHERE id = ? AND password_hash = '' AND account_status = 'pending_activation'`, passwordHash, nowUnix, userID)
		if err != nil {
			return fmt.Errorf("set activated user password: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check activated user password: %w", err)
		}
		if changed != 1 {
			return ErrInvalidActivation
		}
		result, err = tx.ExecContext(ctx,
			`UPDATE user_activations SET used_at = ?
			 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
			nowUnix, tokenHash, nowUnix)
		if err != nil {
			return fmt.Errorf("consume activation token: %w", err)
		}
		changed, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check activation token consumption: %w", err)
		}
		if changed != 1 {
			return ErrInvalidActivation
		}
		return nil
	})
}
