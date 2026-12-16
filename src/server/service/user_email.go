package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/validate"
)

var (
	ErrUserEmailNotFound  = errors.New("user email account not found")
	ErrUserEmailConflict  = errors.New("email address is already in use")
	ErrUserEmailUnchanged = errors.New("email address is unchanged")
)

var ErrUserAccountEmailUnverified = errors.New("user account email is not verified")

// UserEmailSettings contains only the signed-in user's email preferences.
type UserEmailSettings struct {
	AccountEmail             string  `json:"account_email"`
	AccountVerified          bool    `json:"account_verified"`
	PendingAccountEmail      *string `json:"pending_account_email,omitempty"`
	NotificationEmail        *string `json:"notification_email,omitempty"`
	NotificationVerified     bool    `json:"notification_email_verified"`
	PendingNotificationEmail *string `json:"pending_notification_email,omitempty"`
	UseAccountEmail          bool    `json:"use_account_email"`
}

// GetUserEmailSettings returns the authenticated user's account and notification addresses.
func (s *AuthService) GetUserEmailSettings(ctx context.Context, userID int64) (*UserEmailSettings, error) {
	var settings UserEmailSettings
	var accountPending, notification, notificationPending sql.NullString
	var accountVerified, notificationVerified, useAccount int
	err := s.store.UsersDB.QueryRowContext(ctx, `
		SELECT email, email_verified, email_pending, notification_email,
		       notification_email_verified, notification_email_pending, use_account_email
		FROM users WHERE id=?`, userID).Scan(
		&settings.AccountEmail, &accountVerified, &accountPending, &notification,
		&notificationVerified, &notificationPending, &useAccount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserEmailNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load user email settings: %w", err)
	}
	settings.AccountVerified = accountVerified != 0
	settings.NotificationVerified = notificationVerified != 0
	settings.UseAccountEmail = useAccount != 0
	if accountPending.Valid {
		settings.PendingAccountEmail = &accountPending.String
	}
	if notification.Valid {
		settings.NotificationEmail = &notification.String
	}
	if notificationPending.Valid {
		settings.PendingNotificationEmail = &notificationPending.String
	}
	return &settings, nil
}

// RequestUserEmailChange stores either an immediate address update or a pending verified change.
func (s *AuthService) RequestUserEmailChange(ctx context.Context, userID int64, purpose, email string, requireVerification bool) (string, error) {
	if purpose != "account" && purpose != "notification" {
		return "", fmt.Errorf("invalid email purpose")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if err := validate.ValidateEmail(email); err != nil {
		return "", err
	}
	var token string
	var tokenHash string
	if requireVerification {
		var err error
		token, err = generateTokenRandom()
		if err != nil {
			return "", fmt.Errorf("generate user email verification token: %w", err)
		}
		tokenHash = hashAPIToken(token)
	}
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var current string
		var err error
		if purpose == "account" {
			err = tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id=?`, userID).Scan(&current)
		} else {
			err = tx.QueryRowContext(ctx, `SELECT COALESCE(notification_email,'') FROM users WHERE id=?`, userID).Scan(&current)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserEmailNotFound
		}
		if err != nil {
			return err
		}
		if strings.EqualFold(current, email) {
			return ErrUserEmailUnchanged
		}
		if purpose == "account" {
			var conflict bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id<>? AND (lower(email)=? OR lower(COALESCE(email_pending,''))=?))`, userID, email, email).Scan(&conflict); err != nil {
				return err
			}
			if conflict {
				return ErrUserEmailConflict
			}
		}
		if requireVerification {
			if _, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE user_type='user' AND user_id=? AND purpose=? AND verified_at IS NULL`, time.Now().Unix(), userID, purpose); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,expires_at) VALUES (?,'user',?,?,?,?)`, tokenHash, userID, email, purpose, time.Now().Add(48*time.Hour).Unix()); err != nil {
				return err
			}
			column := "email_pending"
			if purpose == "notification" {
				column = "notification_email_pending"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET `+column+`=? WHERE id=?`, email, userID); err != nil {
				return err
			}
			return nil
		}
		column := "email"
		verifiedColumn := "email_verified"
		pendingColumn := "email_pending"
		if purpose == "notification" {
			column = "notification_email"
			verifiedColumn = "notification_email_verified"
			pendingColumn = "notification_email_pending"
		}
		_, err = tx.ExecContext(ctx, `UPDATE users SET `+column+`=?, `+verifiedColumn+`=1, `+pendingColumn+`=NULL WHERE id=?`, email, userID)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// SetUseAccountEmail selects the account address as the notification destination.
func (s *AuthService) SetUseAccountEmail(ctx context.Context, userID int64, enabled bool) error {
	result, err := s.store.UsersDB.ExecContext(ctx, `UPDATE users SET use_account_email=? WHERE id=?`, enabled, userID)
	if err != nil {
		return fmt.Errorf("update user email preference: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("check user email preference update: %w", err)
	} else if changed == 0 {
		var exists bool
		if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=?)`, userID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrUserEmailNotFound
		}
	}
	return nil
}

// RemoveUserNotificationEmail clears the optional address and restores account-email delivery.
func (s *AuthService) RemoveUserNotificationEmail(ctx context.Context, userID int64) error {
	result, err := s.store.UsersDB.ExecContext(ctx, `UPDATE users SET notification_email=NULL, notification_email_verified=0, notification_email_pending=NULL, use_account_email=1 WHERE id=?`, userID)
	if err != nil {
		return fmt.Errorf("remove user notification email: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("check notification email removal: %w", err)
	} else if changed == 0 {
		var exists bool
		if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=?)`, userID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrUserEmailNotFound
		}
	}
	return nil
}

// ValidateUserEmailVerification checks a one-shot token without consuming it.
func (s *AuthService) ValidateUserEmailVerification(ctx context.Context, token string) error {
	var exists bool
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM email_verifications WHERE token_hash=? AND user_type='user' AND verified_at IS NULL AND expires_at>?)`, hashAPIToken(token), time.Now().Unix()).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return ErrUserEmailVerificationInvalid
	}
	return nil
}

// UserEmailRecipient resolves an active user's general-notification destination.
func (s *AuthService) UserEmailRecipient(ctx context.Context, userID int64) (string, error) {
	var account, notification sql.NullString
	var accountVerified, notificationVerified, useAccount int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT email, email_verified, notification_email, notification_email_verified, use_account_email FROM users WHERE id=?`, userID).Scan(&account, &accountVerified, &notification, &notificationVerified, &useAccount)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserEmailNotFound
	}
	if err != nil {
		return "", err
	}
	if useAccount != 0 || !notification.Valid {
		if accountVerified == 0 {
			return "", errors.New("account email is not verified")
		}
		return account.String, nil
	}
	if notificationVerified == 0 {
		return "", errors.New("notification email is not verified")
	}
	return notification.String, nil
}

// UserAccountEmailRecipient returns the verified security-critical address.
func (s *AuthService) UserAccountEmailRecipient(ctx context.Context, userID int64) (string, error) {
	var email string
	var verified int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT email,email_verified FROM users WHERE id=?`, userID).Scan(&email, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserEmailNotFound
	}
	if err != nil {
		return "", err
	}
	if verified == 0 {
		return "", ErrUserAccountEmailUnverified
	}
	return email, nil
}
