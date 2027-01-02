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

// EmailVerification identifies the account and address associated with a valid link.
type EmailVerification struct {
	UserType string
	UserID   int64
	Email    string
	Purpose  string
}

// RequestAdminEmailChange stores an immediate change or issues a one-shot verification link.
func (s *AuthService) RequestAdminEmailChange(ctx context.Context, adminID int64, purpose, email string, requireVerification bool) (string, error) {
	if purpose != "account" && purpose != "notification" {
		return "", errors.New("invalid email purpose")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if err := validate.ValidateEmail(email); err != nil {
		return "", err
	}
	var token string
	if requireVerification {
		var err error
		token, err = generateTokenRandom()
		if err != nil {
			return "", fmt.Errorf("generate admin email verification token: %w", err)
		}
	}
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var current string
		column := "email"
		if purpose == "notification" {
			column = "COALESCE(notification_email,'')"
		}
		if err := tx.QueryRowContext(ctx, `SELECT `+column+` FROM admins WHERE id=?`, adminID).Scan(&current); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrUserEmailNotFound
			}
			return err
		}
		if strings.EqualFold(current, email) {
			return ErrUserEmailUnchanged
		}
		if purpose == "account" {
			var conflict bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM admins WHERE id<>? AND lower(email)=?)`, adminID, email).Scan(&conflict); err != nil {
				return err
			}
			if conflict {
				return ErrUserEmailConflict
			}
		}
		if requireVerification {
			if _, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE user_type='admin' AND user_id=? AND purpose=? AND verified_at IS NULL`, time.Now().Unix(), adminID, purpose); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,expires_at) VALUES (?,'admin',?,?,?,?)`, hashAPIToken(token), adminID, email, purpose, time.Now().Add(48*time.Hour).Unix())
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE user_type='admin' AND user_id=? AND purpose=? AND verified_at IS NULL`, time.Now().Unix(), adminID, purpose); err != nil {
			return err
		}
		if purpose == "account" {
			_, err := tx.ExecContext(ctx, `UPDATE admins SET email=?,email_verified=1 WHERE id=?`, email, adminID)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE admins SET notification_email=?,notification_email_verified=1 WHERE id=?`, email, adminID)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// ClearAdminNotificationEmail clears an optional address and invalidates its pending links.
func (s *AuthService) ClearAdminNotificationEmail(ctx context.Context, adminID int64) error {
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE user_type='admin' AND user_id=? AND purpose='notification' AND verified_at IS NULL`, time.Now().Unix(), adminID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE admins SET notification_email=NULL,notification_email_verified=0 WHERE id=?`, adminID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrUserEmailNotFound
		}
		return nil
	})
}

// ValidateEmailVerification checks a one-shot email link without consuming it.
func (s *AuthService) ValidateEmailVerification(ctx context.Context, token string) (*EmailVerification, error) {
	var verification EmailVerification
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT user_type,user_id,email,purpose FROM email_verifications WHERE token_hash=? AND verified_at IS NULL AND expires_at>?`, hashAPIToken(token), time.Now().Unix()).Scan(&verification.UserType, &verification.UserID, &verification.Email, &verification.Purpose)
	if err != nil {
		return nil, err
	}
	return &verification, nil
}

// CancelEmailVerification removes an undelivered one-shot link.
func (s *AuthService) CancelEmailVerification(ctx context.Context, token string) error {
	_, err := execContextWithTimeout(ctx, s.store.UsersDB, `DELETE FROM email_verifications WHERE token_hash=? AND verified_at IS NULL`, hashAPIToken(token))
	return err
}

// VerifyEmail atomically consumes a one-shot token and applies its pending address.
func (s *AuthService) VerifyEmail(ctx context.Context, token string) (*EmailVerification, error) {
	var verification EmailVerification
	now := time.Now().Unix()
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT user_type,user_id,email,purpose FROM email_verifications WHERE token_hash=? AND verified_at IS NULL AND expires_at>?`, hashAPIToken(token), now).Scan(&verification.UserType, &verification.UserID, &verification.Email, &verification.Purpose); err != nil {
			return ErrUserEmailVerificationInvalid
		}
		result, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE token_hash=? AND verified_at IS NULL AND expires_at>?`, now, hashAPIToken(token), now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrUserEmailVerificationInvalid
		}
		var query string
		var args []any
		switch verification.UserType {
		case "user":
			switch verification.Purpose {
			case "registration":
				query, args = `UPDATE users SET email_verified=1 WHERE id=? AND email=?`, []any{verification.UserID, verification.Email}
			case "account":
				query, args = `UPDATE users SET email=email_pending,email_pending=NULL,email_verified=1 WHERE id=? AND email_pending=?`, []any{verification.UserID, verification.Email}
			case "notification":
				query, args = `UPDATE users SET notification_email=notification_email_pending,notification_email_pending=NULL,notification_email_verified=1 WHERE id=? AND notification_email_pending=?`, []any{verification.UserID, verification.Email}
			}
		case "admin":
			switch verification.Purpose {
			case "account":
				query, args = `UPDATE admins SET email=?,email_verified=1 WHERE id=?`, []any{verification.Email, verification.UserID}
			case "notification":
				query, args = `UPDATE admins SET notification_email=?,notification_email_verified=1 WHERE id=?`, []any{verification.Email, verification.UserID}
			}
		}
		if query == "" {
			return ErrUserEmailVerificationInvalid
		}
		result, err = tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrUserEmailVerificationInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &verification, nil
}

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
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `
		SELECT email, email_verified, email_pending, notification_email,
		       notification_email_verified, notification_email_pending, use_account_email
		FROM users WHERE id=?`, userID).Scan(
		&settings.AccountEmail, &accountVerified, &accountPending, &notification,
		&notificationVerified, &notificationPending, &useAccount)
	cancelQuery()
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
		if _, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at=? WHERE user_type='user' AND user_id=? AND purpose=? AND verified_at IS NULL`, time.Now().Unix(), userID, purpose); err != nil {
			return err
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
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET use_account_email=? WHERE id=?`, enabled, userID)
	if err != nil {
		return fmt.Errorf("update user email preference: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("check user email preference update: %w", err)
	} else if changed == 0 {
		var exists bool
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=?)`, userID).Scan(&exists)
		cancelQuery()
		if err != nil {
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
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET notification_email=NULL, notification_email_verified=0, notification_email_pending=NULL, use_account_email=1 WHERE id=?`, userID)
	if err != nil {
		return fmt.Errorf("remove user notification email: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("check notification email removal: %w", err)
	} else if changed == 0 {
		var exists bool
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=?)`, userID).Scan(&exists)
		cancelQuery()
		if err != nil {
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
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT EXISTS(SELECT 1 FROM email_verifications WHERE token_hash=? AND user_type='user' AND verified_at IS NULL AND expires_at>?)`, hashAPIToken(token), time.Now().Unix()).Scan(&exists)
	cancelQuery()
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
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT email, email_verified, notification_email, notification_email_verified, use_account_email FROM users WHERE id=?`, userID).Scan(&account, &accountVerified, &notification, &notificationVerified, &useAccount)
	cancelQuery()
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
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT email,email_verified FROM users WHERE id=?`, userID).Scan(&email, &verified)
	cancelQuery()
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
