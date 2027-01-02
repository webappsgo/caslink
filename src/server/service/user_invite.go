package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/validate"
)

var ErrUserEmailVerificationInvalid = errors.New("email verification token is invalid")

// CompleteUserInvite creates the username-bound account and consumes its
// single-use invite in one users-database transaction.
func (s *AuthService) CompleteUserInvite(ctx context.Context, invites *InviteService, token, email, password string, requireVerification bool) (*User, error) {
	if invites == nil {
		return nil, ErrInviteInvalid
	}
	invite, err := invites.ValidateInvite(ctx, token, InviteKindUserRegistration)
	if err != nil {
		return nil, err
	}
	username := validate.NormalizeNameCandidate(invite.Username)
	roleID := strings.TrimSpace(invite.Role)
	if roleID == "" {
		roleID = s.defaultUserRoleID
	}
	if username == "" || validate.ValidateEmail(email) != nil || len(password) < 8 {
		return nil, fmt.Errorf("unable to complete invite")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if err := CheckNameAvailable(ctx, s.store, username); err != nil {
		return nil, fmt.Errorf("unable to complete invite")
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash invited user password: %w", err)
	}
	verified := !requireVerification
	tokenHash := hashAPIToken(token)
	now := time.Now().UTC()
	var created *User
	err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, nil, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, email, password_hash, password_changed_at, email_verified, role_id, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`, username, email, passwordHash, now.Unix(), verified, roleID, now)
		if err != nil {
			return fmt.Errorf("unable to complete invite")
		}
		userID, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("failed to obtain invited user ID: %w", err)
		}
		consumed, err := tx.ExecContext(ctx,
			`UPDATE invites
			 SET use_count = use_count + 1, used_at = COALESCE(used_at, ?), used_by = ?
			 WHERE token_hash = ? AND kind = ? AND username = ? AND revoked = 0
			   AND expires_at > ? AND max_uses = 1 AND use_count = 0 AND (role = ? OR role = '')`,
			now.Unix(), userID, tokenHash, InviteKindUserRegistration, username, now.Unix(), roleID)
		if err != nil {
			return fmt.Errorf("failed to consume user invite: %w", err)
		}
		changed, err := consumed.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrInviteUsed
		}
		created = &User{
			ID: userID, Username: username, Email: email, EmailVerified: verified,
			Visibility: "public", AvatarType: "gravatar", OrgVisibility: true,
			ShowActivity: true, ShowOrgs: true, Searchable: true, CreatedAt: now,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// CreateUserEmailVerification stores a hashed one-time email verification token.
func (s *AuthService) CreateUserEmailVerification(ctx context.Context, userID int64, email string, ttl time.Duration) (string, time.Time, error) {
	return s.CreateUserEmailVerificationFor(ctx, userID, email, "registration", ttl)
}

// CreateUserEmailVerificationFor stores a hashed one-time verification token for an email purpose.
func (s *AuthService) CreateUserEmailVerificationFor(ctx context.Context, userID int64, email, purpose string, ttl time.Duration) (string, time.Time, error) {
	if purpose != "registration" && purpose != "account" && purpose != "notification" {
		return "", time.Time{}, fmt.Errorf("invalid email verification purpose")
	}
	if ttl <= 0 {
		ttl = 48 * time.Hour
	}
	token, err := generateTokenRandom()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generate email verification token: %w", err)
	}
	expires := time.Now().Add(ttl)
	_, err = execContextWithTimeout(ctx, s.store.UsersDB,
		`INSERT INTO email_verifications (token_hash, user_type, user_id, email, purpose, expires_at)
		 VALUES (?, 'user', ?, ?, ?, ?)`, hashAPIToken(token), userID, strings.ToLower(strings.TrimSpace(email)), purpose, expires.Unix())
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store email verification token: %w", err)
	}
	return token, expires, nil
}

// VerifyUserEmail consumes a single-use user email verification token.
func (s *AuthService) VerifyUserEmail(ctx context.Context, token string) (int64, error) {
	tokenHash := hashAPIToken(token)
	now := time.Now().Unix()
	var userID int64
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var email, purpose string
		if err := tx.QueryRowContext(ctx,
			`SELECT user_id, email, purpose FROM email_verifications
			 WHERE token_hash = ? AND user_type = 'user' AND verified_at IS NULL AND expires_at > ?`,
			tokenHash, now).Scan(&userID, &email, &purpose); err != nil {
			return ErrUserEmailVerificationInvalid
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE email_verifications SET verified_at = ?
			 WHERE token_hash = ? AND user_type = 'user' AND verified_at IS NULL AND expires_at > ?`,
			now, tokenHash, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrUserEmailVerificationInvalid
		}
		query := `UPDATE users SET email_verified=1 WHERE id=? AND email=?`
		switch purpose {
		case "account":
			query = `UPDATE users SET email=email_pending, email_pending=NULL, email_verified=1 WHERE id=? AND email_pending=?`
		case "notification":
			query = `UPDATE users SET notification_email=notification_email_pending, notification_email_pending=NULL, notification_email_verified=1 WHERE id=? AND notification_email_pending=?`
		}
		result, err = tx.ExecContext(ctx, query, userID, email)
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
		return 0, err
	}
	return userID, nil
}

// ActivateUserAfterVerificationDeliveryFailure keeps registration available
// when required verification cannot be delivered through the configured SMTP.
func (s *AuthService) ActivateUserAfterVerificationDeliveryFailure(ctx context.Context, userID int64) error {
	result, err := execContextWithTimeout(ctx, s.store.UsersDB, `UPDATE users SET email_verified = 1 WHERE id = ? AND email_verified = 0`, userID)
	if err != nil {
		return fmt.Errorf("activate user after verification delivery failure: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("user is not pending email verification")
	}
	return nil
}
