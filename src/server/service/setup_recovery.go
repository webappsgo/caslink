package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RecoverPrimaryAdminCredentials changes the primary password and rotates its
// profile token in one users.db transaction.
func (s *AuthService) RecoverPrimaryAdminCredentials(ctx context.Context, password string) (int64, string, error) {
	if s == nil || s.store == nil || s.store.UsersDB == nil {
		return 0, "", errors.New("user database is unavailable")
	}
	passwordHash, err := hashPasswordArgon2id(password)
	if err != nil {
		return 0, "", fmt.Errorf("hash recovery password: %w", err)
	}
	random, err := generateTokenRandom()
	if err != nil {
		return 0, "", fmt.Errorf("generate recovery profile token: %w", err)
	}
	plaintext := tokenPrefixForType("admin") + random
	tokenHash := hashAPIToken(plaintext)
	tokenPrefix := plaintext[:8]
	tokenLast4 := plaintext[len(plaintext)-4:]
	now := time.Now().UTC()
	var adminID int64
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var currentHash string
		if err := tx.QueryRowContext(ctx, `SELECT id,password_hash FROM admins WHERE is_primary=1 LIMIT 1`).Scan(&adminID, &currentHash); err != nil {
			return fmt.Errorf("load primary administrator: %w", err)
		}
		if !verifyPasswordArgon2id(password, currentHash) {
			if s.passwordPolicy.HistoryCount > 0 {
				rows, err := tx.QueryContext(ctx, `SELECT hash FROM password_history WHERE account_kind='admin' AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?`, adminID, s.passwordPolicy.HistoryCount)
				if err != nil {
					return fmt.Errorf("load password history: %w", err)
				}
				for rows.Next() {
					var oldHash string
					if err := rows.Scan(&oldHash); err != nil {
						_ = rows.Close()
						return fmt.Errorf("read password history: %w", err)
					}
					if verifyPasswordArgon2id(password, oldHash) {
						_ = rows.Close()
						return ErrPasswordRecentlyUsed
					}
				}
				if err := errors.Join(rows.Err(), rows.Close()); err != nil {
					return fmt.Errorf("finish password history: %w", err)
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('admin',?,?,?)`, adminID, currentHash, now.Unix()); err != nil {
					return fmt.Errorf("record previous password: %w", err)
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind='admin' AND account_id=? AND id NOT IN (SELECT id FROM password_history WHERE account_kind='admin' AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?)`, adminID, adminID, s.passwordPolicy.HistoryCount); err != nil {
					return fmt.Errorf("prune password history: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE admins SET password_hash=?,password_changed_at=?,must_change_password=0 WHERE id=? AND is_primary=1`, passwordHash, now.Unix(), adminID); err != nil {
				return fmt.Errorf("update primary administrator password: %w", err)
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT token_hash,COALESCE(token_prefix,'') FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`, adminID)
		if err != nil {
			return fmt.Errorf("load profile tokens: %w", err)
		}
		type oldToken struct{ hash, prefix string }
		var oldTokens []oldToken
		for rows.Next() {
			var token oldToken
			if err := rows.Scan(&token.hash, &token.prefix); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read profile token: %w", err)
			}
			oldTokens = append(oldTokens, token)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("finish profile token list: %w", err)
		}
		for _, token := range oldTokens {
			if _, err := tx.ExecContext(ctx, `INSERT INTO revoked_tokens(token_hash,token_prefix,revoked_at) VALUES(?,?,?) ON CONFLICT(token_hash) DO NOTHING`, token.hash, token.prefix, now); err != nil {
				return fmt.Errorf("revoke previous profile token: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`, adminID); err != nil {
			return fmt.Errorf("remove previous profile tokens: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,created_at) VALUES('admin',?,'profile',?,?,?,'global',?)`, adminID, tokenHash, tokenPrefix, tokenLast4, now); err != nil {
			return fmt.Errorf("store replacement profile token: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, "", err
	}
	return adminID, plaintext, nil
}

// DeleteAdminSessions removes all sessions after a credentials recovery.
func (s *AuthService) DeleteAdminSessions(ctx context.Context, adminID int64) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || adminID <= 0 {
		return errors.New("server database is unavailable")
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id=?`, adminID); err != nil {
			return fmt.Errorf("delete primary administrator sessions: %w", err)
		}
		return nil
	})
}
