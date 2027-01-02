package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type AccountLockoutPolicy struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

type AccountLockoutStatus struct {
	Locked     bool
	Permanent  bool
	RetryAfter time.Duration
}

type LockedAccount struct {
	ID                 int64  `json:"-"`
	AccountType        string `json:"kind"`
	AccountID          int64  `json:"id"`
	Username           string `json:"username"`
	LockedUntil        int64  `json:"-"`
	LockedUntilRFC3339 string `json:"locked_until,omitempty"`
	LockedUntilDisplay string `json:"-"`
	Permanent          bool   `json:"permanent"`
}

func (s *AuthService) AuthenticateSharedLogin(ctx context.Context, identifier, password, ip, agent string) (string, int64, bool, AccountLockoutStatus, error) {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	blocked, blockErr := s.IPBlocked(ctx, ip)
	if blockErr != nil {
		return "", 0, false, AccountLockoutStatus{}, blockErr
	}
	if blocked {
		verifyPasswordArgon2id(password, "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g")
		return "", 0, false, AccountLockoutStatus{}, fmt.Errorf("invalid credentials")
	}
	var accountType string
	var accountID int64
	var passwordHash string
	var accountStatus string
	var totpEnabled bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,password_hash,account_status,CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END FROM users WHERE lower(username)=? OR lower(email)=?`, identifier, identifier).Scan(&accountID, &passwordHash, &accountStatus, &totpEnabled)
	cancelQuery()
	if err == nil {
		accountType = "user"
	} else if err != sql.ErrNoRows {
		return "", 0, false, AccountLockoutStatus{}, fmt.Errorf("lookup login account: %w", err)
	}
	if accountType == "" {
		queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
		err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,password_hash,CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END FROM admins WHERE lower(username)=? OR lower(email)=?`, identifier, identifier).Scan(&accountID, &passwordHash, &totpEnabled)
		cancelQuery()
		if err == nil {
			accountType = "admin"
		} else if err != sql.ErrNoRows {
			return "", 0, false, AccountLockoutStatus{}, fmt.Errorf("lookup login account: %w", err)
		}
	}
	if accountType == "" {
		const dummyHash = "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g"
		verifyPasswordArgon2id(password, dummyHash)
		_, auditErr := s.RecordAuthenticationFailure(ctx, "unknown", 0, ip, agent, "invalid_credentials")
		return "", 0, false, AccountLockoutStatus{}, errors.Join(fmt.Errorf("invalid credentials"), auditErr)
	}
	status, err := s.AuthenticationLockoutForIP(ctx, accountType, accountID, ip)
	if err != nil {
		return "", 0, false, status, err
	}
	if status.Locked {
		verifyPasswordArgon2id(password, "$argon2id$v=19$m=65536,t=1,p=1$dGVzdHNhbHQ$dGVzdGhhc2g")
		return accountType, accountID, false, status, fmt.Errorf("account locked")
	}
	if !verifyPasswordArgon2id(password, passwordHash) || (accountType == "user" && accountStatus != "active") {
		status, recordErr := s.recordAuthenticationFailure(ctx, accountType, accountID, ip, agent, "invalid_password", accountType == "user")
		return accountType, accountID, false, status, errors.Join(fmt.Errorf("invalid credentials"), recordErr)
	}
	if accountType == "admin" {
		lastLoginCtx, cancelLastLogin := context.WithTimeout(ctx, 10*time.Second)
		_, _ = s.store.UsersDB.ExecContext(lastLoginCtx, `UPDATE admins SET last_login=? WHERE id=?`, time.Now(), accountID)
		cancelLastLogin()
	}
	return accountType, accountID, totpEnabled, status, nil
}

// ResolvePasskeyLoginAccount resolves an account using the same user-first
// username/email precedence as password login, without exposing account state.
func (s *AuthService) ResolvePasskeyLoginAccount(ctx context.Context, identifier string) (string, int64, string, error) {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	if identifier == "" {
		return "", 0, "", fmt.Errorf("invalid passkey login")
	}
	var accountID int64
	var username string
	var disabled bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,username,COALESCE(suspended,0) FROM users WHERE lower(username)=? OR lower(email)=?`, identifier, identifier).Scan(&accountID, &username, &disabled)
	cancelQuery()
	if err == nil {
		if disabled {
			return "", 0, "", fmt.Errorf("invalid passkey login")
		}
		return "user", accountID, username, nil
	}
	if err != sql.ErrNoRows {
		return "", 0, "", fmt.Errorf("resolve passkey login account: %w", err)
	}
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,username,COALESCE(disabled,0) FROM admins WHERE lower(username)=? OR lower(email)=?`, identifier, identifier).Scan(&accountID, &username, &disabled)
	cancelQuery()
	if err != nil || disabled {
		if err != nil && err != sql.ErrNoRows {
			return "", 0, "", fmt.Errorf("resolve passkey login account: %w", err)
		}
		return "", 0, "", fmt.Errorf("invalid passkey login")
	}
	return "admin", accountID, username, nil
}

func DefaultAccountLockoutPolicy() AccountLockoutPolicy {
	return AccountLockoutPolicy{SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: 15, PermanentWindow: 24 * time.Hour}
}

func (s *AuthService) SetAccountLockoutPolicy(policy AccountLockoutPolicy) {
	defaults := DefaultAccountLockoutPolicy()
	if policy.SoftAttempts > 0 {
		defaults.SoftAttempts = policy.SoftAttempts
	}
	if policy.SoftWindow > 0 {
		defaults.SoftWindow = policy.SoftWindow
	}
	if policy.SoftDuration > 0 {
		defaults.SoftDuration = policy.SoftDuration
	}
	if policy.HardAttempts > 0 {
		defaults.HardAttempts = policy.HardAttempts
	}
	if policy.HardWindow > 0 {
		defaults.HardWindow = policy.HardWindow
	}
	if policy.HardDuration > 0 {
		defaults.HardDuration = policy.HardDuration
	}
	if policy.PermanentAttempts > 0 {
		defaults.PermanentAttempts = policy.PermanentAttempts
	}
	if policy.PermanentWindow > 0 {
		defaults.PermanentWindow = policy.PermanentWindow
	}
	s.lockoutPolicy = defaults
}

func validLockoutAccount(userType string, userID int64) bool {
	return (userType == "admin" || userType == "user") && userID > 0
}

func (s *AuthService) AuthenticationLockout(ctx context.Context, userType string, userID int64) (AccountLockoutStatus, error) {
	if !validLockoutAccount(userType, userID) {
		return AccountLockoutStatus{}, nil
	}
	now := time.Now().UTC().Unix()
	var until int64
	var permanent bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT locked_until,permanent FROM account_auth_lockouts WHERE user_type=? AND user_id=?`, userType, userID).Scan(&until, &permanent)
	cancelQuery()
	if err == sql.ErrNoRows {
		return AccountLockoutStatus{}, nil
	}
	if err != nil {
		return AccountLockoutStatus{}, fmt.Errorf("load account lockout: %w", err)
	}
	if permanent {
		return AccountLockoutStatus{Locked: true, Permanent: true}, nil
	}
	if until <= now {
		if _, err := s.store.UsersDB.ExecContext(ctx, `DELETE FROM account_auth_lockouts WHERE user_type=? AND user_id=? AND permanent=0 AND locked_until<=?`, userType, userID, now); err != nil {
			return AccountLockoutStatus{}, fmt.Errorf("expire account lockout: %w", err)
		}
		return AccountLockoutStatus{}, nil
	}
	return AccountLockoutStatus{Locked: true, RetryAfter: time.Duration(until-now) * time.Second}, nil
}

func (s *AuthService) AuthenticationLockoutForIP(ctx context.Context, userType string, userID int64, ip string) (AccountLockoutStatus, error) {
	allowlisted, err := s.IsAllowlistedIP(ctx, ip)
	if err != nil {
		return AccountLockoutStatus{}, err
	}
	if allowlisted {
		return AccountLockoutStatus{}, nil
	}
	return s.AuthenticationLockout(ctx, userType, userID)
}

func (s *AuthService) IsAllowlistedIP(parent context.Context, ip string) (bool, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, nil
	}
	address = address.Unmap()
	if s.allowlistLookup != nil {
		return s.allowlistLookup(address), nil
	}
	for _, entry := range s.allowlist {
		if single, parseErr := netip.ParseAddr(strings.TrimSpace(entry.CIDR)); parseErr == nil {
			if single.Unmap() == address {
				return true, nil
			}
			continue
		}
		if prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(entry.CIDR)); parseErr == nil && prefix.Masked().Contains(address) {
			return true, nil
		}
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT cidr FROM `+s.store.SecurityAllowlistTable())
	if err != nil {
		return false, fmt.Errorf("load server allowlist: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return false, fmt.Errorf("read server allowlist: %w", err)
		}
		if single, parseErr := netip.ParseAddr(cidr); parseErr == nil && single.Unmap() == address {
			return true, nil
		}
		if prefix, parseErr := netip.ParsePrefix(cidr); parseErr == nil && prefix.Masked().Contains(address) {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read server allowlist: %w", err)
	}
	return false, nil
}

func (s *AuthService) RecordAuthenticationFailure(ctx context.Context, userType string, userID int64, ip, agent, reason string) (AccountLockoutStatus, error) {
	return s.recordAuthenticationFailure(ctx, userType, userID, ip, agent, reason, false)
}

// RecordUserLoginFailure records a known regular user's failed login result
// atomically with the account's authentication-failure state.
func (s *AuthService) RecordUserLoginFailure(ctx context.Context, userID int64, ip, agent, reason string) (AccountLockoutStatus, error) {
	if userID <= 0 {
		return AccountLockoutStatus{}, fmt.Errorf("invalid user login identity")
	}
	return s.recordAuthenticationFailure(ctx, "user", userID, ip, agent, reason, true)
}

func (s *AuthService) recordAuthenticationFailure(ctx context.Context, userType string, userID int64, ip, agent, reason string, recordUserLogin bool) (AccountLockoutStatus, error) {
	var status AccountLockoutStatus
	lockAction, lockDetails := "", ""
	allowlisted, err := s.IsAllowlistedIP(ctx, ip)
	if err != nil {
		return status, err
	}
	if allowlisted {
		if recordUserLogin && userType == "user" && userID > 0 {
			if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO user_activity(user_id,event_type,result) VALUES(?,'login','failure')`, userID)
				return err
			}); err != nil {
				return status, fmt.Errorf("record failed user login: %w", err)
			}
		}
		resource := "account:unknown"
		if validLockoutAccount(userType, userID) {
			resource = fmt.Sprintf("%s:****%02d", userType, userID%100)
		}
		if err := NewAuditService(s.store).RecordEvent(ctx, nil, userType, "auth_failure", resource, reason, ip, agent); err != nil {
			return status, fmt.Errorf("audit authentication failure: %w", err)
		}
		return status, nil
	}
	if err := s.RecordIPAuthenticationFailure(ctx, ip, agent); err != nil {
		return status, fmt.Errorf("record IP authentication failure: %w", err)
	}
	if validLockoutAccount(userType, userID) {
		now := time.Now().UTC()
		var soft, hard, permanent int
		var until int64
		var isPermanent bool
		err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO account_auth_failures(user_type,user_id,failed_at) VALUES(?,?,?)`, userType, userID, now.Unix()); err != nil {
				return fmt.Errorf("record authentication failure: %w", err)
			}
			if recordUserLogin && userType == "user" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_activity(user_id,event_type,result) VALUES(?,'login','failure')`, userID); err != nil {
					return fmt.Errorf("record failed user login: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_failures WHERE user_type=? AND user_id=? AND failed_at<?`, userType, userID, now.Add(-s.lockoutPolicy.PermanentWindow).Unix()); err != nil {
				return fmt.Errorf("prune authentication failures: %w", err)
			}
			if err := tx.QueryRowContext(ctx, `SELECT
				SUM(CASE WHEN failed_at>=? THEN 1 ELSE 0 END),
				SUM(CASE WHEN failed_at>=? THEN 1 ELSE 0 END),
				SUM(CASE WHEN failed_at>=? THEN 1 ELSE 0 END)
				FROM account_auth_failures WHERE user_type=? AND user_id=?`, now.Add(-s.lockoutPolicy.SoftWindow).Unix(), now.Add(-s.lockoutPolicy.HardWindow).Unix(), now.Add(-s.lockoutPolicy.PermanentWindow).Unix(), userType, userID).Scan(&soft, &hard, &permanent); err != nil {
				return fmt.Errorf("count authentication failures: %w", err)
			}
			if permanent >= s.lockoutPolicy.PermanentAttempts {
				isPermanent = true
				lockAction = "security.account_locked"
				lockDetails = fmt.Sprintf("attempts=%d window=%s", permanent, s.lockoutPolicy.PermanentWindow)
			} else if hard >= s.lockoutPolicy.HardAttempts {
				until = now.Add(s.lockoutPolicy.HardDuration).Unix()
				lockAction = "security.account_hard_locked"
				lockDetails = fmt.Sprintf("attempts=%d duration=%s", hard, s.lockoutPolicy.HardDuration)
			} else if soft >= s.lockoutPolicy.SoftAttempts {
				until = now.Add(s.lockoutPolicy.SoftDuration).Unix()
				lockAction = "security.account_soft_locked"
				lockDetails = fmt.Sprintf("attempts=%d duration=%s", soft, s.lockoutPolicy.SoftDuration)
			}
			if isPermanent || until > now.Unix() {
				query := `INSERT INTO account_auth_lockouts(user_type,user_id,locked_until,permanent,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(user_type,user_id) DO UPDATE SET locked_until=CASE WHEN account_auth_lockouts.permanent=1 OR excluded.permanent=1 THEN 0 WHEN account_auth_lockouts.locked_until>excluded.locked_until THEN account_auth_lockouts.locked_until ELSE excluded.locked_until END, permanent=CASE WHEN account_auth_lockouts.permanent=1 OR excluded.permanent=1 THEN 1 ELSE 0 END, updated_at=excluded.updated_at`
				if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
					query = `INSERT INTO account_auth_lockouts(user_type,user_id,locked_until,permanent,updated_at) VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE locked_until=IF(permanent=1 OR VALUES(permanent)=1,0,GREATEST(locked_until,VALUES(locked_until))), permanent=GREATEST(permanent,VALUES(permanent)), updated_at=VALUES(updated_at)`
				} else if s.store.DriverName() == "sqlserver" {
					query = `MERGE account_auth_lockouts WITH (HOLDLOCK) AS target
						USING (SELECT ? AS user_type, ? AS user_id, ? AS locked_until, ? AS permanent, ? AS updated_at) AS source
						ON target.user_type=source.user_type AND target.user_id=source.user_id
						WHEN MATCHED THEN UPDATE SET locked_until=CASE WHEN target.permanent=1 OR source.permanent=1 THEN 0 WHEN target.locked_until>source.locked_until THEN target.locked_until ELSE source.locked_until END, permanent=CASE WHEN target.permanent=1 OR source.permanent=1 THEN 1 ELSE 0 END, updated_at=source.updated_at
						WHEN NOT MATCHED THEN INSERT(user_type,user_id,locked_until,permanent,updated_at) VALUES(source.user_type,source.user_id,source.locked_until,source.permanent,source.updated_at);`
				}
				if _, err := tx.ExecContext(ctx, query, userType, userID, until, boolInt(isPermanent), now.Unix()); err != nil {
					return fmt.Errorf("apply account lockout: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			return status, err
		}
		status, err = s.AuthenticationLockout(ctx, userType, userID)
		if err != nil {
			return status, err
		}
	}
	resource := "account:unknown"
	if validLockoutAccount(userType, userID) {
		resource = fmt.Sprintf("%s:****%02d", userType, userID%100)
	}
	if lockAction != "" {
		if err := NewAuditService(s.store).RecordEvent(ctx, nil, "system", lockAction, resource, lockDetails, ip, agent); err != nil {
			return status, fmt.Errorf("audit account lockout: %w", err)
		}
	}
	if err := NewAuditService(s.store).RecordEvent(ctx, nil, userType, "auth_failure", resource, reason, ip, agent); err != nil {
		return status, fmt.Errorf("audit authentication failure: %w", err)
	}
	return status, nil
}

func (s *AuthService) ClearAuthenticationFailures(ctx context.Context, userType string, userID int64) error {
	if !validLockoutAccount(userType, userID) {
		return fmt.Errorf("invalid account identity")
	}
	var lockCount int
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_auth_lockouts WHERE user_type=? AND user_id=?`, userType, userID).Scan(&lockCount); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_lockouts WHERE user_type=? AND user_id=?`, userType, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM account_auth_failures WHERE user_type=? AND user_id=?`, userType, userID)
		return err
	}); err != nil {
		return err
	}
	if lockCount > 0 {
		return NewAuditService(s.store).RecordEvent(ctx, nil, "system", "security.account_unlocked", fmt.Sprintf("%s:%d", userType, userID), "unlocked_by=password_reset", "", "")
	}
	return nil
}

func (s *AuthService) ListLockedAccounts(ctx context.Context) ([]LockedAccount, error) {
	now := time.Now().UTC().Unix()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,user_type,user_id,locked_until,permanent FROM account_auth_lockouts WHERE permanent=1 OR locked_until>? ORDER BY updated_at DESC`, now)
	if err != nil {
		cancelQuery()
		return nil, fmt.Errorf("list locked accounts: %w", err)
	}
	defer cancelQuery()
	result := []LockedAccount{}
	for rows.Next() {
		var item LockedAccount
		if err := rows.Scan(&item.ID, &item.AccountType, &item.AccountID, &item.LockedUntil, &item.Permanent); err != nil {
			return nil, err
		}
		if !item.Permanent && item.LockedUntil > 0 {
			until := time.Unix(item.LockedUntil, 0)
			item.LockedUntilRFC3339 = until.UTC().Format(time.RFC3339)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		cancelQuery()
		return nil, err
	}
	cancelQuery()
	for index := range result {
		query := "SELECT username FROM users WHERE id=?"
		if result[index].AccountType == "admin" {
			query = "SELECT username FROM admins WHERE id=?"
		}
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, query, result[index].AccountID).Scan(&result[index].Username)
		cancelQuery()
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
	}
	return result, nil
}

func (s *AuthService) UnlockAccount(ctx context.Context, lockoutID, adminID int64, ip, agent string) error {
	var userType string
	var userID int64
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT user_type,user_id FROM account_auth_lockouts WHERE id=?`, lockoutID).Scan(&userType, &userID); err != nil {
			return err
		}
		if !validLockoutAccount(userType, userID) {
			return fmt.Errorf("invalid locked account")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_lockouts WHERE id=?`, lockoutID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM account_auth_failures WHERE user_type=? AND user_id=?`, userType, userID)
		return err
	}); err != nil {
		return err
	}
	actor := adminID
	return NewAuditService(s.store).RecordEvent(ctx, &actor, "admin", "security.account_unlocked", fmt.Sprintf("%s:%d", userType, userID), "unlocked_by=admin", ip, agent)
}

// UnlockAccountByID clears active lockouts and failed attempts for one account.
func (s *AuthService) UnlockAccountByID(ctx context.Context, accountType string, accountID, adminID int64, ip, agent string) error {
	if !validLockoutAccount(accountType, accountID) {
		return fmt.Errorf("invalid locked account")
	}
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM account_auth_lockouts WHERE user_type=? AND user_id=? LIMIT 1`, accountType, accountID).Scan(&exists); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_auth_lockouts WHERE user_type=? AND user_id=?`, accountType, accountID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM account_auth_failures WHERE user_type=? AND user_id=?`, accountType, accountID)
		return err
	})
	if err != nil {
		return err
	}
	actor := adminID
	return NewAuditService(s.store).RecordEvent(ctx, &actor, "admin", "security.account_unlocked", fmt.Sprintf("%s:%d", accountType, accountID), "unlocked_by=admin", ip, agent)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
