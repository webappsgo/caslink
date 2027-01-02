package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/webappsgo/caslink/src/server/store"
)

// ErrAdminUserNotFound indicates the requested user account does not exist.
var ErrAdminUserNotFound = errors.New("user not found")
var ErrAdminUserDeleted = errors.New("user already deleted")
var ErrAdminUserMFAInactive = errors.New("user MFA is not enabled")
var ErrOrgOwnershipTransferRequired = errors.New("organization ownership transfer required")

type OrgOwnershipTransferRequiredError struct {
	Slugs []string
}

func (e *OrgOwnershipTransferRequiredError) Error() string {
	return ErrOrgOwnershipTransferRequired.Error()
}

func (e *OrgOwnershipTransferRequiredError) Is(target error) bool {
	return target == ErrOrgOwnershipTransferRequired
}

// escapeLikePattern escapes SQL LIKE wildcard characters (% and _) plus the
// escape character itself, so a raw search term never behaves like a
// wildcard pattern. Callers must pair this with `ESCAPE '\'` in the query.
func escapeLikePattern(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_")
	return r.Replace(s)
}

// UserAdminService provides admin-level user management operations.
type UserAdminService struct {
	store *store.Store
}

// NewUserAdminService creates a new UserAdminService.
func NewUserAdminService(st *store.Store) *UserAdminService {
	return &UserAdminService{store: st}
}

// AdminUser is the admin view of a user account, including moderation state.
type AdminUser struct {
	ID                int64      `json:"id"`
	Username          string     `json:"username"`
	Role              string     `json:"role,omitempty"`
	Email             string     `json:"email"`
	EmailVerified     bool       `json:"email_verified"`
	TOTPEnabled       bool       `json:"totp_enabled"`
	Suspended         bool       `json:"suspended"`
	Deleted           bool       `json:"deleted"`
	PendingActivation bool       `json:"pending_activation"`
	SuspendReason     string     `json:"suspend_reason,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	LastLogin         *time.Time `json:"last_login,omitempty"`
}

// ModerationLoginEvent is the safe subset of a user's recorded login activity.
type ModerationLoginEvent struct {
	Result    string
	CreatedAt time.Time
}

// ModerationDailyAPIRequests contains one stored UTC daily request aggregate.
type ModerationDailyAPIRequests struct {
	Day      string
	Requests int64
}

// ModerationUserActivity contains internal moderation detail data from the
// canonical role, login activity, and daily API aggregate tables.
type ModerationUserActivity struct {
	Role        string
	LoginEvents []ModerationLoginEvent
	APIRequests []ModerationDailyAPIRequests
}

// GetModerationUserActivity loads the specified user role, up to 20 recent
// login outcomes, and stored UTC daily API counts for the current 30 days.
func (s *UserAdminService) GetModerationUserActivity(ctx context.Context, userID int64, now time.Time) (*ModerationUserActivity, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	activity := &ModerationUserActivity{LoginEvents: []ModerationLoginEvent{}, APIRequests: []ModerationDailyAPIRequests{}}
	if err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT COALESCE(r.name, 'user') FROM users u LEFT JOIN server_roles r ON r.id=u.role_id WHERE u.id=?`, userID,
	).Scan(&activity.Role); err != nil {
		return nil, fmt.Errorf("load moderated user role: %w", err)
	}
	rows, err := s.store.UsersDB.QueryContext(ctx,
		`SELECT result,created_at FROM user_activity WHERE user_id=? AND event_type='login' ORDER BY created_at DESC,id DESC LIMIT 20`, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("load moderated user login history: %w", err)
	}
	for rows.Next() {
		var event ModerationLoginEvent
		var createdAt int64
		if err := rows.Scan(&event.Result, &createdAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan moderated user login history: %w", err)
		}
		event.CreatedAt = time.Unix(createdAt, 0).UTC()
		activity.LoginEvents = append(activity.LoginEvents, event)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("finish moderated user login history: %w", err)
	}
	day := now.UTC().Format("2006-01-02")
	firstDay := now.UTC().AddDate(0, 0, -29).Format("2006-01-02")
	rows, err = s.store.UsersDB.QueryContext(ctx,
		`SELECT day,requests FROM user_api_daily_counts WHERE user_id=? AND day>=? AND day<=? ORDER BY day DESC`, userID, firstDay, day,
	)
	if err != nil {
		return nil, fmt.Errorf("load moderated user daily API counts: %w", err)
	}
	for rows.Next() {
		var count ModerationDailyAPIRequests
		if err := rows.Scan(&count.Day, &count.Requests); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan moderated user daily API counts: %w", err)
		}
		activity.APIRequests = append(activity.APIRequests, count)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("finish moderated user daily API counts: %w", err)
	}
	return activity, nil
}

// ListUsers returns a paginated (and optionally searched) list of users.
// Returns the slice, total count, and any error.
func (s *UserAdminService) ListUsers(ctx context.Context, page, limit int, search string) ([]*AdminUser, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if page < 1 {
		page = 1
	}
	if limit <= 0 || limit > 250 {
		limit = 250
	}
	offset := (page - 1) * limit

	var total int
	var rows *sql.Rows
	var err error

	if search != "" {
		pattern := "%" + escapeLikePattern(search) + "%"
		if err = s.store.UsersDB.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE username LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\'`,
			pattern, pattern,
		).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf("failed to count users: %w", err)
		}
		rows, err = s.store.UsersDB.QueryContext(ctx,
			`SELECT id, username, email, email_verified, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END,
			        COALESCE(suspended, 0), COALESCE(suspend_reason,''),
			        CASE WHEN password_hash = '' THEN 1 ELSE 0 END, created_at, last_login, deleted_at IS NOT NULL
			 FROM users
			 WHERE username LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\'
			 ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			pattern, pattern, limit, offset,
		)
	} else {
		if err = s.store.UsersDB.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users`,
		).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf("failed to count users: %w", err)
		}
		rows, err = s.store.UsersDB.QueryContext(ctx,
			`SELECT id, username, email, email_verified, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END,
			        COALESCE(suspended, 0), COALESCE(suspend_reason,''),
			        CASE WHEN password_hash = '' THEN 1 ELSE 0 END, created_at, last_login, deleted_at IS NOT NULL
			 FROM users
			 ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			limit, offset,
		)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query users: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var users []*AdminUser
	for rows.Next() {
		u, err := scanAdminUser(rows)
		if err != nil {
			return nil, 0, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("user row iteration error: %w", err)
	}

	return users, total, nil
}

// GetUser returns a single user by ID.
func (s *UserAdminService) GetUser(ctx context.Context, id int64) (*AdminUser, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := s.store.UsersDB.QueryContext(ctx,
		`SELECT id, username, email, email_verified, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='user' AND t.user_id=users.id AND t.state='active') THEN 1 ELSE 0 END,
		        COALESCE(suspended, 0), COALESCE(suspend_reason,''),
		        CASE WHEN password_hash = '' THEN 1 ELSE 0 END, created_at, last_login, deleted_at IS NOT NULL
		 FROM users WHERE id = ?`, id,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	defer func() { _ = rows.Close() }()

	if !rows.Next() {
		return nil, fmt.Errorf("user not found")
	}
	u, err := scanAdminUser(rows)
	if err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to finish user query: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close user query: %w", err)
	}
	if err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT COALESCE(r.name, 'user') FROM users u LEFT JOIN server_roles r ON r.id=u.role_id WHERE u.id=?`, id,
	).Scan(&u.Role); err != nil {
		return nil, fmt.Errorf("failed to query user role: %w", err)
	}
	return u, nil
}

func (s *UserAdminService) DeleteUser(ctx context.Context, id int64, username, reason string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Second)
	purgeAfter := now.Add(30 * 24 * time.Hour)
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var rowEvents []store.RowEvent
		var storedName string
		var deletedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT username, deleted_at FROM users WHERE id=?`, id).Scan(&storedName, &deletedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrAdminUserNotFound
			}
			return fmt.Errorf("read user for deletion: %w", err)
		}
		if storedName != username {
			return ErrAdminUserNotFound
		}
		if deletedAt.Valid {
			return ErrAdminUserDeleted
		}
		orgRows, queryErr := tx.QueryContext(ctx, `SELECT slug FROM organizations WHERE owner_id=? ORDER BY slug`, id)
		if queryErr != nil {
			return fmt.Errorf("find organizations owned by user: %w", queryErr)
		}
		var ownedOrgSlugs []string
		for orgRows.Next() {
			var slug string
			if err := orgRows.Scan(&slug); err != nil {
				_ = orgRows.Close()
				return fmt.Errorf("read owned organization slug: %w", err)
			}
			ownedOrgSlugs = append(ownedOrgSlugs, slug)
		}
		if err := orgRows.Err(); err != nil {
			_ = orgRows.Close()
			return fmt.Errorf("iterate owned organization slugs: %w", err)
		}
		if err := orgRows.Close(); err != nil {
			return fmt.Errorf("close owned organization list: %w", err)
		}
		if len(ownedOrgSlugs) > 0 {
			return &OrgOwnershipTransferRequiredError{Slugs: ownedOrgSlugs}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET suspended=1, suspend_reason=?, deleted_at=?, purge_after=? WHERE id=? AND deleted_at IS NULL`, reason, now, purgeAfter, id); err != nil {
			return fmt.Errorf("mark user deleted: %w", err)
		}
		requestID := uuid.NewString()
		var subjectID string
		err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, id).Scan(&subjectID)
		if errors.Is(err, sql.ErrNoRows) {
			subjectID = uuid.NewString()
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`, subjectID, id, now.Unix()); err != nil {
				return fmt.Errorf("create moderator deletion subject mapping: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("load moderator deletion subject mapping: %w", err)
		}
		createdAt := now.Unix()
		coolingUntil := purgeAfter.Unix()
		updated, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='queued',updated_at=?,run_after=?,attempts=0,claimed_at=NULL,claimed_by=NULL,status_hash=NULL,status_expires_at=NULL,status_used_at=NULL,error_code=NULL WHERE user_id=? AND kind='delete' AND status IN ('queued','processing')`, createdAt, coolingUntil, id)
		if err != nil {
			return fmt.Errorf("schedule moderator account purge: %w", err)
		}
		active, err := updated.RowsAffected()
		if err != nil {
			return fmt.Errorf("check existing account deletion request: %w", err)
		}
		if active == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,attempts,run_after,created_at,updated_at) VALUES(?,'delete',?,?,'queued',?,0,?,?,?)`, requestID, id, subjectID, subjectID+":delete", coolingUntil, createdAt, createdAt); err != nil {
				return fmt.Errorf("create moderator account purge: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id=?`, id); err != nil {
			return fmt.Errorf("revoke user sessions: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT token_hash, token_prefix FROM tokens WHERE owner_type='user' AND owner_id=?`, id)
		if err != nil {
			return fmt.Errorf("list user tokens: %w", err)
		}
		type tokenHash struct{ hash, prefix string }
		var userTokens []tokenHash
		for rows.Next() {
			var token tokenHash
			if err := rows.Scan(&token.hash, &token.prefix); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read user token: %w", err)
			}
			userTokens = append(userTokens, token)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate user tokens: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close user token list: %w", err)
		}
		for _, token := range userTokens {
			if _, err := tx.ExecContext(ctx, `INSERT INTO revoked_tokens(token_hash, token_prefix) VALUES(?, ?) ON CONFLICT(token_hash) DO NOTHING`, token.hash, token.prefix); err != nil {
				return fmt.Errorf("revoke user token: %w", err)
			}
			if s.store.MixedModeReplicationEnabled() {
				event, err := captureRevokedTokenUpsert(ctx, s.store, tx, token.hash)
				if err != nil {
					return fmt.Errorf("capture user token revocation: %w", err)
				}
				rowEvents = append(rowEvents, event)
			}
		}
		tokenDeletes, err := tokenDeleteEvents(ctx, s.store, tx, `owner_type='user' AND owner_id=?`, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='user' AND owner_id=?`, id); err != nil {
			return fmt.Errorf("delete user tokens: %w", err)
		}
		rowEvents = append(rowEvents, tokenDeletes...)
		if err := s.store.AppendConfiguredRowEvents(ctx, tx, rowEvents); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return purgeAfter, nil
}

// SuspendUser marks a user as suspended with an optional reason.
func (s *UserAdminService) SuspendUser(ctx context.Context, id int64, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := s.store.UsersDB.ExecContext(ctx,
		`UPDATE users SET suspended = 1, suspend_reason = ? WHERE id = ?`,
		reason, id,
	)
	if err != nil {
		return fmt.Errorf("failed to suspend user: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// ActivateUser clears the suspended flag on a user account.
func (s *UserAdminService) ActivateUser(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := s.store.UsersDB.ExecContext(ctx,
		`UPDATE users SET suspended = 0, suspend_reason = '' WHERE id = ?`, id,
	)
	if err != nil {
		return fmt.Errorf("failed to activate user: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// DisableUser marks a regular-user account disabled and revokes every active
// session in the same transaction.
func (s *UserAdminService) DisableUser(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE users SET suspended = 1, suspend_reason = '' WHERE id = ? AND deleted_at IS NULL`, id)
		if err != nil {
			return fmt.Errorf("failed to disable user: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to verify disabled user: %w", err)
		}
		if changed == 0 {
			return adminUserStateError(ctx, tx, id)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, id); err != nil {
			return fmt.Errorf("failed to revoke user sessions: %w", err)
		}
		return nil
	})
}

// EnableUser clears the disabled state and reports whether email verification
// is still pending for the account.
func (s *UserAdminService) EnableUser(ctx context.Context, id int64) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	status := "active"
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE users SET suspended = 0, suspend_reason = '' WHERE id = ? AND deleted_at IS NULL`, id)
		if err != nil {
			return fmt.Errorf("failed to enable user: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to verify enabled user: %w", err)
		}
		if changed == 0 {
			return adminUserStateError(ctx, tx, id)
		}
		var pending int
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_verifications
			WHERE user_type = 'user' AND user_id = ? AND verified_at IS NULL`, id).Scan(&pending)
		if err != nil {
			return fmt.Errorf("failed to determine email verification state: %w", err)
		}
		if pending > 0 {
			status = "pending_verification"
		}
		return nil
	})
	return status, err
}

func adminUserStateError(ctx context.Context, tx *sql.Tx, id int64) error {
	var deletedAt sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at FROM users WHERE id=?`, id).Scan(&deletedAt); errors.Is(err, sql.ErrNoRows) {
		return ErrAdminUserNotFound
	} else if err != nil {
		return fmt.Errorf("check moderated user state: %w", err)
	}
	if deletedAt.Valid {
		return ErrAdminUserDeleted
	}
	return nil
}

// RevokeUserSessions removes all active sessions for one moderated user.
func (s *UserAdminService) RevokeUserSessions(ctx context.Context, userID int64) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var revoked int64
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id=?`, userID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrAdminUserNotFound
		} else if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id=?`, userID)
		if err != nil {
			return err
		}
		revoked, err = result.RowsAffected()
		return err
	})
	return revoked, err
}

// DisableUserMFA removes the user's TOTP and recovery keys and revokes every
// active session in one transaction.
func (s *UserAdminService) DisableUserMFA(ctx context.Context, userID int64) (string, string, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var username, email string
	var revoked int64
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var deletedAt sql.NullTime
		var mfaEnabled bool
		if err := tx.QueryRowContext(ctx, `SELECT username,email,deleted_at,EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=users.id AND state='active') FROM users WHERE id=?`, userID).Scan(&username, &email, &deletedAt, &mfaEnabled); errors.Is(err, sql.ErrNoRows) {
			return ErrAdminUserNotFound
		} else if err != nil {
			return fmt.Errorf("load user MFA state: %w", err)
		}
		if deletedAt.Valid {
			return ErrAdminUserDeleted
		}
		if !mfaEnabled {
			return ErrAdminUserMFAInactive
		}
		if err := disableTOTPInTx(ctx, tx, "user", userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type='user' AND user_id=?`, userID); err != nil {
			return fmt.Errorf("remove user recovery keys: %w", err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id=?`, userID)
		if err != nil {
			return fmt.Errorf("revoke user sessions: %w", err)
		}
		revoked, err = result.RowsAffected()
		return err
	})
	return username, email, revoked, err
}

// AssignUserRole assigns an existing regular-user role without changing any
// Server Admin account or account profile field.
func (s *UserAdminService) AssignUserRole(ctx context.Context, userID int64, roleName string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	roleName = strings.TrimSpace(roleName)
	var previous string
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var deletedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(r.name, ''), u.deleted_at FROM users u LEFT JOIN server_roles r ON r.id=u.role_id WHERE u.id=?`, userID).Scan(&previous, &deletedAt); errors.Is(err, sql.ErrNoRows) {
			return ErrAdminUserNotFound
		} else if err != nil {
			return err
		}
		if deletedAt.Valid {
			return ErrAdminUserDeleted
		}
		var roleID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM server_roles WHERE name=?`, roleName).Scan(&roleID); errors.Is(err, sql.ErrNoRows) {
			return ErrRoleNotFound
		} else if err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE users SET role_id=? WHERE id=?`, roleID, userID)
		return err
	})
	return previous, err
}

// ForceRegenerateRecoveryKeys replaces all unused recovery keys for the given
// user with a fresh set. This is the admin-override path described in PART 17/34.
// The plain-text keys are returned exactly once; subsequent calls produce a new set.
func (s *UserAdminService) ForceRegenerateRecoveryKeys(ctx context.Context, userID int64) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var exists int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, userID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAdminUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to verify user: %w", err)
	}

	plainKeys := make([]string, recoveryKeyCount)
	for i := range plainKeys {
		key, err := generateRecoveryKey()
		if err != nil {
			return nil, fmt.Errorf("failed to generate recovery key %d: %w", i+1, err)
		}
		plainKeys[i] = key
	}

	setID := uuid.NewString()
	if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type='user' AND user_id=? AND used_at IS NULL`, userID); err != nil {
			return fmt.Errorf("failed to clear pending recovery acknowledgements: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type='user' AND user_id=?`, userID); err != nil {
			return fmt.Errorf("failed to clear recovery keys: %w", err)
		}
		for _, key := range plainKeys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (user_type,user_id,set_id,key_hash,state) VALUES ('user',?,?,?,'active')`, userID, setID, hashRecoveryKey(key)); err != nil {
				return fmt.Errorf("failed to insert recovery key: %w", err)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return plainKeys, nil
}

// scanAdminUser scans one row from a users query into an AdminUser.
func scanAdminUser(rows *sql.Rows) (*AdminUser, error) {
	var u AdminUser
	var lastLogin sql.NullTime
	if err := rows.Scan(
		&u.ID, &u.Username, &u.Email, &u.EmailVerified, &u.TOTPEnabled,
		&u.Suspended, &u.SuspendReason, &u.PendingActivation, &u.CreatedAt, &lastLogin, &u.Deleted,
	); err != nil {
		return nil, fmt.Errorf("failed to scan user row: %w", err)
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLogin = &t
	}
	u.Email = maskAdminUserEmail(u.Email)
	return &u, nil
}

func maskAdminUserEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" {
		return "***"
	}
	localRunes := []rune(local)
	if len(localRunes) > 1 {
		local = string(localRunes[:1]) + "***" + string(localRunes[len(localRunes)-1:])
	} else {
		local += "***"
	}
	labels := strings.Split(domain, ".")
	if labels[0] != "" {
		labels[0] = string([]rune(labels[0])[:1]) + "***"
	}
	return local + "@" + strings.Join(labels, ".")
}
