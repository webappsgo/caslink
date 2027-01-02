package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// Invite kinds. A single shared invite subsystem backs admin-registration
// invites (PART 17), user-registration invites (PART 34), org-membership
// invites (PART 35), and org-creation invites (PART 35 invite mode). The kind
// discriminates which acceptance flow may consume a given invite.
const (
	InviteKindAdminRegistration = "admin_registration"
	InviteKindUserRegistration  = "user_registration"
	InviteKindOrgMembership     = "org_membership"
	InviteKindOrgCreation       = "org_creation"
)

// InviteDefaultTTL is the default lifetime for user and organization invites.
const InviteDefaultTTL = 7 * 24 * time.Hour

// Invite-related sentinel errors.
var (
	ErrInviteInvalid       = errors.New("invite is invalid or does not exist")
	ErrInviteExpired       = errors.New("invite has expired")
	ErrInviteUsed          = errors.New("invite has already been used")
	ErrInviteRevoked       = errors.New("invite has been revoked")
	ErrInviteKindMismatch  = errors.New("invite is not valid for this action")
	ErrInviteBadKind       = errors.New("unknown invite kind")
	ErrInviteAlreadyActive = errors.New("an active invite already exists for this organization and email")
	ErrInviteAlreadyMember = errors.New("account is already an organization member")
	ErrInviteEmailMismatch = errors.New("verified account email does not match the invitation")
)

// InviteService issues, validates, and consumes single-use invite tokens.
type InviteService struct {
	store *store.Store
}

func (s *InviteService) execUsersWrite(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	return s.store.UsersDB.ExecContext(writeCtx, query, args...)
}

// NewInviteService constructs an InviteService.
func NewInviteService(st *store.Store) *InviteService {
	return &InviteService{store: st}
}

// Invite is a stored invite record. The plaintext token is never persisted and
// is returned only once, at creation time.
type Invite struct {
	ID        int64
	Kind      string
	Username  string
	Email     string
	OrgID     int64
	Role      string
	Label     string
	CreatedBy int64
	CreatedAt time.Time
	ExpiresAt time.Time
	HasExpiry bool
	MaxUses   int
	UseCount  int
	Revoked   bool
	UsedAt    *time.Time
	UsedBy    int64
	JoinedAt  time.Time
}

// CreateInviteParams describes a new invite to issue.
type CreateInviteParams struct {
	// Kind is one of the InviteKind* constants (required).
	Kind string
	// Username binds user-registration invites to the account chosen by an admin.
	Username string
	// Email optionally binds the invite to a specific recipient (may be empty).
	Email string
	// OrgID scopes org-membership invites; 0 stores NULL (no org).
	OrgID int64
	// Role is the role granted on acceptance (org-membership invites).
	Role  string
	Label string
	// CreatedBy is the actor id that issued the invite (0 = system).
	CreatedBy int64
	// TTL overrides the user/org default lifetime when > 0; zero leaves Server Admin invites without expiry.
	TTL time.Duration
	// ExpiresAt selects an exact UTC expiry when the caller accepts a timestamp.
	ExpiresAt *time.Time
	// MaxUses caps generic Server Admin invites. User and organization invites
	// are always single-use regardless of this value; 0 defaults to 1 and a
	// negative value means unlimited only for Server Admin invites.
	MaxUses int
}

// CreateInvite issues a new invite and returns the one-time plaintext token
// alongside the stored record. The plaintext is never persisted; only its
// SHA-256 hash is stored.
func (s *InviteService) CreateInvite(ctx context.Context, p CreateInviteParams) (string, *Invite, error) {
	switch p.Kind {
	case InviteKindAdminRegistration, InviteKindUserRegistration, InviteKindOrgMembership, InviteKindOrgCreation:
	default:
		return "", nil, ErrInviteBadKind
	}

	now := time.Now().UTC()
	var expiresAt time.Time
	hasExpiry := true
	ttl := p.TTL
	if p.Kind == InviteKindAdminRegistration && p.ExpiresAt == nil && ttl <= 0 {
		hasExpiry = false
	} else if ttl <= 0 {
		ttl = InviteDefaultTTL
	}
	if hasExpiry {
		expiresAt = now.Add(ttl)
	}
	if p.ExpiresAt != nil {
		expiresAt = p.ExpiresAt.UTC()
		hasExpiry = true
		if !expiresAt.After(now) {
			return "", nil, ErrInviteExpired
		}
	}

	maxUses := p.MaxUses
	if p.Kind == InviteKindUserRegistration || p.Kind == InviteKindOrgMembership || p.Kind == InviteKindOrgCreation {
		maxUses = 1
	}
	switch {
	case maxUses == 0:
		maxUses = 1
	case maxUses < 0:
		maxUses = 0
	}

	plaintext, err := generateTokenRandom()
	if err != nil {
		return "", nil, fmt.Errorf("failed to generate invite token: %w", err)
	}
	if p.Kind == InviteKindOrgCreation {
		plaintext = "ocr_" + plaintext
	}
	tokenHash := hashAPIToken(plaintext)

	email := strings.ToLower(strings.TrimSpace(p.Email))

	var orgID any
	if p.OrgID > 0 {
		orgID = p.OrgID
	}

	username := strings.ToLower(strings.TrimSpace(p.Username))
	var expiresAtValue any
	if hasExpiry {
		expiresAtValue = expiresAt.Unix()
	}
	var id int64
	err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if p.Kind == InviteKindOrgMembership {
			var existingID int64
			lookupErr := tx.QueryRowContext(ctx, `SELECT id FROM invites WHERE kind=? AND org_id=? AND lower(email)=? AND revoked=0 AND expires_at>? AND (max_uses=0 OR use_count<max_uses) ORDER BY id LIMIT 1`, p.Kind, p.OrgID, email, now.Unix()).Scan(&existingID)
			if lookupErr == nil {
				return ErrInviteAlreadyActive
			}
			if !errors.Is(lookupErr, sql.ErrNoRows) {
				return fmt.Errorf("check active organization invite: %w", lookupErr)
			}
		}
		result, insertErr := tx.ExecContext(ctx,
			`INSERT INTO invites (token_hash, kind, username, email, org_id, role, label, created_by, expires_at, max_uses)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			tokenHash, p.Kind, username, email, orgID, p.Role, strings.TrimSpace(p.Label), p.CreatedBy, expiresAtValue, maxUses,
		)
		if insertErr != nil {
			return fmt.Errorf("insert invite: %w", insertErr)
		}
		id, insertErr = result.LastInsertId()
		return insertErr
	})
	if err != nil {
		if errors.Is(err, ErrInviteAlreadyActive) {
			return "", nil, ErrInviteAlreadyActive
		}
		return "", nil, fmt.Errorf("failed to create invite: %w", err)
	}

	inv := &Invite{
		ID:        id,
		Kind:      p.Kind,
		Username:  strings.ToLower(strings.TrimSpace(p.Username)),
		Email:     email,
		OrgID:     p.OrgID,
		Role:      p.Role,
		Label:     strings.TrimSpace(p.Label),
		CreatedBy: p.CreatedBy,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		HasExpiry: hasExpiry,
		MaxUses:   maxUses,
		UseCount:  0,
		Revoked:   false,
	}
	return plaintext, inv, nil
}

// getByHash loads an invite by its token hash.
func (s *InviteService) getByHash(ctx context.Context, tokenHash string) (*Invite, error) {
	var (
		inv       Invite
		orgID     sql.NullInt64
		createdAt int64
		expiresAt sql.NullInt64
		revoked   int64
		usedAt    sql.NullInt64
		usedBy    sql.NullInt64
	)
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT id, kind, username, email, org_id, role, label, created_by, created_at, expires_at,
		        max_uses, use_count, revoked, used_at, used_by
		 FROM invites WHERE token_hash = ?`, tokenHash).
		Scan(&inv.ID, &inv.Kind, &inv.Username, &inv.Email, &orgID, &inv.Role, &inv.Label, &inv.CreatedBy,
			&createdAt, &expiresAt, &inv.MaxUses, &inv.UseCount, &revoked, &usedAt, &usedBy)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load invite: %w", err)
	}
	inv.OrgID = orgID.Int64
	inv.CreatedAt = time.Unix(createdAt, 0)
	if expiresAt.Valid {
		inv.ExpiresAt = time.Unix(expiresAt.Int64, 0)
		inv.HasExpiry = true
	}
	inv.Revoked = revoked != 0
	if usedAt.Valid {
		t := time.Unix(usedAt.Int64, 0)
		inv.UsedAt = &t
	}
	inv.UsedBy = usedBy.Int64
	return &inv, nil
}

// checkUsable returns the appropriate sentinel error if the invite cannot be
// consumed, or nil if it is currently valid.
func (inv *Invite) checkUsable(now time.Time) error {
	if inv.Revoked {
		return ErrInviteRevoked
	}
	if inv.HasExpiry && !now.Before(inv.ExpiresAt) {
		return ErrInviteExpired
	}
	if inv.MaxUses != 0 && inv.UseCount >= inv.MaxUses {
		return ErrInviteUsed
	}
	return nil
}

// ValidateInvite loads an invite by plaintext token and checks that it is
// currently consumable. When kind is non-empty it must match the invite's kind.
// It does NOT consume the invite.
func (s *InviteService) ValidateInvite(ctx context.Context, plaintext, kind string) (*Invite, error) {
	inv, err := s.getByHash(ctx, hashAPIToken(plaintext))
	if err != nil {
		return nil, err
	}
	if kind != "" && inv.Kind != kind {
		return nil, ErrInviteKindMismatch
	}
	if err := inv.checkUsable(time.Now()); err != nil {
		return nil, err
	}
	return inv, nil
}

// ConsumeInvite atomically records one use of an invite, returning the updated
// record. It is race-safe: concurrent consumers of a single-use invite will see
// exactly one success; the rest receive ErrInviteUsed. When kind is non-empty it
// must match the invite's kind. usedBy is the id of the account created/joined.
func (s *InviteService) ConsumeInvite(ctx context.Context, plaintext, kind string, usedBy int64) (*Invite, error) {
	tokenHash := hashAPIToken(plaintext)
	inv, err := s.getByHash(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	if kind != "" && inv.Kind != kind {
		return nil, ErrInviteKindMismatch
	}
	now := time.Now()
	if err := inv.checkUsable(now); err != nil {
		return nil, err
	}

	res, err := s.execUsersWrite(ctx, 10*time.Second,
		`UPDATE invites
		 SET use_count = use_count + 1,
		     used_at = COALESCE(used_at, ?),
		     used_by = ?
		 WHERE token_hash = ?
		   AND revoked = 0
		   AND (expires_at > ? OR (kind = ? AND expires_at IS NULL))
		   AND (max_uses = 0 OR use_count < max_uses)`,
		now.Unix(), usedBy, tokenHash, now.Unix(), InviteKindAdminRegistration,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to consume invite: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Lost a race, or state changed between load and update. Re-read to
		// report the precise reason.
		if fresh, ferr := s.getByHash(ctx, tokenHash); ferr == nil {
			if cerr := fresh.checkUsable(time.Now()); cerr != nil {
				return nil, cerr
			}
		}
		return nil, ErrInviteUsed
	}

	inv.UseCount++
	if inv.UsedAt == nil {
		inv.UsedAt = &now
	}
	inv.UsedBy = usedBy
	return inv, nil
}

// AcceptOrgInvite atomically verifies the recipient, consumes the one-time
// invitation, and creates the organization membership.
func (s *InviteService) AcceptOrgInvite(ctx context.Context, plaintext string, userID int64, email string) (*Invite, error) {
	tokenHash := hashAPIToken(plaintext)
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	now := time.Now()
	var accepted Invite
	err := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var orgID sql.NullInt64
		var createdAt int64
		var expiresAt sql.NullInt64
		var revoked int64
		var usedAt, usedBy sql.NullInt64
		if err := tx.QueryRowContext(ctx,
			`SELECT id, kind, username, email, org_id, role, created_by, created_at, expires_at,
			        max_uses, use_count, revoked, used_at, used_by
			 FROM invites WHERE token_hash = ?`, tokenHash,
		).Scan(&accepted.ID, &accepted.Kind, &accepted.Username, &accepted.Email, &orgID, &accepted.Role, &accepted.CreatedBy,
			&createdAt, &expiresAt, &accepted.MaxUses, &accepted.UseCount, &revoked, &usedAt, &usedBy); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInviteInvalid
			}
			return fmt.Errorf("load organization invite: %w", err)
		}
		accepted.OrgID = orgID.Int64
		accepted.CreatedAt = time.Unix(createdAt, 0)
		if expiresAt.Valid {
			accepted.ExpiresAt = time.Unix(expiresAt.Int64, 0)
			accepted.HasExpiry = true
		}
		accepted.Revoked = revoked != 0
		accepted.UsedBy = usedBy.Int64
		if usedAt.Valid {
			used := time.Unix(usedAt.Int64, 0)
			accepted.UsedAt = &used
		}
		if accepted.Kind != InviteKindOrgMembership || accepted.OrgID <= 0 {
			return ErrInviteKindMismatch
		}
		if err := accepted.checkUsable(now); err != nil {
			return err
		}
		var accountEmail string
		var emailVerified bool
		if err := tx.QueryRowContext(ctx, `SELECT email, email_verified FROM users WHERE id = ?`, userID).Scan(&accountEmail, &emailVerified); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInviteEmailMismatch
			}
			return fmt.Errorf("load invite recipient account: %w", err)
		}
		if !emailVerified || !strings.EqualFold(strings.TrimSpace(accountEmail), strings.TrimSpace(accepted.Email)) || !strings.EqualFold(normalizedEmail, strings.TrimSpace(accepted.Email)) {
			return ErrInviteEmailMismatch
		}
		var membershipID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM org_members WHERE org_id=? AND user_id=?`, accepted.OrgID, userID).Scan(&membershipID); err == nil {
			return ErrInviteAlreadyMember
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check organization membership: %w", err)
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE invites SET use_count=use_count+1, used_at=COALESCE(used_at, ?), used_by=?
			 WHERE token_hash=? AND revoked=0 AND expires_at>? AND (max_uses=0 OR use_count<max_uses)`,
			now.Unix(), userID, tokenHash, now.Unix())
		if err != nil {
			return fmt.Errorf("consume organization invite: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil {
			return fmt.Errorf("check consumed organization invite: %w", err)
		} else if changed != 1 {
			return ErrInviteUsed
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)`,
			accepted.OrgID, userID, accepted.Role, now); err != nil {
			return fmt.Errorf("create organization membership: %w", err)
		}
		accepted.JoinedAt = now.UTC()
		accepted.UseCount++
		accepted.UsedBy = userID
		accepted.UsedAt = &now
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &accepted, nil
}

// RevokeInvite marks a specific invite revoked so it can no longer be consumed.
func (s *InviteService) RevokeInvite(ctx context.Context, id int64) error {
	_, err := s.execUsersWrite(ctx, 10*time.Second,
		`UPDATE invites SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to revoke invite: %w", err)
	}
	return nil
}

// DiscardUnsentOrgInvite removes an invitation that could not be delivered.
// Organization membership invitations are never persisted without successful
// synchronous email delivery.
func (s *InviteService) DiscardUnsentOrgInvite(ctx context.Context, id int64) error {
	result, err := s.execUsersWrite(ctx, 10*time.Second,
		`DELETE FROM invites WHERE id = ? AND kind = ? AND use_count = 0`, id, InviteKindOrgMembership)
	if err != nil {
		return fmt.Errorf("discard undelivered organization invite: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("check discarded organization invite: %w", err)
	} else if affected != 1 {
		return ErrInviteUsed
	}
	return nil
}

// GetInviteByID returns a stored invite by its numeric identifier.
func (s *InviteService) GetInviteByID(ctx context.Context, id int64) (*Invite, error) {
	var (
		inv       Invite
		orgID     sql.NullInt64
		createdAt int64
		expiresAt sql.NullInt64
		revoked   int64
		usedAt    sql.NullInt64
		usedBy    sql.NullInt64
	)
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT id, kind, username, email, org_id, role, created_by, created_at, expires_at,
		        max_uses, use_count, revoked, used_at, used_by
		 FROM invites WHERE id = ?`, id).
		Scan(&inv.ID, &inv.Kind, &inv.Username, &inv.Email, &orgID, &inv.Role, &inv.CreatedBy,
			&createdAt, &expiresAt, &inv.MaxUses, &inv.UseCount, &revoked, &usedAt, &usedBy)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load invite: %w", err)
	}
	inv.OrgID = orgID.Int64
	inv.CreatedAt = time.Unix(createdAt, 0)
	if expiresAt.Valid {
		inv.ExpiresAt = time.Unix(expiresAt.Int64, 0)
		inv.HasExpiry = true
	}
	inv.Revoked = revoked != 0
	if usedAt.Valid {
		usedAtTime := time.Unix(usedAt.Int64, 0)
		inv.UsedAt = &usedAtTime
	}
	inv.UsedBy = usedBy.Int64
	return &inv, nil
}

// RevokeUnusedByKind revokes every not-yet-consumed invite of a given kind.
// Used when a registration/org-creation mode changes to "disabled", which must
// invalidate outstanding invite links (PART 34/35). Returns the count revoked.
func (s *InviteService) RevokeUnusedByKind(ctx context.Context, kind string) (int64, error) {
	res, err := s.execUsersWrite(ctx, 60*time.Second,
		`UPDATE invites SET revoked = 1 WHERE kind = ? AND revoked = 0 AND use_count = 0`, kind)
	if err != nil {
		return 0, fmt.Errorf("failed to revoke invites: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CleanupExpired deletes invites whose expiry has passed. Invoked by the
// scheduler's token-cleanup task. Returns the number of rows removed.
func (s *InviteService) CleanupExpired(ctx context.Context) (int64, error) {
	res, err := s.execUsersWrite(ctx, 60*time.Second,
		`DELETE FROM invites WHERE expires_at < ?`, time.Now().Unix())
	if err != nil {
		return 0, fmt.Errorf("failed to clean up expired invites: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListInvitesByKind returns non-revoked, unexpired invites of a kind, newest
// first, for admin display. org scoping is applied when orgID > 0.
func (s *InviteService) ListInvitesByKind(ctx context.Context, kind string, orgID int64) ([]*Invite, error) {
	expiryFilter := `expires_at > ?`
	if kind == InviteKindAdminRegistration {
		expiryFilter = `(expires_at IS NULL OR expires_at > ?)`
	}
	query := `SELECT id, kind, username, email, org_id, role, created_by, created_at, expires_at,
	                 max_uses, use_count, revoked, used_at, used_by
	          FROM invites WHERE kind = ? AND revoked = 0 AND ` + expiryFilter
	args := []any{kind, time.Now().Unix()}
	if orgID > 0 {
		query += ` AND org_id = ?`
		args = append(args, orgID)
	}
	query += ` ORDER BY created_at DESC`

	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list invites: %w", err)
	}
	var invites []*Invite
	for rows.Next() {
		var (
			inv       Invite
			orgIDCol  sql.NullInt64
			createdAt int64
			expiresAt sql.NullInt64
			revoked   int64
			usedAt    sql.NullInt64
			usedBy    sql.NullInt64
		)
		if err := rows.Scan(&inv.ID, &inv.Kind, &inv.Username, &inv.Email, &orgIDCol, &inv.Role,
			&inv.CreatedBy, &createdAt, &expiresAt, &inv.MaxUses, &inv.UseCount,
			&revoked, &usedAt, &usedBy); err != nil {
			return nil, fmt.Errorf("failed to scan invite: %w", errors.Join(err, rows.Close()))
		}
		inv.OrgID = orgIDCol.Int64
		inv.CreatedAt = time.Unix(createdAt, 0)
		if expiresAt.Valid {
			inv.ExpiresAt = time.Unix(expiresAt.Int64, 0)
			inv.HasExpiry = true
		}
		inv.Revoked = revoked != 0
		if usedAt.Valid {
			t := time.Unix(usedAt.Int64, 0)
			inv.UsedAt = &t
		}
		inv.UsedBy = usedBy.Int64
		invites = append(invites, &inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate invites: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close invite rows: %w", err)
	}
	return invites, nil
}

// ListInviteHistoryByKind returns every invite of a kind so operators can see
// active, used, expired, and revoked creation codes without exposing hashes.
func (s *InviteService) ListInviteHistoryByKind(ctx context.Context, kind string) ([]*Invite, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id, kind, username, email, org_id, role, label, created_by, created_at, expires_at, max_uses, use_count, revoked, used_at, used_by FROM invites WHERE kind=? ORDER BY created_at DESC`, kind)
	if err != nil {
		return nil, fmt.Errorf("list invite history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var invites []*Invite
	for rows.Next() {
		var inv Invite
		var orgID sql.NullInt64
		var createdAt int64
		var expiresAt sql.NullInt64
		var revoked int
		var usedAt, usedBy sql.NullInt64
		if err := rows.Scan(&inv.ID, &inv.Kind, &inv.Username, &inv.Email, &orgID, &inv.Role, &inv.Label, &inv.CreatedBy, &createdAt, &expiresAt, &inv.MaxUses, &inv.UseCount, &revoked, &usedAt, &usedBy); err != nil {
			return nil, fmt.Errorf("scan invite history: %w", err)
		}
		inv.OrgID = orgID.Int64
		inv.CreatedAt = time.Unix(createdAt, 0).UTC()
		if expiresAt.Valid {
			inv.ExpiresAt = time.Unix(expiresAt.Int64, 0).UTC()
			inv.HasExpiry = true
		}
		inv.Revoked = revoked != 0
		if usedAt.Valid {
			value := time.Unix(usedAt.Int64, 0).UTC()
			inv.UsedAt = &value
		}
		inv.UsedBy = usedBy.Int64
		invites = append(invites, &inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate invite history: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close invite history: %w", err)
	}
	return invites, nil
}

// ListInviteHistoryByCreator returns invite history owned by one administrator.
func (s *InviteService) ListInviteHistoryByCreator(ctx context.Context, kind string, creatorID int64) ([]*Invite, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id, kind, created_by, created_at, expires_at, max_uses, use_count, revoked, used_at, used_by FROM invites WHERE kind=? AND created_by=? ORDER BY created_at DESC`, kind, creatorID)
	if err != nil {
		return nil, fmt.Errorf("list owned invite history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	invites := make([]*Invite, 0)
	for rows.Next() {
		var invite Invite
		var createdAt int64
		var expiresAt sql.NullInt64
		var revoked int
		var usedAt, usedBy sql.NullInt64
		if err := rows.Scan(&invite.ID, &invite.Kind, &invite.CreatedBy, &createdAt, &expiresAt, &invite.MaxUses, &invite.UseCount, &revoked, &usedAt, &usedBy); err != nil {
			return nil, fmt.Errorf("scan owned invite history: %w", err)
		}
		invite.CreatedAt = time.Unix(createdAt, 0).UTC()
		if expiresAt.Valid {
			invite.ExpiresAt = time.Unix(expiresAt.Int64, 0).UTC()
			invite.HasExpiry = true
		}
		invite.Revoked = revoked != 0
		if usedAt.Valid {
			value := time.Unix(usedAt.Int64, 0).UTC()
			invite.UsedAt = &value
		}
		invite.UsedBy = usedBy.Int64
		invites = append(invites, &invite)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate owned invite history: %w", err)
	}
	return invites, nil
}

// RevokeInviteByCreator revokes an invite only when it belongs to the creator.
func (s *InviteService) RevokeInviteByCreator(ctx context.Context, id int64, kind string, creatorID int64) error {
	result, err := s.execUsersWrite(ctx, 10*time.Second, `UPDATE invites SET revoked=1 WHERE id=? AND kind=? AND created_by=?`, id, kind, creatorID)
	if err != nil {
		return fmt.Errorf("revoke owned invite: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check owned invite revocation: %w", err)
	}
	if changed != 1 {
		return ErrInviteInvalid
	}
	return nil
}

// RevokeInviteByKind revokes one invite only when it belongs to the requested
// invite flow.
func (s *InviteService) RevokeInviteByKind(ctx context.Context, id int64, kind string) error {
	result, err := s.execUsersWrite(ctx, 10*time.Second, `UPDATE invites SET revoked=1 WHERE id=? AND kind=? AND revoked=0`, id, kind)
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check invite revocation: %w", err)
	}
	if changed == 0 {
		return ErrInviteInvalid
	}
	return nil
}
