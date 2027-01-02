package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/validate"
)

// ErrAlreadyMember is returned when adding a user who already belongs to the
// organization. The invite-acceptance flow treats this as a benign outcome.
var ErrAlreadyMember = errors.New("user is already a member of this organization")

var ErrMemberAccountUnavailable = errors.New("member account is unavailable")

var ErrOrgSessionNotFound = errors.New("organization session not found")

var ErrOrgSessionOwnerProtected = errors.New("organization owner session cannot be ended by an admin")

var ErrInsufficientOrgRole = errors.New("insufficient organization role")

var ErrModerationOrgNotFound = errors.New("moderated organization not found")

var ErrModerationOrgDeleted = errors.New("moderated organization is deleted")

// OrgService handles organization operations
type OrgService struct {
	store               *store.Store
	defaultTokenTTL     time.Duration
	maxTokenTTL         time.Duration
	defaultVisibility   string
	defaultMemberRole   string
	defaultRequire2FA   bool
	defaultAllowInvites bool
}

func (s *OrgService) execUsersWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWrite()
	return s.store.UsersDB.ExecContext(writeCtx, query, args...)
}

// OrgPreferences stores member, visibility, and notification settings for one organization.
type OrgPreferences struct {
	OrgID             int64  `json:"-"`
	DefaultMemberRole string `json:"default_role"`
	Require2FA        bool   `json:"require_2fa"`
	AllowInvites      bool   `json:"allow_invites"`
	ShowMembers       bool   `json:"show_members"`
	ShowActivity      bool   `json:"show_activity"`
	NotifyNewMember   bool   `json:"notify_new_member"`
	NotifyMemberLeave bool   `json:"notify_member_leave"`
}

// OrgEmailPreferences stores organization notification delivery choices.
type OrgEmailPreferences struct {
	UseOwnerEmail         bool `json:"use_owner_email"`
	NotifyNewMember       bool `json:"notify_new_member"`
	NotifyMemberLeave     bool `json:"notify_member_leave"`
	NotifyRoleChange      bool `json:"notify_role_change"`
	NotifyTokenActivity   bool `json:"notify_token_activity"`
	NotifyActivitySummary bool `json:"notify_activity_summary"`
	NotifyBilling         bool `json:"notify_billing"`
}

// GetOrgEmailPreferences returns persisted organization notification choices.
func (s *OrgService) GetOrgEmailPreferences(ctx context.Context, orgID int64) (*OrgEmailPreferences, error) {
	if _, err := s.GetOrCreateOrgPreferences(ctx, orgID); err != nil {
		return nil, err
	}
	prefs := &OrgEmailPreferences{}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT use_owner_email, notify_new_member, notify_member_leave, notify_role_change, notify_token_activity, notify_activity_summary, notify_billing FROM org_preferences WHERE org_id = ?`, orgID).Scan(
		&prefs.UseOwnerEmail, &prefs.NotifyNewMember, &prefs.NotifyMemberLeave, &prefs.NotifyRoleChange, &prefs.NotifyTokenActivity, &prefs.NotifyActivitySummary, &prefs.NotifyBilling,
	)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("load organization email preferences: %w", err)
	}
	return prefs, nil
}

// UpdateOrgEmailPreferences replaces all organization notification choices.
func (s *OrgService) UpdateOrgEmailPreferences(ctx context.Context, orgID int64, prefs OrgEmailPreferences) error {
	if _, err := s.GetOrCreateOrgPreferences(ctx, orgID); err != nil {
		return err
	}
	_, err := s.execUsersWrite(ctx, `UPDATE org_preferences SET use_owner_email = ?, notify_new_member = ?, notify_member_leave = ?, notify_role_change = ?, notify_token_activity = ?, notify_activity_summary = ?, notify_billing = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?`,
		prefs.UseOwnerEmail, prefs.NotifyNewMember, prefs.NotifyMemberLeave, prefs.NotifyRoleChange, prefs.NotifyTokenActivity, prefs.NotifyActivitySummary, prefs.NotifyBilling, orgID)
	if err != nil {
		return fmt.Errorf("update organization email preferences: %w", err)
	}
	return nil
}

// SetOrgPreferenceDefaults applies server defaults to organizations created
// after startup and to preferences lazily initialized for older organizations.
func (s *OrgService) SetOrgPreferenceDefaults(role string, require2FA, allowInvites bool) {
	if role != "member" && role != "admin" {
		role = "member"
	}
	s.defaultMemberRole = role
	s.defaultRequire2FA = require2FA
	s.defaultAllowInvites = allowInvites
}

// GetOrCreateOrgPreferences returns the persisted settings, creating one row
// from server defaults when an older organization has no preferences yet.
func (s *OrgService) GetOrCreateOrgPreferences(ctx context.Context, orgID int64) (*OrgPreferences, error) {
	read := func() (*OrgPreferences, error) {
		prefs := &OrgPreferences{OrgID: orgID}
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		defer cancelQuery()
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT default_member_role, require_2fa, allow_invites, show_members, show_activity, notify_new_member, notify_member_leave FROM org_preferences WHERE org_id = ?`, orgID).Scan(
			&prefs.DefaultMemberRole, &prefs.Require2FA, &prefs.AllowInvites, &prefs.ShowMembers, &prefs.ShowActivity, &prefs.NotifyNewMember, &prefs.NotifyMemberLeave,
		)
		if err != nil {
			return nil, err
		}
		return prefs, nil
	}
	prefs, err := read()
	if err == nil {
		return prefs, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load organization preferences: %w", err)
	}
	insert := `INSERT INTO org_preferences (org_id, default_member_role, require_2fa, allow_invites) VALUES (?, ?, ?, ?)`
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, insert, orgID, s.defaultMemberRole, s.defaultRequire2FA, s.defaultAllowInvites)
		return err
	})
	if err != nil {
		prefs, readErr := read()
		if readErr == nil {
			return prefs, nil
		}
		return nil, fmt.Errorf("create organization preferences: %w", errors.Join(err, readErr))
	}
	prefs, err = read()
	if err != nil {
		return nil, fmt.Errorf("read initialized organization preferences: %w", err)
	}
	return prefs, nil
}

// UpdateOrgPreferences saves the editable member defaults for an organization.
func (s *OrgService) UpdateOrgPreferences(ctx context.Context, orgID int64, defaultRole string, require2FA bool) error {
	if defaultRole != "member" && defaultRole != "admin" {
		return fmt.Errorf("invalid default organization member role")
	}
	if _, err := s.GetOrCreateOrgPreferences(ctx, orgID); err != nil {
		return err
	}
	if _, err := s.execUsersWrite(ctx, `UPDATE org_preferences SET default_member_role = ?, require_2fa = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?`, defaultRole, require2FA, orgID); err != nil {
		return fmt.Errorf("update organization preferences: %w", err)
	}
	return nil
}

// OrgEmailSettings contains only the public email state for an organization.
type OrgEmailSettings struct {
	Email    string
	Verified bool
	Pending  bool
}

func (s *OrgService) GetOrgEmailSettings(ctx context.Context, orgID int64) (OrgEmailSettings, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var settings OrgEmailSettings
	var email sql.NullString
	var pending sql.NullString
	var verified bool
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT org_email, org_email_verified, org_email_pending FROM organizations WHERE id = ?`, orgID).Scan(&email, &verified, &pending)
	if err != nil {
		return settings, fmt.Errorf("load organization email settings: %w", err)
	}
	settings.Email, settings.Verified, settings.Pending = email.String, verified, pending.Valid && pending.String != ""
	return settings, nil
}

func (s *OrgService) BeginOrgEmailVerification(ctx context.Context, orgID int64, email, tokenHash string, expiresAt time.Time) error {
	_, err := s.execUsersWrite(ctx, `UPDATE organizations SET org_email_pending = ?, org_email_token_hash = ?, org_email_token_expires_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, email, tokenHash, expiresAt.UTC().Format(time.RFC3339Nano), orgID)
	if err != nil {
		return fmt.Errorf("save organization email verification: %w", err)
	}
	return nil
}

func (s *OrgService) VerifyOrgEmail(ctx context.Context, tokenHash string, now time.Time) (int64, error) {
	var orgID int64
	err := s.store.Write(ctx, store.UsersRole, func(tx *sql.Tx) error {
		var pending, expiry string
		if err := tx.QueryRowContext(ctx, `SELECT id, org_email_pending, org_email_token_expires_at FROM organizations WHERE org_email_token_hash = ?`, tokenHash).Scan(&orgID, &pending, &expiry); err != nil {
			return fmt.Errorf("invalid organization email verification: %w", err)
		}
		expiresAt, err := time.Parse(time.RFC3339Nano, expiry)
		if err != nil || !now.Before(expiresAt) || pending == "" {
			return errors.New("invalid organization email verification")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organizations SET org_email = org_email_pending, org_email_verified = 1, org_email_pending = NULL, org_email_token_hash = NULL, org_email_token_expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, orgID); err != nil {
			return fmt.Errorf("apply organization email verification: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("verify organization email: %w", err)
	}
	return orgID, nil
}

func (s *OrgService) OrgEmailVerificationValid(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var pending, expiry string
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT org_email_pending, org_email_token_expires_at FROM organizations WHERE org_email_token_hash = ?`, tokenHash).Scan(&pending, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("load organization email verification: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiry)
	return err == nil && pending != "" && now.Before(expiresAt), nil
}

// NewOrgService creates a new organization service
func NewOrgService(st *store.Store) *OrgService {
	return &OrgService{
		store:               st,
		defaultVisibility:   "public",
		defaultMemberRole:   "member",
		defaultAllowInvites: true,
	}
}

// SetDefaultVisibility applies the configured visibility to new organizations.
func (s *OrgService) SetDefaultVisibility(visibility string) {
	if visibility == "private" {
		s.defaultVisibility = visibility
		return
	}
	s.defaultVisibility = "public"
}

// SetTokenExpiryPolicy applies the shared API-token default and maximum to
// organization-owned tokens.
func (s *OrgService) SetTokenExpiryPolicy(defaultExpiry, maxExpiry time.Duration) {
	s.defaultTokenTTL = defaultExpiry
	s.maxTokenTTL = maxExpiry
}

// Organization represents an organization
type Organization struct {
	ID          int64
	Name        string
	Slug        string
	OwnerID     int64
	Description string
	Website     string
	Location    string
	Visibility  string
	AvatarType  string  `json:"-"`
	AvatarURL   *string `json:"-"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// OrganizationSummary contains only fields safe for server-admin moderation lists.
type OrganizationSummary struct {
	ID          int64
	Name        string
	Slug        string
	OwnerID     int64
	Visibility  string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	MemberCount int
}

// ModerationOrganization contains only the organization fields exposed to server admins.
type ModerationOrganization struct {
	ID          int64      `json:"id"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	Visibility  string     `json:"visibility"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
	Description string     `json:"description,omitempty"`
	OwnerID     int64      `json:"owner_id,omitempty"`
	MemberCount int        `json:"member_count"`
}

// OrgMember represents an organization member
type OrgMember struct {
	ID       int64
	OrgID    int64
	UserID   int64
	Role     string
	JoinedAt time.Time
}

// CreateOrganization creates a new organization
func (s *OrgService) CreateOrganization(ctx context.Context, userID int64, name, slug string) (*Organization, error) {
	slug = validate.NormalizeNameCandidate(slug)
	// Generate slug if not provided
	if slug == "" {
		slug = generateSlug(name)
	}

	// Validate slug format
	if !isValidSlug(slug) {
		return nil, fmt.Errorf("invalid organization slug")
	}

	// Enforce the shared username/org-slug namespace: the slug must not already
	// exist as a username OR an org slug (AI.md "Global uniqueness").
	if err := CheckNameAvailable(ctx, s.store, slug); err != nil {
		if errors.Is(err, ErrNameTaken) || errors.Is(err, ErrNameReserved) {
			return nil, fmt.Errorf("organization slug already exists")
		}
		return nil, err
	}

	// Insert the organization and its owner membership in a single
	// transaction so a failure mid-way cannot leave an orphaned org with
	// no owner (and a permanently-taken slug).
	query := `INSERT INTO organizations (name, slug, owner_id, visibility, created_at, updated_at)
	          VALUES (?, ?, ?, ?, ?, ?)`
	var orgID int64
	err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, name, slug, userID, s.defaultVisibility, time.Now(), time.Now())
		if err != nil {
			return fmt.Errorf("failed to create organization: %w", err)
		}
		orgID, err = result.LastInsertId()
		if err != nil {
			return fmt.Errorf("failed to get org ID: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO org_preferences (org_id, default_member_role, require_2fa, allow_invites) VALUES (?, ?, ?, ?)`, orgID, s.defaultMemberRole, s.defaultRequire2FA, s.defaultAllowInvites); err != nil {
			return fmt.Errorf("failed to initialize organization preferences: %w", err)
		}
		memberQuery := `INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)`
		if _, err = tx.ExecContext(ctx, memberQuery, orgID, userID, time.Now()); err != nil {
			return fmt.Errorf("failed to add owner as member: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Return created organization
	org := &Organization{
		ID:         orgID,
		Name:       name,
		Slug:       slug,
		OwnerID:    userID,
		Visibility: s.defaultVisibility,
		AvatarType: "gravatar",
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}

	return org, nil
}

// CountOwnedOrgs returns how many organizations the given user owns. Used to
// enforce the per-user creation limit (PART 35, max_per_user).
func (s *OrgService) CountOwnedOrgs(ctx context.Context, userID int64) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	err := s.store.UsersDB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM organizations WHERE owner_id = ?", userID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count owned organizations: %w", err)
	}
	return count, nil
}

// GetUserOrganizations gets all organizations for a user
func (s *OrgService) GetUserOrganizations(ctx context.Context, userID int64) ([]*Organization, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT o.id, o.name, o.slug, o.owner_id, o.created_at, o.updated_at
	          FROM organizations o
	          JOIN org_members m ON o.id = m.org_id
	          WHERE m.user_id = ?
	          ORDER BY o.created_at DESC`

	rows, err := s.store.UsersDB.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query organizations: %w", err)
	}

	var orgs []*Organization
	for rows.Next() {
		var org Organization
		err := rows.Scan(&org.ID, &org.Name, &org.Slug, &org.OwnerID, &org.CreatedAt, &org.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan organization: %w", errors.Join(err, rows.Close()))
		}
		orgs = append(orgs, &org)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close organization rows: %w", err)
	}
	return orgs, nil
}

// OrgSummary is an organization plus the requesting user's role and the
// org's total member count, fetched in one query to avoid N+1 lookups.
type OrgSummary struct {
	Organization
	Role        string
	MemberCount int
}

// GetUserOrganizationsWithSummary returns every organization the user
// belongs to, along with their role and the org's member count, in a
// single query (a per-org member-count/role subquery would be N+1).
func (s *OrgService) GetUserOrganizationsWithSummary(ctx context.Context, userID int64) ([]*OrgSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT o.id, o.name, o.slug, o.owner_id, o.created_at, o.updated_at, m.role,
	                 (SELECT COUNT(*) FROM org_members WHERE org_id = o.id) AS member_count
	          FROM organizations o
	          JOIN org_members m ON o.id = m.org_id
	          WHERE m.user_id = ?
	          ORDER BY o.created_at DESC`

	rows, err := s.store.UsersDB.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query organizations: %w", err)
	}

	var summaries []*OrgSummary
	for rows.Next() {
		var sum OrgSummary
		if err := rows.Scan(&sum.ID, &sum.Name, &sum.Slug, &sum.OwnerID, &sum.CreatedAt, &sum.UpdatedAt,
			&sum.Role, &sum.MemberCount); err != nil {
			return nil, fmt.Errorf("failed to scan organization summary: %w", errors.Join(err, rows.Close()))
		}
		summaries = append(summaries, &sum)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("organization summary row iteration failed: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close organization summary rows: %w", err)
	}
	return summaries, nil
}

// GetUserPublicOrganizations returns only public memberships for public-profile display.
func (s *OrgService) GetUserPublicOrganizations(ctx context.Context, userID int64) ([]*OrgSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT o.id, o.name, o.slug, o.owner_id, o.created_at, o.updated_at, m.role,
	                 (SELECT COUNT(*) FROM org_members WHERE org_id = o.id) AS member_count
	          FROM organizations o
	          JOIN org_members m ON o.id = m.org_id
	          WHERE m.user_id = ? AND o.visibility = 'public'
	          ORDER BY o.created_at DESC`
	rows, err := s.store.UsersDB.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query public organization memberships: %w", err)
	}
	var summaries []*OrgSummary
	for rows.Next() {
		var summary OrgSummary
		if err := rows.Scan(&summary.ID, &summary.Name, &summary.Slug, &summary.OwnerID, &summary.CreatedAt, &summary.UpdatedAt, &summary.Role, &summary.MemberCount); err != nil {
			return nil, fmt.Errorf("failed to scan public organization membership: %w", errors.Join(err, rows.Close()))
		}
		summaries = append(summaries, &summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("public organization membership iteration failed: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close public organization rows: %w", err)
	}
	return summaries, nil
}

// ListForModeration returns safe organization summaries for server-admin views.
func (s *OrgService) ListForModeration(ctx context.Context, limit int) ([]OrganizationSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if limit < 1 || limit > 100 {
		limit = 100
	}
	rows, err := s.store.UsersDB.QueryContext(ctx, `
		SELECT o.id, o.name, o.slug, o.owner_id, o.visibility, o.status, o.created_at, o.updated_at,
		       (SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id)
		FROM organizations o ORDER BY o.created_at DESC, o.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list organizations for moderation: %w", err)
	}
	var organizations []OrganizationSummary
	for rows.Next() {
		var organization OrganizationSummary
		if err := rows.Scan(&organization.ID, &organization.Name, &organization.Slug, &organization.OwnerID, &organization.Visibility, &organization.Status, &organization.CreatedAt, &organization.UpdatedAt, &organization.MemberCount); err != nil {
			return nil, fmt.Errorf("scan organization moderation row: %w", errors.Join(err, rows.Close()))
		}
		organizations = append(organizations, organization)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organization moderation rows: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close organization moderation rows: %w", err)
	}
	return organizations, nil
}

// ListModerationPage returns cursor-paginated, privacy-filtered organization data.
func (s *OrgService) ListModerationPage(ctx context.Context, cursorID int64, limit int, status, query string) ([]ModerationOrganization, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if limit < 1 || limit > 100 {
		limit = 50
	}
	query = strings.TrimSpace(strings.ToLower(query))
	query = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
	rows, err := s.store.UsersDB.QueryContext(ctx, `
		SELECT o.id, o.slug, o.name, o.visibility, o.status, o.created_at,
		       (SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id)
		FROM organizations o
		WHERE (? = 0 OR o.id < ?)
		  AND (? = '' OR o.status = ?)
		  AND (? = '' OR lower(o.slug) LIKE ? ESCAPE '\' OR lower(o.name) LIKE ? ESCAPE '\')
		ORDER BY o.id DESC LIMIT ?`,
		cursorID, cursorID, status, status, query, query+"%", query+"%", limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("list moderated organizations: %w", err)
	}
	items := make([]ModerationOrganization, 0, limit+1)
	for rows.Next() {
		var item ModerationOrganization
		if err := rows.Scan(&item.ID, &item.Slug, &item.Name, &item.Visibility, &item.Status, &item.CreatedAt, &item.MemberCount); err != nil {
			return nil, false, fmt.Errorf("scan moderated organization: %w", errors.Join(err, rows.Close()))
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate moderated organizations: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, false, fmt.Errorf("close moderated organization rows: %w", err)
	}
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	return items, hasMore, nil
}

// GetModerationOrganization returns aggregate details without member data.
func (s *OrgService) GetModerationOrganization(ctx context.Context, slug string) (*ModerationOrganization, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var item ModerationOrganization
	err := s.store.UsersDB.QueryRowContext(ctx, `
		SELECT o.id, o.slug, o.name, o.visibility, o.status, o.created_at, o.updated_at,
		       o.description, o.owner_id,
		       (SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id)
		FROM organizations o WHERE o.slug=?`, slug).Scan(
		&item.ID, &item.Slug, &item.Name, &item.Visibility, &item.Status, &item.CreatedAt,
		&item.UpdatedAt, &item.Description, &item.OwnerID, &item.MemberCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrModerationOrgNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get moderated organization: %w", err)
	}
	return &item, nil
}

// SetModerationStatus idempotently enables or disables an organization.
func (s *OrgService) SetModerationStatus(ctx context.Context, slug, status string, adminID int64) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("invalid organization status")
	}
	result, err := s.execUsersWrite(ctx, `
		UPDATE organizations SET status=?,
		 disabled_at=CASE WHEN ?='disabled' THEN COALESCE(disabled_at, CURRENT_TIMESTAMP) ELSE NULL END,
		 disabled_by=CASE WHEN ?='disabled' THEN COALESCE(disabled_by, ?) ELSE NULL END,
		 updated_at=CURRENT_TIMESTAMP
		WHERE slug=? AND status!='deleted'`, status, status, status, adminID, slug)
	if err != nil {
		return fmt.Errorf("update organization moderation status: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed == 0 {
		var current string
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT status FROM organizations WHERE slug=?`, slug).Scan(&current)
		cancelQuery()
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrModerationOrgNotFound
			}
			return fmt.Errorf("check moderated organization: %w", err)
		}
		if current == status {
			return nil
		}
		return ErrModerationOrgDeleted
	}
	return nil
}

// SoftDeleteForModeration immediately hides the organization and starts retention.
func (s *OrgService) SoftDeleteForModeration(ctx context.Context, slug string) (time.Time, error) {
	var id int64
	var status string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id, status FROM organizations WHERE slug=?`, slug).Scan(&id, &status)
	cancelQuery()
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, ErrModerationOrgNotFound
		}
		return time.Time{}, fmt.Errorf("load organization for deletion: %w", err)
	}
	if status == "deleted" {
		return time.Time{}, ErrModerationOrgDeleted
	}
	deletedAt := time.Now().UTC()
	result, err := s.execUsersWrite(ctx, `UPDATE organizations SET status='deleted', deleted_at=?, updated_at=? WHERE id=? AND status!='deleted'`, deletedAt, deletedAt, id)
	if err != nil {
		return time.Time{}, fmt.Errorf("mark organization deleted: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return time.Time{}, ErrModerationOrgDeleted
	}
	return deletedAt.Add(30 * 24 * time.Hour), nil
}

// PurgeDeletedOrganizations permanently removes organization data after its retention period.
func (s *OrgService) PurgeDeletedOrganizations(ctx context.Context) error {
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id, slug, deleted_at FROM organizations WHERE status='deleted' AND deleted_at IS NOT NULL ORDER BY deleted_at LIMIT 100`)
	if err != nil {
		return fmt.Errorf("list expired deleted organizations: %w", err)
	}
	type expiredOrganization struct {
		id        int64
		slug      string
		deletedAt time.Time
	}
	var expired []expiredOrganization
	for rows.Next() {
		var item expiredOrganization
		if err := rows.Scan(&item.id, &item.slug, &item.deletedAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan expired deleted organization: %w", err)
		}
		if !item.deletedAt.After(cutoff) {
			expired = append(expired, item)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate expired deleted organizations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close expired deleted organization rows: %w", err)
	}
	for _, item := range expired {
		err := s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
			if _, err := tx.ExecContext(ctx, `UPDATE org_audit_log SET slug_snapshot=? WHERE org_id=? AND slug_snapshot=''`, item.slug, item.id); err != nil {
				return nil, fmt.Errorf("snapshot organization audit slug: %w", err)
			}
			changes, err := deleteOrganizationDependentsTx(ctx, s.store, tx, item.id)
			if err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM organizations WHERE id=? AND status='deleted' AND deleted_at=?`, item.id, item.deletedAt); err != nil {
				return nil, fmt.Errorf("delete expired organization: %w", err)
			}
			return changes, nil
		})
		if err != nil {
			return fmt.Errorf("purge expired organization: %w", err)
		}
	}
	return nil
}

// GetOrganizationBySlug gets an organization by slug
func (s *OrgService) GetOrganizationBySlug(ctx context.Context, slug string) (*Organization, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT id, name, slug, owner_id, description, website, location, visibility, avatar_type, avatar_url, created_at, updated_at
	          FROM organizations
		          WHERE slug = ? AND status != 'deleted'`

	var org Organization
	err := s.store.UsersDB.QueryRowContext(ctx, query, slug).Scan(
		&org.ID, &org.Name, &org.Slug, &org.OwnerID,
		&org.Description, &org.Website, &org.Location, &org.Visibility, &org.AvatarType, &org.AvatarURL,
		&org.CreatedAt, &org.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("organization not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query organization: %w", err)
	}

	return &org, nil
}

// GetOrganizationByID loads an organization by its numeric id. Used by the
// invite-acceptance flow, which only knows the org id stored on the invite.
func (s *OrgService) GetOrganizationByID(ctx context.Context, orgID int64) (*Organization, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT id, name, slug, owner_id, description, website, location, visibility, avatar_type, avatar_url, created_at, updated_at
	          FROM organizations
	          WHERE id = ?`

	var org Organization
	err := s.store.UsersDB.QueryRowContext(ctx, query, orgID).Scan(
		&org.ID, &org.Name, &org.Slug, &org.OwnerID,
		&org.Description, &org.Website, &org.Location, &org.Visibility, &org.AvatarType, &org.AvatarURL,
		&org.CreatedAt, &org.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("organization not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query organization: %w", err)
	}

	return &org, nil
}

// OrgProfileUpdate carries the editable General-settings fields (PART 35 Org
// Profile). Slug and owner_id are intentionally excluded — the slug is
// immutable and ownership changes go through TransferOwnership.
type OrgProfileUpdate struct {
	Name        string
	Description string
	Website     string
	Location    string
	Visibility  string
}

// NormalizeOrgVisibility returns the canonical per-org visibility value,
// defaulting anything other than "private" to "public" (PART 35: visibility is
// public by default). This per-org visibility is distinct from the server-level
// org creation mode and must never be conflated with it.
func NormalizeOrgVisibility(v string) string {
	if strings.ToLower(strings.TrimSpace(v)) == "private" {
		return "private"
	}
	return "public"
}

// UpdateOrganization updates an organization's editable General-settings
// fields. Callers must enforce that the actor is an owner or admin (PART 35:
// General settings are editable by Owner and Admin). Field constraints mirror
// the Org Profile table: name 3-40 chars, description <= 500 chars.
func (s *OrgService) UpdateOrganization(ctx context.Context, orgID int64, in OrgProfileUpdate) error {
	name := strings.TrimSpace(in.Name)
	if len(name) < 3 || len(name) > 40 {
		return fmt.Errorf("organization name must be between 3 and 40 characters")
	}
	description := strings.TrimSpace(in.Description)
	if len(description) > 500 {
		return fmt.Errorf("description must be at most 500 characters")
	}
	website := strings.TrimSpace(in.Website)
	if len(website) > 255 {
		return fmt.Errorf("website must be at most 255 characters")
	}
	location := strings.TrimSpace(in.Location)
	if len(location) > 100 {
		return fmt.Errorf("location must be at most 100 characters")
	}
	visibility := NormalizeOrgVisibility(in.Visibility)

	res, err := s.execUsersWrite(ctx,
		`UPDATE organizations
		 SET name = ?, description = ?, website = ?, location = ?, visibility = ?, updated_at = CURRENT_TIMESTAMP
		 WHERE id = ?`,
		name, description, website, location, visibility, orgID,
	)
	if err != nil {
		return fmt.Errorf("failed to update organization: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("organization not found")
	}
	return nil
}

// DeleteOrganization explicitly removes an organization's dependent records
// before the parent row. Callers enforce that the actor is the organization
// owner (PART 35: only the Owner can delete an org).
func (s *OrgService) DeleteOrganization(ctx context.Context, orgID int64) error {
	return s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		changes, err := deleteOrganizationDependentsTx(ctx, s.store, tx, orgID)
		if err != nil {
			return nil, err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM organizations WHERE id=?`, orgID)
		if err != nil {
			return nil, fmt.Errorf("failed to delete organization: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, fmt.Errorf("organization not found")
		}
		return changes, nil
	})
}

func deleteOrganizationDependentsTx(ctx context.Context, st *store.Store, tx *sql.Tx, orgID int64) ([]store.RowEvent, error) {
	var changes []store.RowEvent
	urlIDs := `SELECT id FROM urls WHERE org_id=?`
	for _, table := range []string{"clicks", "click_daily_stats", "qr_codes"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE url_id IN (`+urlIDs+`)`, orgID); err != nil {
			return nil, fmt.Errorf("delete organization URL %s: %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM urls WHERE org_id=?`, orgID); err != nil {
		return nil, fmt.Errorf("delete organization URLs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id IN (SELECT id FROM custom_domains WHERE owner_type='org' AND owner_id=?)`, orgID); err != nil {
		return nil, fmt.Errorf("detach organization domain audit history: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM custom_domains WHERE owner_type='org' AND owner_id=?`, orgID); err != nil {
		return nil, fmt.Errorf("delete organization domains: %w", err)
	}
	for _, target := range []struct {
		table string
		query string
	}{
		{table: "tokens", query: `DELETE FROM tokens WHERE owner_type='org' AND owner_id=?`},
		{table: "org_members", query: `DELETE FROM org_members WHERE org_id=?`},
		{table: "org_preferences", query: `DELETE FROM org_preferences WHERE org_id=?`},
		{table: "invites", query: `DELETE FROM invites WHERE org_id=?`},
	} {
		if target.table == "tokens" {
			events, err := tokenDeleteEvents(ctx, st, tx, `owner_type='org' AND owner_id=?`, orgID)
			if err != nil {
				return nil, err
			}
			changes = append(changes, events...)
		}
		if _, err := tx.ExecContext(ctx, target.query, orgID); err != nil {
			return nil, fmt.Errorf("delete organization %s: %w", target.table, err)
		}
	}
	return changes, nil
}

// GetOrgMembers gets all members of an organization
func (s *OrgService) GetOrgMembers(ctx context.Context, orgID int64) ([]*OrgMember, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT id, org_id, user_id, role, joined_at
	          FROM org_members
	          WHERE org_id = ?
	          ORDER BY joined_at ASC`

	rows, err := s.store.UsersDB.QueryContext(ctx, query, orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to query members: %w", err)
	}

	var members []*OrgMember
	for rows.Next() {
		var member OrgMember
		err := rows.Scan(&member.ID, &member.OrgID, &member.UserID, &member.Role, &member.JoinedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan member: %w", errors.Join(err, rows.Close()))
		}
		members = append(members, &member)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close organization member rows: %w", err)
	}
	return members, nil
}

// OrgMemberDetail joins org_members with users to include the username.
type OrgMemberDetail struct {
	ID       int64
	OrgID    int64
	UserID   int64
	Username string
	Role     string
	JoinedAt time.Time
}

// GetMembersWithUsernames returns org members including their usernames.
func (s *OrgService) GetMembersWithUsernames(ctx context.Context, orgID int64) ([]*OrgMemberDetail, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT m.id, m.org_id, m.user_id, u.username, m.role, m.joined_at
	          FROM org_members m
	          JOIN users u ON u.id = m.user_id
	          WHERE m.org_id = ?
	          ORDER BY m.joined_at ASC`

	rows, err := s.store.UsersDB.QueryContext(ctx, query, orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to query members: %w", err)
	}

	var members []*OrgMemberDetail
	for rows.Next() {
		var m OrgMemberDetail
		if err := rows.Scan(&m.ID, &m.OrgID, &m.UserID, &m.Username, &m.Role, &m.JoinedAt); err != nil {
			return nil, fmt.Errorf("failed to scan member: %w", errors.Join(err, rows.Close()))
		}
		members = append(members, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("member row iteration failed: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close organization member rows: %w", err)
	}
	return members, nil
}

// OrgSessionInfo is non-secret session metadata visible to organization managers.
type OrgSessionInfo struct {
	SessionID  string    `json:"session_id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	CreatedAt  time.Time `json:"created_at"`
	LastActive time.Time `json:"last_seen_at"`
	IPAddress  string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}

func orgSessionHandle(sessionID string) string {
	return hashAPIToken(sessionID)[:24]
}

// ListOrgSessions returns one page of active session metadata for organization members.
func (s *OrgService) ListOrgSessions(ctx context.Context, orgID int64, page, perPage int) ([]OrgSessionInfo, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var total int
	if err := s.store.UsersDB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_sessions s
		JOIN users u ON u.id=s.user_id
		JOIN org_members m ON m.user_id=u.id
		WHERE m.org_id=? AND s.expires_at>?`, orgID, time.Now().Unix()).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count organization sessions: %w", err)
	}
	rows, err := s.store.UsersDB.QueryContext(ctx, `
		SELECT u.id, u.username, s.ip_address, COALESCE(s.user_agent, ''), s.created_at, s.last_active, s.id
		FROM user_sessions s
		JOIN users u ON u.id=s.user_id
		JOIN org_members m ON m.user_id=u.id
		WHERE m.org_id=? AND s.expires_at>?
		ORDER BY s.last_active DESC LIMIT ? OFFSET ?`, orgID, time.Now().Unix(), perPage, (page-1)*perPage)
	if err != nil {
		return nil, 0, fmt.Errorf("query organization sessions: %w", err)
	}
	sessions := make([]OrgSessionInfo, 0, perPage)
	for rows.Next() {
		var session OrgSessionInfo
		var createdAt, lastActive int64
		var rawSessionID string
		if err := rows.Scan(&session.UserID, &session.Username, &session.IPAddress, &session.UserAgent, &createdAt, &lastActive, &rawSessionID); err != nil {
			return nil, total, fmt.Errorf("scan organization session: %w", errors.Join(err, rows.Close()))
		}
		session.SessionID = orgSessionHandle(rawSessionID)
		session.CreatedAt = time.Unix(createdAt, 0).UTC()
		session.LastActive = time.Unix(lastActive, 0).UTC()
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, total, fmt.Errorf("iterate organization sessions: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, total, fmt.Errorf("close organization session rows: %w", err)
	}
	return sessions, total, nil
}

// RevokeOrgSession ends a member's session while protecting the owner account
// from revocation by an organization admin.
func (s *OrgService) RevokeOrgSession(ctx context.Context, orgID, actorID int64, sessionID string) error {
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var ownerID, targetUserID int64
		var actorRole string
		if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM organizations WHERE id=?`, orgID).Scan(&ownerID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrOrgSessionNotFound
			}
			return fmt.Errorf("load organization owner: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT role FROM org_members WHERE org_id=? AND user_id=?`, orgID, actorID).Scan(&actorRole); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrOrgSessionNotFound
			}
			return fmt.Errorf("load organization actor role: %w", err)
		}
		if actorRole != "owner" && actorRole != "admin" {
			return ErrInsufficientOrgRole
		}
		rows, err := tx.QueryContext(ctx, `SELECT s.id, s.user_id FROM user_sessions s JOIN org_members m ON m.user_id=s.user_id WHERE m.org_id=? AND s.expires_at>?`, orgID, time.Now().Unix())
		if err != nil {
			return fmt.Errorf("load organization sessions: %w", err)
		}
		var targetSessionID string
		for rows.Next() {
			var candidateID string
			var candidateUserID int64
			if err := rows.Scan(&candidateID, &candidateUserID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan organization sessions: %w", err)
			}
			if orgSessionHandle(candidateID) == sessionID {
				if targetSessionID != "" {
					_ = rows.Close()
					return ErrOrgSessionNotFound
				}
				targetSessionID = candidateID
				targetUserID = candidateUserID
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate organization sessions: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close organization sessions: %w", err)
		}
		if targetSessionID == "" {
			return ErrOrgSessionNotFound
		}
		if targetUserID == ownerID && actorID != ownerID {
			return ErrOrgSessionOwnerProtected
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE id=? AND user_id=?`, targetSessionID, targetUserID); err != nil {
			return fmt.Errorf("delete organization member session: %w", err)
		}
		return nil
	})
}

// IsMember checks if a user is a member of an organization
func (s *OrgService) IsMember(ctx context.Context, orgID, userID int64) (bool, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	query := `SELECT m.role FROM org_members m JOIN organizations o ON o.id=m.org_id WHERE m.org_id = ? AND m.user_id = ? AND o.status='active'`

	var role string
	err := s.store.UsersDB.QueryRowContext(ctx, query, orgID, userID).Scan(&role)

	if err == sql.ErrNoRows {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("failed to check membership: %w", err)
	}

	return true, role, nil
}

// CanViewOrg reports whether the given user may view the organization at all
// (PART 35 visibility). Public organizations are viewable by anyone; private
// organizations are viewable only by their members. When this returns false the
// caller must respond 404 — never 403 — so a private org's existence is not
// leaked to non-members.
func (s *OrgService) CanViewOrg(ctx context.Context, org *Organization, userID int64) (bool, error) {
	if NormalizeOrgVisibility(org.Visibility) == "public" {
		return true, nil
	}
	isMember, _, err := s.IsMember(ctx, org.ID, userID)
	if err != nil {
		return false, err
	}
	return isMember, nil
}

// OrgToken represents an API token scoped to an organisation.
type OrgToken struct {
	ID          int64      `json:"id"`
	OrgID       int64      `json:"org_id"`
	CreatedBy   int64      `json:"created_by"`
	Name        string     `json:"name"`
	Permissions []string   `json:"permissions"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	Active      bool       `json:"active"`
	Masked      string     `json:"masked"`
}

// CreateOrgToken creates a new org-scoped API token (org_ prefix).
// Uses the unified tokens table per AI.md PART 11.
// Only org owners and admins may create tokens (caller must enforce this).
// Returns the saved OrgToken and the single-use plain-text token.
// The plain token is NOT stored — only its SHA-256 hex digest is persisted.
func (s *OrgService) CreateOrgToken(ctx context.Context, orgID, createdBy int64, name string, permissions []string) (*OrgToken, string, error) {
	return s.CreateOrgTokenWithExpiry(ctx, orgID, createdBy, name, permissions, nil)
}

// CreateOrgTokenWithExpiry creates an org-scoped token with optional expiry.
// The plaintext is returned once and is never persisted.
func (s *OrgService) CreateOrgTokenWithExpiry(ctx context.Context, orgID, createdBy int64, name string, permissions []string, expiresAt *time.Time) (*OrgToken, string, error) {
	if expiresAt != nil && s.maxTokenTTL > 0 && expiresAt.After(time.Now().UTC().Add(s.maxTokenTTL)) {
		return nil, "", fmt.Errorf("%w of %s", ErrTokenExpiryTooLong, s.maxTokenTTL)
	}
	plainToken, tokenHash, displayPrefix, err := generateOrgToken()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate token: %w", err)
	}

	scope := "global"
	if len(permissions) > 0 {
		scope = permissions[0]
	}
	if name == "" {
		name = "default"
	}

	now := time.Now()
	var id int64
	err = s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, created_at, expires_at)
			 VALUES ('org', ?, ?, ?, ?, ?, ?, ?, ?)`,
			orgID, name, tokenHash, displayPrefix, plainToken[len(plainToken)-4:], scope, now, expiresAt,
		); err != nil {
			return nil, fmt.Errorf("failed to insert org token: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT id FROM tokens WHERE owner_type='org' AND owner_id=? AND name=?`, orgID, name).Scan(&id); err != nil {
			return nil, fmt.Errorf("read created org token id: %w", err)
		}
		if !s.store.MixedModeReplicationEnabled() {
			return nil, nil
		}
		event, err := captureTokenUpsert(ctx, s.store, tx, id)
		if err != nil {
			return nil, fmt.Errorf("capture created org token: %w", err)
		}
		return []store.RowEvent{event}, nil
	})
	if err != nil {
		return nil, "", err
	}
	tok := &OrgToken{
		ID:          id,
		OrgID:       orgID,
		CreatedBy:   createdBy,
		Name:        name,
		Permissions: permissions,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
		Active:      true,
		Masked:      "org_" + strings.Repeat("•", 28) + plainToken[len(plainToken)-4:],
	}
	return tok, plainToken, nil
}

// CreateOrgAPIToken applies the configured default expiry when no explicit
// expiration was supplied for the organization token.
func (s *OrgService) CreateOrgAPIToken(ctx context.Context, orgID, createdBy int64, name string, permissions []string, expiresAt *time.Time) (*OrgToken, string, error) {
	if expiresAt == nil && s.defaultTokenTTL > 0 {
		expiry := time.Now().UTC().Add(s.defaultTokenTTL)
		expiresAt = &expiry
	}
	return s.CreateOrgTokenWithExpiry(ctx, orgID, createdBy, name, permissions, expiresAt)
}

// ListOrgTokens returns all active tokens for the given org.
// Reads from the unified tokens table per AI.md PART 11.
func (s *OrgService) ListOrgTokens(ctx context.Context, orgID int64) ([]*OrgToken, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := s.store.UsersDB.QueryContext(ctx,
		`SELECT id, owner_id, name, scope, created_at, expires_at, last_used_at, token_prefix, token_last4
		 FROM tokens WHERE owner_type = 'org' AND owner_id = ? ORDER BY created_at DESC`,
		orgID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query org tokens: %w", err)
	}
	var tokens []*OrgToken
	for rows.Next() {
		var t OrgToken
		var expiresAt, lastUsedAt sql.NullTime
		var scope, tokenPrefix, tokenLast4 string
		if err := rows.Scan(&t.ID, &t.OrgID, &t.Name, &scope,
			&t.CreatedAt, &expiresAt, &lastUsedAt, &tokenPrefix, &tokenLast4); err != nil {
			return nil, fmt.Errorf("failed to scan org token: %w", errors.Join(err, rows.Close()))
		}
		if scope != "" {
			t.Permissions = []string{scope}
		}
		if expiresAt.Valid {
			t.ExpiresAt = &expiresAt.Time
		}
		if lastUsedAt.Valid {
			t.LastUsedAt = &lastUsedAt.Time
		}
		t.Active = true
		if tokenPrefix != "" && len(tokenLast4) == 4 {
			kind, _, ok := strings.Cut(tokenPrefix, "_")
			if ok {
				t.Masked = kind + "_" + strings.Repeat("•", 28) + tokenLast4
			}
		}
		tokens = append(tokens, &t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("org token row error: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close organization token rows: %w", err)
	}
	return tokens, nil
}

// RevokeOrgToken deletes an org token from the unified tokens table.
// tokenID must belong to orgID — callers must ensure this to prevent IDOR.
func (s *OrgService) RevokeOrgToken(ctx context.Context, tokenID, orgID int64) error {
	return s.store.WriteWithRowEvents(ctx, store.UsersRole, func(tx *sql.Tx) ([]store.RowEvent, error) {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM tokens WHERE id = ? AND owner_type = 'org' AND owner_id = ?`,
			tokenID, orgID,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to revoke org token: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("token not found")
		}
		if !s.store.MixedModeReplicationEnabled() {
			return nil, nil
		}
		return []store.RowEvent{{Table: "tokens", Op: "delete", PK: map[string]any{"id": tokenID}}}, nil
	})
}

// TransferOwnership transfers organisation ownership from currentOwnerID to
// newOwnerID. Both users must already be members. The old owner's role is
// downgraded to 'admin' to preserve their membership. All role changes are
// performed atomically inside a transaction.
func (s *OrgService) TransferOwnership(ctx context.Context, orgID, currentOwnerID, newOwnerID int64) error {
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var ownerID int64
		if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM organizations WHERE id = ?`, orgID).Scan(&ownerID); err == sql.ErrNoRows {
			return fmt.Errorf("organization not found")
		} else if err != nil {
			return fmt.Errorf("failed to load organization: %w", err)
		}
		if ownerID != currentOwnerID {
			return fmt.Errorf("caller is not the organization owner")
		}
		var newRole string
		if err := tx.QueryRowContext(ctx, `SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, newOwnerID).Scan(&newRole); err == sql.ErrNoRows {
			return fmt.Errorf("new owner must already be an organization member")
		} else if err != nil {
			return fmt.Errorf("failed to check new owner membership: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE org_members SET role = 'admin' WHERE org_id = ? AND user_id = ?`, orgID, currentOwnerID); err != nil {
			return fmt.Errorf("failed to demote current owner: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE org_members SET role = 'owner' WHERE org_id = ? AND user_id = ?`, orgID, newOwnerID); err != nil {
			return fmt.Errorf("failed to promote new owner: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organizations SET owner_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, newOwnerID, orgID); err != nil {
			return fmt.Errorf("failed to update organization owner: %w", err)
		}
		return nil
	})
}

// RemoveMember removes a user from an organization. The organization's
// owner cannot be removed this way — callers must use TransferOwnership
// first per AI.md PART 35.
func (s *OrgService) RemoveMember(ctx context.Context, orgID, userID int64) error {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	var role string
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
	).Scan(&role)
	cancelQuery()
	if err == sql.ErrNoRows {
		return fmt.Errorf("member not found")
	} else if err != nil {
		return fmt.Errorf("failed to load member: %w", err)
	}
	if role == "owner" {
		return fmt.Errorf("cannot remove the organization owner — transfer ownership first")
	}

	if _, err := s.execUsersWrite(ctx,
		`DELETE FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
	); err != nil {
		return fmt.Errorf("failed to remove member: %w", err)
	}

	return nil
}

// ChangeMemberRole updates a member's role. Only "member" and "admin" are
// valid targets here — promoting to "owner" must go through
// TransferOwnership so organizations.owner_id stays consistent.
func (s *OrgService) ChangeMemberRole(ctx context.Context, orgID, userID int64, newRole string) error {
	if newRole != "member" && newRole != "admin" {
		return fmt.Errorf("invalid role %q — must be \"member\" or \"admin\"", newRole)
	}

	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	var currentRole string
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
	).Scan(&currentRole)
	cancelQuery()
	if err == sql.ErrNoRows {
		return fmt.Errorf("member not found")
	} else if err != nil {
		return fmt.Errorf("failed to load member: %w", err)
	}
	if currentRole == "owner" {
		return fmt.Errorf("cannot change the owner's role — transfer ownership first")
	}

	if _, err := s.execUsersWrite(ctx,
		`UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ?`,
		newRole, orgID, userID,
	); err != nil {
		return fmt.Errorf("failed to change member role: %w", err)
	}

	return nil
}

// AddMemberByEmail looks up an existing user account by email and adds them
// directly to the organization. Returns an error if no account exists with
// that email (email invitations use the separate invite flow and do not
// create membership until acceptance) or if the user is already a member.
func (s *OrgService) AddMemberByEmail(ctx context.Context, orgID int64, email, role string) error {
	if role != "member" && role != "admin" {
		role = "member"
	}

	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)

	var userID int64
	if err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT id FROM users WHERE email = ?`, email,
	).Scan(&userID); err == sql.ErrNoRows {
		cancelQuery()
		return fmt.Errorf("no account found with email %q", email)
	} else if err != nil {
		cancelQuery()
		return fmt.Errorf("failed to look up user: %w", err)
	}

	var existingRole string
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
	).Scan(&existingRole)
	cancelQuery()
	if err == nil {
		return fmt.Errorf("user is already a member of this organization")
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("failed to check existing membership: %w", err)
	}

	if _, err := s.execUsersWrite(ctx,
		`INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
		orgID, userID, role,
	); err != nil {
		return fmt.Errorf("failed to add member: %w", err)
	}

	return nil
}

// EmailHasAccount reports whether a user account exists for the given email.
// Used to decide between adding a member directly and issuing an invite.
func (s *OrgService) EmailHasAccount(ctx context.Context, email string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var id int64
	err := s.store.UsersDB.QueryRowContext(ctx,
		`SELECT id FROM users WHERE email = ?`, strings.ToLower(strings.TrimSpace(email)),
	).Scan(&id)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to look up user: %w", err)
	}
	return true, nil
}

// AddMemberByUserID adds an existing user to an organization by user id, used
// by the invite-acceptance flow once the invitee is authenticated. An invalid
// role falls back to "member"; an already-a-member user is reported as an error.
func (s *OrgService) AddMemberByUserID(ctx context.Context, orgID, userID int64, role string) error {
	if role != "member" && role != "admin" {
		role = "member"
	}

	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	var existingRole string
	err := s.store.UsersDB.QueryRowContext(queryCtx,
		`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
	).Scan(&existingRole)
	cancelQuery()
	if err == nil {
		return ErrAlreadyMember
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("failed to check existing membership: %w", err)
	}

	if _, err := s.execUsersWrite(ctx,
		`INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
		orgID, userID, role,
	); err != nil {
		return fmt.Errorf("failed to add member: %w", err)
	}
	return nil
}

// AddActiveMember creates a membership for an existing active user and returns
// the stored membership record.
func (s *OrgService) AddActiveMember(ctx context.Context, orgID, userID int64, role string, requireEmailVerification bool) (*OrgMember, error) {
	if role != "member" && role != "admin" {
		return nil, fmt.Errorf("invalid organization member role")
	}
	var member OrgMember
	err := s.store.Write(ctx, store.UsersRole, func(tx *sql.Tx) error {
		var suspended, emailVerified bool
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(suspended, 0), email_verified FROM users WHERE id = ?`, userID,
		).Scan(&suspended, &emailVerified); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrMemberAccountUnavailable
			}
			return fmt.Errorf("load member account: %w", err)
		}
		if suspended || (requireEmailVerification && !emailVerified) {
			return ErrMemberAccountUnavailable
		}
		var existing int64
		if err := tx.QueryRowContext(ctx,
			`SELECT id FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
		).Scan(&existing); err == nil {
			return ErrAlreadyMember
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check existing organization membership: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)`, orgID, userID, role,
		); err != nil {
			return fmt.Errorf("add organization member: %w", err)
		}
		return tx.QueryRowContext(ctx,
			`SELECT id, org_id, user_id, role, joined_at FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID,
		).Scan(&member.ID, &member.OrgID, &member.UserID, &member.Role, &member.JoinedAt)
	})
	if err != nil {
		return nil, err
	}
	return &member, nil
}

// generateSlug generates a URL-friendly slug from a name
func generateSlug(name string) string {
	// Convert to lowercase
	slug := strings.ToLower(name)

	// Replace spaces and special chars with hyphens
	slug = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(slug, "-")

	// Collapse any accidental consecutive hyphens (PART 35 forbids them)
	slug = regexp.MustCompile(`-+`).ReplaceAllString(slug, "-")

	// Remove leading/trailing hyphens
	slug = strings.Trim(slug, "-")

	// Limit length to the PART 35 maximum, re-trimming any hyphen the cut left
	if len(slug) > 39 {
		slug = strings.Trim(slug[:39], "-")
	}

	return slug
}

// isValidSlug checks if a slug is valid per AI.md PART 35 (2-39 chars,
// lowercase alphanumeric + hyphens, no consecutive hyphens, not reserved).
func isValidSlug(slug string) bool {
	return validate.ValidateOrgSlug(slug) == nil
}
