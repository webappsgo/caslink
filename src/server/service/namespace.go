package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/validate"
)

// Namespace-availability sentinel errors.
var (
	// ErrNameReserved indicates the name is on the shared reserved-name list.
	ErrNameReserved = errors.New("name is reserved")
	// ErrNameTaken indicates the name already exists as a username or org slug.
	ErrNameTaken = errors.New("name is already taken")
)

// CheckNameAvailable enforces the shared username/org-slug namespace required by
// AI.md ("Global uniqueness: Usernames and org slugs share the SAME namespace.
// A name cannot exist as both user AND org."). It returns nil when the
// (already format-validated) name is free to claim as either a regular-user
// username or an organization slug, or a sentinel error otherwise.
//
// It checks the shared reserved-name list before consulting the users and
// organizations tables. The regular-user-only username blocklist is enforced
// by regular-user validation and never applies to organization slugs.
func CheckNameAvailable(ctx context.Context, st *store.Store, name string) error {
	name = validate.NormalizeNameCandidate(name)

	if err := validate.ValidateReservedName(name); err != nil {
		return ErrNameReserved
	}

	var count int
	if err := st.UsersDB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE username = ?", name).Scan(&count); err != nil {
		return fmt.Errorf("failed to check username namespace: %w", err)
	}
	if count > 0 {
		return ErrNameTaken
	}

	if err := st.UsersDB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM organizations WHERE slug = ?", name).Scan(&count); err != nil {
		return fmt.Errorf("failed to check org-slug namespace: %w", err)
	}
	if count > 0 {
		return ErrNameTaken
	}

	return nil
}
