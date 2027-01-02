package service

import (
	"context"
	"testing"
)

func TestCompleteUserInviteAssignsInvitedRole(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	roles := NewUserRoleService(st)
	if err := roles.Seed(ctx, []UserRoleSeed{{Name: "user", Permissions: []string{"read"}}, {Name: "reviewer", Permissions: []string{"read", "moderate"}}}); err != nil {
		t.Fatal(err)
	}
	invites := NewInviteService(st)
	token, _, err := invites.CreateInvite(ctx, CreateInviteParams{Kind: InviteKindUserRegistration, Username: "invited-reviewer", Role: "reviewer"})
	if err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(st)
	if _, err := auth.CompleteUserInvite(ctx, invites, token, "reviewer@example.test", "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	var roleID string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT role_id FROM users WHERE username = ?`, "invited-reviewer").Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	if roleID != "reviewer" {
		t.Fatalf("invited account role = %q, want reviewer", roleID)
	}
}
