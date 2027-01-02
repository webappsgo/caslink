package service

import (
	"errors"
	"testing"
	"time"
)

func TestCompleteAdminInviteCreatesAdminAndConsumesUse(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	ctx := t.Context()
	if err := auth.CreatePrimaryAdmin(ctx, "steward", "PrimarySecret123!", "primary@caslink.test"); err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	invites := NewInviteService(st)
	token, invite, err := invites.CreateInvite(ctx, CreateInviteParams{
		Kind: InviteKindAdminRegistration, CreatedBy: 1, MaxUses: 1,
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if invite.HasExpiry {
		t.Fatal("Server Admin invite without an explicit expiry must not expire")
	}
	admin, err := auth.CompleteAdminInvite(ctx, invites, token, "BackupAdmin", "backup@caslink.test", "BackupSecret123!")
	if err != nil {
		t.Fatalf("complete invite: %v", err)
	}
	if admin.ID == 0 || admin.Username != "backupadmin" || admin.Email != "backup@caslink.test" || admin.IsPrimary {
		t.Fatalf("unexpected invited administrator record: %+v", admin)
	}
	if _, err := invites.ValidateInvite(ctx, token, InviteKindAdminRegistration); !errors.Is(err, ErrInviteUsed) {
		t.Fatalf("invite validation after completion = %v, want ErrInviteUsed", err)
	}
	if _, err := auth.AuthenticateAdmin(ctx, "backupadmin", "BackupSecret123!"); err != nil {
		t.Fatalf("authenticate invited admin: %v", err)
	}
	stored, err := invites.GetInviteByID(ctx, invite.ID)
	if err != nil {
		t.Fatalf("read consumed invite: %v", err)
	}
	if stored.UseCount != 1 || stored.UsedBy != admin.ID {
		t.Fatalf("invite consumption = uses %d, used_by %d; want 1, %d", stored.UseCount, stored.UsedBy, admin.ID)
	}
}

func TestCompleteAdminInviteConflictDoesNotConsumeInvite(t *testing.T) {
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	ctx := t.Context()
	if err := auth.CreatePrimaryAdmin(ctx, "steward", "PrimarySecret123!", "primary@caslink.test"); err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	invites := NewInviteService(st)
	token, invite, err := invites.CreateInvite(ctx, CreateInviteParams{Kind: InviteKindAdminRegistration, TTL: time.Hour})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	_, err = auth.CompleteAdminInvite(ctx, invites, token, "steward", "new@caslink.test", "BackupSecret123!")
	if !errors.Is(err, ErrAdminInviteConflict) {
		t.Fatalf("duplicate username error = %v, want ErrAdminInviteConflict", err)
	}
	if _, err := invites.ValidateInvite(ctx, token, InviteKindAdminRegistration); err != nil {
		t.Fatalf("conflict consumed invite: %v", err)
	}
	stored, err := invites.GetInviteByID(ctx, invite.ID)
	if err != nil {
		t.Fatalf("read invite: %v", err)
	}
	if stored.UseCount != 0 {
		t.Fatalf("invite use count after conflict = %d, want 0", stored.UseCount)
	}
}
