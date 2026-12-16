package service

import (
	"testing"
	"time"
)

func TestActivateUserAfterVerificationDeliveryFailure(t *testing.T) {
	invites, ctx := newInviteService(t)
	auth := NewAuthService(invites.store)
	code, _, err := invites.CreateInvite(ctx, CreateInviteParams{Kind: InviteKindUserRegistration, Username: "smtp-failed-user"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := auth.CompleteUserInvite(ctx, invites, code, "smtp-failed@example.test", "correct-horse-battery", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ActivateUserAfterVerificationDeliveryFailure(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	updated, err := auth.GetUserByUsername(ctx, user.Username)
	if err != nil || !updated.EmailVerified {
		t.Fatalf("updated user = %+v, err %v", updated, err)
	}
	var changedAt time.Time
	var temporary bool
	if err := invites.store.UsersDB.QueryRowContext(ctx, `SELECT password_changed_at,password_temporary FROM users WHERE id=?`, user.ID).Scan(&changedAt, &temporary); err != nil {
		t.Fatalf("read invited password state: %v", err)
	}
	if changedAt.IsZero() || !temporary {
		t.Fatalf("invited password state changed_at=%v temporary=%v, want timestamp and temporary", changedAt, temporary)
	}
}
