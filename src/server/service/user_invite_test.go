package service

import (
	"errors"
	"testing"
	"time"
)

func TestCompleteUserInviteCreatesFixedUsernameAndConsumesAtomically(t *testing.T) {
	invites, ctx := newInviteService(t)
	code, invite, err := invites.CreateInvite(ctx, CreateInviteParams{
		Kind: InviteKindUserRegistration, Username: "invited-user", MaxUses: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := NewAuthService(invites.store)
	user, err := auth.CompleteUserInvite(ctx, invites, code, "New.User@Example.test", "correct-horse-battery", false)
	if err != nil {
		t.Fatal(err)
	}
	if user.Username != "invited-user" || user.Email != "new.user@example.test" || !user.EmailVerified {
		t.Fatalf("created user = %+v", user)
	}
	consumed, err := invites.GetInviteByID(ctx, invite.ID)
	if err != nil || consumed.UseCount != 1 || consumed.UsedBy != user.ID {
		t.Fatalf("invite after acceptance = %+v, err %v", consumed, err)
	}
	if _, err := invites.ValidateInvite(ctx, code, InviteKindUserRegistration); !errors.Is(err, ErrInviteUsed) {
		t.Fatalf("replay error = %v, want ErrInviteUsed", err)
	}
}

func TestCompleteUserInviteRejectsDuplicateEmailWithoutConsuming(t *testing.T) {
	invites, ctx := newInviteService(t)
	auth := NewAuthService(invites.store)
	if _, err := auth.RegisterUser(ctx, "existing-user", "used@example.test", "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	code, _, err := invites.CreateInvite(ctx, CreateInviteParams{Kind: InviteKindUserRegistration, Username: "new-user"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CompleteUserInvite(ctx, invites, code, "used@example.test", "correct-horse-battery", false); err == nil {
		t.Fatal("expected duplicate email to be rejected")
	}
	if _, err := invites.ValidateInvite(ctx, code, InviteKindUserRegistration); err != nil {
		t.Fatalf("failed completion consumed invite: %v", err)
	}
}

func TestUserEmailVerificationTokenIsSingleUse(t *testing.T) {
	invites, ctx := newInviteService(t)
	auth := NewAuthService(invites.store)
	code, _, err := invites.CreateInvite(ctx, CreateInviteParams{Kind: InviteKindUserRegistration, Username: "verify-user"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := auth.CompleteUserInvite(ctx, invites, code, "verify@example.test", "correct-horse-battery", true)
	if err != nil {
		t.Fatal(err)
	}
	if user.EmailVerified {
		t.Fatal("email should remain pending verification")
	}
	token, expiresAt, err := auth.CreateUserEmailVerification(ctx, user.ID, user.Email, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.After(time.Now()) {
		t.Fatal("verification expiry is not in the future")
	}
	verifiedID, err := auth.VerifyUserEmail(ctx, token)
	if err != nil || verifiedID != user.ID {
		t.Fatalf("verify result = %d, err %v", verifiedID, err)
	}
	if _, err := auth.VerifyUserEmail(ctx, token); !errors.Is(err, ErrUserEmailVerificationInvalid) {
		t.Fatalf("replay verification error = %v", err)
	}
}

func TestUserEmailChangeKeepsOldAddressUntilPurposeTokenIsConsumed(t *testing.T) {
	invites, ctx := newInviteService(t)
	auth := NewAuthService(invites.store)
	user, err := auth.RegisterUser(ctx, "email-change-user", "old@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	accountToken, _, err := auth.CreateUserEmailVerification(ctx, user.ID, user.Email, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.VerifyUserEmail(ctx, accountToken); err != nil {
		t.Fatal(err)
	}
	token, err := auth.RequestUserEmailChange(ctx, user.ID, "notification", "new@example.test", true)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := auth.GetUserEmailSettings(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if settings.NotificationEmail != nil || settings.PendingNotificationEmail == nil || *settings.PendingNotificationEmail != "new@example.test" {
		t.Fatalf("pending notification settings = %+v", settings)
	}
	if err := auth.ValidateUserEmailVerification(ctx, token); err != nil {
		t.Fatalf("validate pending token: %v", err)
	}
	if _, err := auth.VerifyUserEmail(ctx, token); err != nil {
		t.Fatalf("apply pending notification address: %v", err)
	}
	settings, err = auth.GetUserEmailSettings(ctx, user.ID)
	if err != nil || settings.NotificationEmail == nil || *settings.NotificationEmail != "new@example.test" || !settings.NotificationVerified {
		t.Fatalf("verified notification settings = %+v, err %v", settings, err)
	}
	to, err := auth.UserEmailRecipient(ctx, user.ID)
	if err != nil || to != "new@example.test" {
		t.Fatalf("notification recipient after setting address = %q, err %v", to, err)
	}
	if err := auth.SetUseAccountEmail(ctx, user.ID, true); err != nil {
		t.Fatal(err)
	}
	to, err = auth.UserEmailRecipient(ctx, user.ID)
	if err != nil || to != "old@example.test" {
		t.Fatalf("account notification recipient = %q, err %v", to, err)
	}
}
