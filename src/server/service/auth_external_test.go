package service

import (
	"context"
	"testing"
)

func TestExternalUserCreateFindAndSync(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)

	user, err := auth.CreateExternalUser(ctx, "oidc:example", "subject-123", "External-User", "USER@example.test", "External User", "user", true, []string{"members"})
	if err != nil {
		t.Fatal(err)
	}
	if user.Username != "external-user" || user.Email != "user@example.test" || !user.EmailVerified {
		t.Fatalf("external user normalization = %+v", user)
	}
	account, err := auth.FindExternalAccount(ctx, "oidc:example", "subject-123")
	if err != nil || account.User == nil || account.Admin != nil || account.User.ID != user.ID {
		t.Fatalf("FindExternalAccount user = %+v, %v", account, err)
	}
	if err := auth.SyncExternalAccount(ctx, "oidc:example", "subject-123", "updated@example.test", "Updated Name", "user", []string{"members", "reviewers"}); err != nil {
		t.Fatal(err)
	}
	account, err = auth.FindExternalAccount(ctx, "oidc:example", "subject-123")
	if err != nil || account.User == nil || account.User.Email != "updated@example.test" || account.User.DisplayName == nil || *account.User.DisplayName != "Updated Name" {
		t.Fatalf("synced external user = %+v, %v", account, err)
	}
}

func TestExternalAdminCreateAndFind(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	const password = "external-admin-password-123"
	admin, err := auth.CreateExternalAdmin(ctx, "saml:example", "admin-subject", "external-admin", "ADMIN@example.test", password, []string{"operators"})
	if err != nil {
		t.Fatal(err)
	}
	if admin.IsPrimary || admin.Username != "external-admin" || admin.Email != "admin@example.test" {
		t.Fatalf("external admin = %+v", admin)
	}
	if err := auth.VerifyAdminPassword(ctx, admin.ID, password); err != nil {
		t.Fatalf("VerifyAdminPassword() rejected local fallback password: %v", err)
	}
	authenticated, err := auth.AuthenticateAdmin(ctx, admin.Username, password)
	if err != nil || authenticated.ID != admin.ID {
		t.Fatalf("AuthenticateAdmin() did not accept the local fallback password: admin=%+v error=%v", authenticated, err)
	}
	account, err := auth.FindExternalAccount(ctx, "saml:example", "admin-subject")
	if err != nil || account.Admin == nil || account.User != nil || account.Admin.ID != admin.ID {
		t.Fatalf("FindExternalAccount admin = %+v, %v", account, err)
	}
	if err := auth.SyncExternalAccount(ctx, "saml:example", "admin-subject", "admin2@example.test", "", "admin", []string{"operators", "security"}); err != nil {
		t.Fatal(err)
	}
	account, err = auth.FindExternalAccount(ctx, "saml:example", "admin-subject")
	if err != nil || account.Admin == nil || account.Admin.Email != "admin2@example.test" {
		t.Fatalf("synced external admin = %+v, %v", account, err)
	}
}

func TestExternalAccountRejectsInvalidOrIncompleteIdentity(t *testing.T) {
	ctx := context.Background()
	auth := NewAuthService(newFullSchemaStore(t))
	if _, err := auth.FindExternalAccount(ctx, "", "subject"); err == nil {
		t.Fatal("incomplete identity lookup succeeded")
	}
	if _, err := auth.CreateExternalUser(ctx, "oidc", "", "valid-user", "user@example.test", "User", "user", true, nil); err == nil {
		t.Fatal("incomplete external user identity succeeded")
	}
	if _, err := auth.CreateExternalUser(ctx, "oidc", "subject", "admin", "user@example.test", "User", "user", true, nil); err == nil {
		t.Fatal("reserved username was accepted")
	}
	if _, err := auth.CreateExternalAdmin(ctx, "oidc", "subject", "bad/admin", "admin@example.test", "external-admin-password-123", nil); err == nil {
		t.Fatal("invalid administrator name was accepted")
	}
}
