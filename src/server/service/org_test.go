package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// insertOrgTestUser inserts a minimal user row and returns its ID. Shared by
// every org_test.go case that needs an owner/member/lookup target.
func insertOrgTestUser(t *testing.T, st *store.Store, username, email string) int64 {
	t.Helper()

	res, err := st.UsersDB.Exec(
		`INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`,
		username, email, "hash-placeholder",
	)
	if err != nil {
		t.Fatalf("failed to insert test user %q: %v", username, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("failed to get inserted user ID: %v", err)
	}
	return id
}

func TestOrganizationEmailVerificationIsOneShot(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	ownerID := insertOrgTestUser(t, st, "email-owner", "owner@caslink.test")
	org, err := svc.CreateOrganization(ctx, ownerID, "Email Org", "email-org")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := svc.BeginOrgEmailVerification(ctx, org.ID, "org@caslink.test", "sha256-token-hash", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	settings, err := svc.GetOrgEmailSettings(ctx, org.ID)
	if err != nil || settings.Email != "" || !settings.Pending {
		t.Fatalf("pending settings = %#v, err %v", settings, err)
	}
	valid, err := svc.OrgEmailVerificationValid(ctx, "sha256-token-hash", now)
	if err != nil || !valid {
		t.Fatalf("valid = %v, err %v", valid, err)
	}
	verifiedOrgID, err := svc.VerifyOrgEmail(ctx, "sha256-token-hash", now)
	if err != nil || verifiedOrgID != org.ID {
		t.Fatalf("VerifyOrgEmail() = %d, %v", verifiedOrgID, err)
	}
	settings, err = svc.GetOrgEmailSettings(ctx, org.ID)
	if err != nil || settings.Email != "org@caslink.test" || !settings.Verified || settings.Pending {
		t.Fatalf("verified settings = %#v, err %v", settings, err)
	}
	if _, err := svc.VerifyOrgEmail(ctx, "sha256-token-hash", now); err == nil {
		t.Fatal("replayed organization email token was accepted")
	}
}

func TestOrganizationPreferencesInitializeAndUpdate(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	svc.SetOrgPreferenceDefaults("member", true, false)
	ctx := context.Background()
	ownerID := insertOrgTestUser(t, st, "prefs-owner", "prefs-owner@caslink.test")
	org, err := svc.CreateOrganization(ctx, ownerID, "Preference Org", "preference-org")
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := svc.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.DefaultMemberRole != "member" || !prefs.Require2FA || prefs.AllowInvites {
		t.Fatalf("initial preferences = %#v", prefs)
	}
	if !prefs.ShowMembers || !prefs.ShowActivity || !prefs.NotifyNewMember || !prefs.NotifyMemberLeave {
		t.Fatalf("database preference defaults = %#v", prefs)
	}
	if err := svc.UpdateOrgPreferences(ctx, org.ID, "admin", false); err != nil {
		t.Fatal(err)
	}
	prefs, err = svc.GetOrCreateOrgPreferences(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.DefaultMemberRole != "admin" || prefs.Require2FA {
		t.Fatalf("updated preferences = %#v", prefs)
	}
	if err := svc.UpdateOrgPreferences(ctx, org.ID, "owner", false); err == nil {
		t.Fatal("invalid default role was accepted")
	}
}

// Covers the happy path plus slug auto-generation and uniqueness — org
// creation is the entry point every other org operation depends on.
func TestCreateOrganization(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	ownerID := insertOrgTestUser(t, st, "owner1", "owner1@caslink.test")

	tests := []struct {
		name      string
		orgName   string
		slug      string
		wantSlug  string
		wantErr   bool
		errSubstr string
	}{
		{
			name:     "explicit valid slug",
			orgName:  "Acme Corp",
			slug:     "acme-corp",
			wantSlug: "acme-corp",
		},
		{
			name:     "slug auto-generated from name",
			orgName:  "Widget Makers Inc",
			slug:     "",
			wantSlug: "widget-makers-inc",
		},
		{
			name:      "single-char slug is too short",
			orgName:   "A",
			slug:      "a",
			wantErr:   true,
			errSubstr: "invalid organization slug",
		},
		{
			name:      "slug with invalid characters",
			orgName:   "Bad Slug",
			slug:      "Bad_Slug!",
			wantErr:   true,
			errSubstr: "invalid organization slug",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			org, err := svc.CreateOrganization(ctx, ownerID, tc.orgName, tc.slug)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("CreateOrganization(%q, %q) expected error, got nil", tc.orgName, tc.slug)
				}
				return
			}
			if err != nil {
				t.Fatalf("CreateOrganization(%q, %q) unexpected error: %v", tc.orgName, tc.slug, err)
			}
			if org.Slug != tc.wantSlug {
				t.Errorf("Slug = %q, want %q", org.Slug, tc.wantSlug)
			}
			if org.OwnerID != ownerID {
				t.Errorf("OwnerID = %d, want %d", org.OwnerID, ownerID)
			}
			if org.ID == 0 {
				t.Error("expected non-zero org ID")
			}

			// Owner must be recorded as an 'owner'-role member.
			isMember, role, err := svc.IsMember(ctx, org.ID, ownerID)
			if err != nil {
				t.Fatalf("IsMember failed: %v", err)
			}
			if !isMember {
				t.Fatal("expected owner to be a member of the created org")
			}
			if role != "owner" {
				t.Errorf("owner role = %q, want %q", role, "owner")
			}
		})
	}
}

// Duplicate slugs must be rejected, whether provided explicitly or derived
// from a colliding name, and must not leave a partial org/membership behind.
func TestCreateOrganizationDuplicateSlug(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	ownerID := insertOrgTestUser(t, st, "owner2", "owner2@caslink.test")
	otherID := insertOrgTestUser(t, st, "owner3", "owner3@caslink.test")

	if _, err := svc.CreateOrganization(ctx, ownerID, "First Org", "first-org"); err != nil {
		t.Fatalf("initial CreateOrganization failed: %v", err)
	}

	_, err := svc.CreateOrganization(ctx, otherID, "First Org Again", "first-org")
	if err == nil {
		t.Fatal("expected error creating org with duplicate slug")
	}

	// The rejected attempt must not have added the second user as a member
	// of the existing org.
	orgs, err := svc.GetUserOrganizations(ctx, otherID)
	if err != nil {
		t.Fatalf("GetUserOrganizations failed: %v", err)
	}
	if len(orgs) != 0 {
		t.Errorf("expected no orgs for rejected creator, got %d", len(orgs))
	}
}

// Listing orgs for a user must reflect membership across multiple orgs and
// exclude orgs the user does not belong to.
func TestGetUserOrganizations(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	userA := insertOrgTestUser(t, st, "usera", "usera@caslink.test")
	userB := insertOrgTestUser(t, st, "userb", "userb@caslink.test")

	orgOne, err := svc.CreateOrganization(ctx, userA, "Org One", "org-one")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if _, err := svc.CreateOrganization(ctx, userA, "Org Two", "org-two"); err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	// userB is unrelated and should see zero orgs, then one after joining.
	orgsB, err := svc.GetUserOrganizations(ctx, userB)
	if err != nil {
		t.Fatalf("GetUserOrganizations failed: %v", err)
	}
	if len(orgsB) != 0 {
		t.Fatalf("expected 0 orgs for userB, got %d", len(orgsB))
	}

	if err := svc.AddMemberByEmail(ctx, orgOne.ID, "userb@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	orgsA, err := svc.GetUserOrganizations(ctx, userA)
	if err != nil {
		t.Fatalf("GetUserOrganizations failed: %v", err)
	}
	if len(orgsA) != 2 {
		t.Fatalf("expected 2 orgs for userA, got %d", len(orgsA))
	}

	orgsB, err = svc.GetUserOrganizations(ctx, userB)
	if err != nil {
		t.Fatalf("GetUserOrganizations failed: %v", err)
	}
	if len(orgsB) != 1 {
		t.Fatalf("expected 1 org for userB after joining, got %d", len(orgsB))
	}
	if orgsB[0].ID != orgOne.ID {
		t.Errorf("userB org ID = %d, want %d", orgsB[0].ID, orgOne.ID)
	}
}

// GetUserOrganizationsWithSummary must report the caller's own role and an
// accurate member count without N+1 per-org queries.
func TestGetUserOrganizationsWithSummary(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "sumowner", "sumowner@caslink.test")
	member := insertOrgTestUser(t, st, "summember", "summember@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Summary Org", "summary-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := svc.AddMemberByEmail(ctx, org.ID, "summember@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	ownerSummaries, err := svc.GetUserOrganizationsWithSummary(ctx, owner)
	if err != nil {
		t.Fatalf("GetUserOrganizationsWithSummary failed: %v", err)
	}
	if len(ownerSummaries) != 1 {
		t.Fatalf("expected 1 summary for owner, got %d", len(ownerSummaries))
	}
	if ownerSummaries[0].Role != "owner" {
		t.Errorf("owner summary Role = %q, want %q", ownerSummaries[0].Role, "owner")
	}
	if ownerSummaries[0].MemberCount != 2 {
		t.Errorf("MemberCount = %d, want 2", ownerSummaries[0].MemberCount)
	}

	memberSummaries, err := svc.GetUserOrganizationsWithSummary(ctx, member)
	if err != nil {
		t.Fatalf("GetUserOrganizationsWithSummary failed: %v", err)
	}
	if len(memberSummaries) != 1 {
		t.Fatalf("expected 1 summary for member, got %d", len(memberSummaries))
	}
	if memberSummaries[0].Role != "member" {
		t.Errorf("member summary Role = %q, want %q", memberSummaries[0].Role, "member")
	}
}

// GetOrganizationBySlug must resolve an existing slug and return a
// not-found error for one that does not exist.
func TestGetOrganizationBySlug(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "slugowner", "slugowner@caslink.test")

	created, err := svc.CreateOrganization(ctx, owner, "Slug Org", "slug-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	got, err := svc.GetOrganizationBySlug(ctx, "slug-org")
	if err != nil {
		t.Fatalf("GetOrganizationBySlug failed: %v", err)
	}
	if got.ID != created.ID {
		t.Errorf("got ID %d, want %d", got.ID, created.ID)
	}

	if _, err := svc.GetOrganizationBySlug(ctx, "does-not-exist"); err == nil {
		t.Error("expected error for nonexistent slug")
	}
}

// UpdateOrganization must persist the General-settings fields, normalize
// visibility, and enforce field-length limits.
func TestUpdateOrganization(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "updowner", "updowner@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Upd Org", "upd-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	err = svc.UpdateOrganization(ctx, org.ID, OrgProfileUpdate{
		Name:        "Renamed Org",
		Description: "A new description",
		Website:     "https://caslink.invalid",
		Location:    "Phoenix, AZ",
		Visibility:  "PRIVATE",
	})
	if err != nil {
		t.Fatalf("UpdateOrganization failed: %v", err)
	}

	got, err := svc.GetOrganizationBySlug(ctx, "upd-org")
	if err != nil {
		t.Fatalf("GetOrganizationBySlug failed: %v", err)
	}
	if got.Name != "Renamed Org" {
		t.Errorf("name = %q, want %q", got.Name, "Renamed Org")
	}
	if got.Description != "A new description" {
		t.Errorf("description = %q, want %q", got.Description, "A new description")
	}
	if got.Website != "https://caslink.invalid" {
		t.Errorf("website = %q, want %q", got.Website, "https://caslink.invalid")
	}
	if got.Location != "Phoenix, AZ" {
		t.Errorf("location = %q, want %q", got.Location, "Phoenix, AZ")
	}
	if got.Visibility != "private" {
		t.Errorf("visibility = %q, want %q (normalized)", got.Visibility, "private")
	}

	// Too-short name is rejected.
	if err := svc.UpdateOrganization(ctx, org.ID, OrgProfileUpdate{Name: "ab"}); err == nil {
		t.Error("expected error for too-short name")
	}

	// Unknown org id reports not found.
	if err := svc.UpdateOrganization(ctx, 999999, OrgProfileUpdate{Name: "Valid Name"}); err == nil {
		t.Error("expected error updating nonexistent org")
	}
}

// A fresh org defaults to public visibility, and any non-"private" input
// normalizes back to public.
func TestUpdateOrganizationVisibilityDefaultsPublic(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "visowner", "visowner@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Vis Org", "vis-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if org.Visibility != "public" {
		t.Errorf("new org visibility = %q, want %q", org.Visibility, "public")
	}

	if err := svc.UpdateOrganization(ctx, org.ID, OrgProfileUpdate{Name: "Vis Org", Visibility: "garbage"}); err != nil {
		t.Fatalf("UpdateOrganization failed: %v", err)
	}
	got, err := svc.GetOrganizationBySlug(ctx, "vis-org")
	if err != nil {
		t.Fatalf("GetOrganizationBySlug failed: %v", err)
	}
	if got.Visibility != "public" {
		t.Errorf("visibility = %q, want %q", got.Visibility, "public")
	}
	svc.SetDefaultVisibility("private")
	privateOrg, err := svc.CreateOrganization(ctx, owner, "Private Org", "private-org")
	if err != nil {
		t.Fatalf("CreateOrganization with private default failed: %v", err)
	}
	if privateOrg.Visibility != "private" {
		t.Errorf("new org visibility = %q, want private", privateOrg.Visibility)
	}
}

// Membership add/list/detail round trip, including the username join in
// GetMembersWithUsernames.
func TestAddMemberByEmailAndListMembers(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "memowner", "memowner@caslink.test")
	insertOrgTestUser(t, st, "newmember", "newmember@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Membership Org", "membership-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	if err := svc.AddMemberByEmail(ctx, org.ID, "newmember@caslink.test", "admin"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	// Unknown email must fail.
	if err := svc.AddMemberByEmail(ctx, org.ID, "nobody@caslink.test", "member"); err == nil {
		t.Error("expected error adding member with unknown email")
	}

	// Already-a-member must fail (owner is already a member).
	if err := svc.AddMemberByEmail(ctx, org.ID, "memowner@caslink.test", "member"); err == nil {
		t.Error("expected error adding an existing member again")
	}

	// Invalid role falls back to "member" rather than erroring.
	insertOrgTestUser(t, st, "roleuser", "roleuser@caslink.test")
	if err := svc.AddMemberByEmail(ctx, org.ID, "roleuser@caslink.test", "superadmin"); err != nil {
		t.Fatalf("AddMemberByEmail with invalid role unexpectedly failed: %v", err)
	}

	members, err := svc.GetOrgMembers(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetOrgMembers failed: %v", err)
	}
	if len(members) != 3 {
		t.Fatalf("expected 3 members (owner + admin + fallback-member), got %d", len(members))
	}

	detailed, err := svc.GetMembersWithUsernames(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetMembersWithUsernames failed: %v", err)
	}
	if len(detailed) != 3 {
		t.Fatalf("expected 3 detailed members, got %d", len(detailed))
	}
	usernames := map[string]string{}
	for _, m := range detailed {
		usernames[m.Username] = m.Role
	}
	if usernames["memowner"] != "owner" {
		t.Errorf("memowner role = %q, want %q", usernames["memowner"], "owner")
	}
	if usernames["newmember"] != "admin" {
		t.Errorf("newmember role = %q, want %q", usernames["newmember"], "admin")
	}
	if usernames["roleuser"] != "member" {
		t.Errorf("roleuser role = %q, want %q (invalid role should fall back)", usernames["roleuser"], "member")
	}
}

// IsMember must distinguish members from non-members and report the correct
// role, without erroring on a lookup for a user who was never a member.
func TestIsMember(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "ismemowner", "ismemowner@caslink.test")
	stranger := insertOrgTestUser(t, st, "stranger", "stranger@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "IsMember Org", "ismember-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	ok, role, err := svc.IsMember(ctx, org.ID, owner)
	if err != nil {
		t.Fatalf("IsMember failed: %v", err)
	}
	if !ok || role != "owner" {
		t.Errorf("IsMember(owner) = %v, %q, want true, \"owner\"", ok, role)
	}

	ok, role, err = svc.IsMember(ctx, org.ID, stranger)
	if err != nil {
		t.Fatalf("IsMember failed: %v", err)
	}
	if ok {
		t.Error("expected stranger to not be a member")
	}
	if role != "" {
		t.Errorf("expected empty role for non-member, got %q", role)
	}
}

// RemoveMember must succeed for ordinary members but refuse to remove the
// owner — the owner can only be replaced via TransferOwnership.
func TestRemoveMember(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "rmowner", "rmowner@caslink.test")
	insertOrgTestUser(t, st, "rmmember", "rmmember@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Remove Org", "remove-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := svc.AddMemberByEmail(ctx, org.ID, "rmmember@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	memberID := memberUserID(t, ctx, st, org.ID, "rmmember@caslink.test")

	// Removing the owner must be refused.
	if err := svc.RemoveMember(ctx, org.ID, owner); err == nil {
		t.Error("expected error removing the organization owner")
	}
	if ok, _, _ := svc.IsMember(ctx, org.ID, owner); !ok {
		t.Error("owner must still be a member after failed removal attempt")
	}

	// Removing an ordinary member must succeed.
	if err := svc.RemoveMember(ctx, org.ID, memberID); err != nil {
		t.Fatalf("RemoveMember failed for ordinary member: %v", err)
	}
	if ok, _, _ := svc.IsMember(ctx, org.ID, memberID); ok {
		t.Error("member must no longer be a member after removal")
	}

	// Removing a user who was never a member must error.
	if err := svc.RemoveMember(ctx, org.ID, memberID); err == nil {
		t.Error("expected error removing an already-removed / unknown member")
	}
}

// memberUserID looks up the user ID for a given email, for tests that need
// to act on a member after adding them by email.
func memberUserID(t *testing.T, ctx context.Context, st *store.Store, orgID int64, email string) int64 {
	t.Helper()

	var id int64
	err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&id)
	if err != nil {
		t.Fatalf("failed to look up user by email %q: %v", email, err)
	}
	return id
}

// ChangeMemberRole must move between member/admin, reject an owner
// promotion attempt (must go through TransferOwnership instead), reject
// invalid role names, and refuse to touch the owner's own role.
func TestChangeMemberRole(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "crowner", "crowner@caslink.test")
	insertOrgTestUser(t, st, "crmember", "crmember@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "ChangeRole Org", "changerole-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := svc.AddMemberByEmail(ctx, org.ID, "crmember@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}
	memberID := memberUserID(t, ctx, st, org.ID, "crmember@caslink.test")

	// member -> admin
	if err := svc.ChangeMemberRole(ctx, org.ID, memberID, "admin"); err != nil {
		t.Fatalf("ChangeMemberRole to admin failed: %v", err)
	}
	if _, role, _ := svc.IsMember(ctx, org.ID, memberID); role != "admin" {
		t.Errorf("role after promotion = %q, want %q", role, "admin")
	}

	// admin -> member
	if err := svc.ChangeMemberRole(ctx, org.ID, memberID, "member"); err != nil {
		t.Fatalf("ChangeMemberRole to member failed: %v", err)
	}
	if _, role, _ := svc.IsMember(ctx, org.ID, memberID); role != "member" {
		t.Errorf("role after demotion = %q, want %q", role, "member")
	}

	// Promotion to "owner" is not a valid target for this call.
	if err := svc.ChangeMemberRole(ctx, org.ID, memberID, "owner"); err == nil {
		t.Error("expected error promoting directly to owner via ChangeMemberRole")
	}

	// Nonsense role.
	if err := svc.ChangeMemberRole(ctx, org.ID, memberID, "superuser"); err == nil {
		t.Error("expected error for invalid role name")
	}

	// Cannot change the owner's own role.
	if err := svc.ChangeMemberRole(ctx, org.ID, owner, "admin"); err == nil {
		t.Error("expected error changing the owner's role")
	}

	// Unknown member.
	stranger := insertOrgTestUser(t, st, "crstranger", "crstranger@caslink.test")
	if err := svc.ChangeMemberRole(ctx, org.ID, stranger, "admin"); err == nil {
		t.Error("expected error changing role of a non-member")
	}
}

// TransferOwnership must move ownership atomically: new owner becomes
// "owner", old owner is demoted to "admin" (never removed), and
// organizations.owner_id is kept in sync. Guard-rail cases (non-owner
// caller, missing org, target not already a member) must all fail cleanly
// without partial state changes.
func TestTransferOwnership(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "tostart", "tostart@caslink.test")
	insertOrgTestUser(t, st, "tonew", "tonew@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Transfer Org", "transfer-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := svc.AddMemberByEmail(ctx, org.ID, "tonew@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}
	newOwnerID := memberUserID(t, ctx, st, org.ID, "tonew@caslink.test")

	// Non-member cannot be promoted to owner.
	nonMember := insertOrgTestUser(t, st, "tononmember", "tononmember@caslink.test")
	if err := svc.TransferOwnership(ctx, org.ID, owner, nonMember); err == nil {
		t.Error("expected error transferring ownership to a non-member")
	}

	// Caller who is not the current owner cannot transfer.
	if err := svc.TransferOwnership(ctx, org.ID, newOwnerID, newOwnerID); err == nil {
		t.Error("expected error when caller is not the current owner")
	}

	// Nonexistent org.
	if err := svc.TransferOwnership(ctx, 999999, owner, newOwnerID); err == nil {
		t.Error("expected error transferring ownership of a nonexistent org")
	}

	// Valid transfer.
	if err := svc.TransferOwnership(ctx, org.ID, owner, newOwnerID); err != nil {
		t.Fatalf("TransferOwnership failed: %v", err)
	}

	if _, role, _ := svc.IsMember(ctx, org.ID, newOwnerID); role != "owner" {
		t.Errorf("new owner role = %q, want %q", role, "owner")
	}
	if _, role, _ := svc.IsMember(ctx, org.ID, owner); role != "admin" {
		t.Errorf("old owner role = %q, want %q (demoted, not removed)", role, "admin")
	}

	got, err := svc.GetOrganizationBySlug(ctx, "transfer-org")
	if err != nil {
		t.Fatalf("GetOrganizationBySlug failed: %v", err)
	}
	if got.OwnerID != newOwnerID {
		t.Errorf("organizations.owner_id = %d, want %d", got.OwnerID, newOwnerID)
	}

	// Old owner (now admin) can no longer transfer ownership themselves.
	if err := svc.TransferOwnership(ctx, org.ID, owner, owner); err == nil {
		t.Error("expected error transferring ownership from the now-demoted former owner")
	}
}

// Deleting an org's row directly must cascade-delete its org_members rows
// (schema-level ON DELETE CASCADE) — the service has no dedicated delete
// method, so this exercises the FK contract the service relies on for
// consistent membership state.
func TestDeleteOrganizationCascadesMembers(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "delowner", "delowner@caslink.test")
	insertOrgTestUser(t, st, "delmember", "delmember@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Delete Org", "delete-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := svc.AddMemberByEmail(ctx, org.ID, "delmember@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	members, err := svc.GetOrgMembers(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetOrgMembers failed: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 members before delete, got %d", len(members))
	}

	if _, err := st.UsersDB.ExecContext(ctx, `DELETE FROM organizations WHERE id = ?`, org.ID); err != nil {
		t.Fatalf("failed to delete organization: %v", err)
	}

	membersAfter, err := svc.GetOrgMembers(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetOrgMembers after delete failed: %v", err)
	}
	if len(membersAfter) != 0 {
		t.Errorf("expected 0 members after org delete (FK cascade), got %d", len(membersAfter))
	}

	if _, err := svc.GetOrganizationBySlug(ctx, "delete-org"); err == nil {
		t.Error("expected not-found error for a deleted organization's slug")
	}
}

// Org-scoped tokens: create, list, revoke, and the IDOR guard that a token
// belonging to one org cannot be revoked by supplying a different orgID.
func TestOrgTokenLifecycle(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "tokowner", "tokowner@caslink.test")

	org, err := svc.CreateOrganization(ctx, owner, "Token Org", "token-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	otherOrg, err := svc.CreateOrganization(ctx, owner, "Other Token Org", "other-token-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	tok, plain, err := svc.CreateOrgToken(ctx, org.ID, owner, "ci-token", []string{"read"})
	if err != nil {
		t.Fatalf("CreateOrgToken failed: %v", err)
	}
	if plain == "" {
		t.Fatal("expected non-empty plaintext token")
	}
	if tok.OrgID != org.ID {
		t.Errorf("token OrgID = %d, want %d", tok.OrgID, org.ID)
	}

	tokens, err := svc.ListOrgTokens(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("expected 1 token, got %d", len(tokens))
	}

	// Revoking via the wrong org ID must fail and leave the token intact.
	if err := svc.RevokeOrgToken(ctx, tok.ID, otherOrg.ID); err == nil {
		t.Error("expected error revoking a token via a mismatched org ID")
	}
	tokens, err = svc.ListOrgTokens(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("expected token to survive mismatched-org revoke attempt, got %d tokens", len(tokens))
	}

	// Correct org ID succeeds.
	if err := svc.RevokeOrgToken(ctx, tok.ID, org.ID); err != nil {
		t.Fatalf("RevokeOrgToken failed: %v", err)
	}
	tokens, err = svc.ListOrgTokens(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 0 {
		t.Errorf("expected 0 tokens after revoke, got %d", len(tokens))
	}

	// Revoking an already-revoked (nonexistent) token must error.
	if err := svc.RevokeOrgToken(ctx, tok.ID, org.ID); err == nil {
		t.Error("expected error revoking an already-revoked token")
	}
}

func TestOrgTokenExpiryPersists(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "expireowner", "expireowner@caslink.test")
	org, err := svc.CreateOrganization(ctx, owner, "Expiry Org", "expiry-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	expiresAt := time.Now().UTC().AddDate(0, 1, 0)
	token, _, err := svc.CreateOrgTokenWithExpiry(ctx, org.ID, owner, "monthly-token", []string{"read"}, &expiresAt)
	if err != nil {
		t.Fatalf("CreateOrgTokenWithExpiry failed: %v", err)
	}
	if token.ExpiresAt == nil || !token.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("created expiry = %v, want %v", token.ExpiresAt, expiresAt)
	}

	tokens, err := svc.ListOrgTokens(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ExpiresAt == nil || !tokens[0].ExpiresAt.Equal(expiresAt) {
		t.Fatalf("listed token expiry was not persisted: %+v", tokens)
	}
}

func TestOrgTokenExpiryPolicy(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	svc.SetTokenExpiryPolicy(30*24*time.Hour, 60*24*time.Hour)
	ctx := context.Background()
	owner := insertOrgTestUser(t, st, "policyowner", "policyowner@caslink.test")
	org, err := svc.CreateOrganization(ctx, owner, "Policy Org", "policy-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	token, _, err := svc.CreateOrgAPIToken(ctx, org.ID, owner, "default-token", nil, nil)
	if err != nil || token.ExpiresAt == nil {
		t.Fatalf("default org token = %+v, err = %v; want configured expiry", token, err)
	}
	remaining := time.Until(*token.ExpiresAt)
	if remaining < 29*24*time.Hour || remaining > 30*24*time.Hour {
		t.Fatalf("default org token lifetime = %s, want about 30 days", remaining)
	}

	tooLate := time.Now().UTC().Add(61 * 24 * time.Hour)
	if _, _, err := svc.CreateOrgTokenWithExpiry(ctx, org.ID, owner, "too-long", nil, &tooLate); !errors.Is(err, ErrTokenExpiryTooLong) {
		t.Fatalf("CreateOrgTokenWithExpiry() error = %v, want ErrTokenExpiryTooLong", err)
	}
}

func TestOrganizationModerationPaginationStatusAndDeletion(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgService(st)
	ctx := context.Background()
	ownerID := insertOrgTestUser(t, st, "moderation-owner", "moderation-owner@caslink.test")
	first, err := svc.CreateOrganization(ctx, ownerID, "Alpha Moderation", "alpha-moderation")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.CreateOrganization(ctx, ownerID, "Beta Moderation", "beta-moderation")
	if err != nil {
		t.Fatal(err)
	}
	items, more, err := svc.ListModerationPage(ctx, 0, 1, "", "")
	if err != nil || len(items) != 1 || !more || items[0].Slug != second.Slug {
		t.Fatalf("first moderation page = %#v, more=%v, err=%v", items, more, err)
	}
	cursorID := items[0].ID
	items, more, err = svc.ListModerationPage(ctx, cursorID, 1, "", "ALPHA")
	if err != nil || len(items) != 1 || more || items[0].Slug != first.Slug {
		t.Fatalf("second moderation page = %#v, more=%v, err=%v", items, more, err)
	}
	if err := svc.SetModerationStatus(ctx, first.Slug, "disabled", 1); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetModerationStatus(ctx, first.Slug, "disabled", 1); err != nil {
		t.Fatalf("repeated disable must be idempotent: %v", err)
	}
	if member, _, err := svc.IsMember(ctx, first.ID, ownerID); err != nil || member {
		t.Fatalf("disabled organization membership = %v, err=%v; want blocked", member, err)
	}
	items, _, err = svc.ListModerationPage(ctx, 0, 10, "disabled", "alpha")
	if err != nil || len(items) != 1 || items[0].Status != "disabled" {
		t.Fatalf("disabled organization filter = %#v, err=%v", items, err)
	}
	purgeAfter, err := svc.SoftDeleteForModeration(ctx, first.Slug)
	if err != nil || time.Until(purgeAfter) < 29*24*time.Hour || time.Until(purgeAfter) > 31*24*time.Hour {
		t.Fatalf("soft-delete purge deadline = %s, err=%v", purgeAfter, err)
	}
	if _, err := svc.SoftDeleteForModeration(ctx, first.Slug); !errors.Is(err, ErrModerationOrgDeleted) {
		t.Fatalf("repeated delete error = %v, want ErrModerationOrgDeleted", err)
	}
	if _, err := svc.GetOrganizationBySlug(ctx, first.Slug); err == nil {
		t.Fatal("soft-deleted organization remained visible through the member-facing lookup")
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_audit_log (org_id, actor_id, action, target, details) VALUES (?, ?, ?, ?, ?)`, first.ID, ownerID, "org.member_removed", "member", "test retention"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO urls (short_code, long_url, org_id) VALUES (?, ?, ?)`, "moderation-purge-test", "https://example.test", first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE organizations SET deleted_at=? WHERE id=?`, time.Now().UTC().Add(-31*24*time.Hour), first.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.PurgeDeletedOrganizations(ctx); err != nil {
		t.Fatal(err)
	}
	var orgCount, urlCount, auditCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM organizations WHERE id=?`, first.ID).Scan(&orgCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM urls WHERE org_id=?`, first.ID).Scan(&urlCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_audit_log WHERE org_id=? AND slug_snapshot=?`, first.ID, first.Slug).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if orgCount != 0 || urlCount != 0 || auditCount != 1 {
		t.Fatalf("purge counts organization=%d URLs=%d slug-snapshotted audits=%d", orgCount, urlCount, auditCount)
	}
}
