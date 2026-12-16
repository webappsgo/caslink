package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestOrganizationSettingsExposeAndUpdateMemberPreferences(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "org-prefs-owner", "org-prefs-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Preferences", "org-prefs")
	if err != nil {
		t.Fatal(err)
	}

	request := func(method, body string) *http.Request {
		r := httptest.NewRequest(method, "/api/v1/orgs/org-prefs/settings", strings.NewReader(body))
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("slug", org.Slug)
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
		return r.WithContext(context.WithValue(ctx, UserContextKey, owner))
	}

	read := httptest.NewRecorder()
	h.APIOrgSettings(read, request(http.MethodGet, ""))
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"default_role": "member"`) {
		t.Fatalf("GET settings status=%d body=%s", read.Code, read.Body)
	}

	update := httptest.NewRecorder()
	h.APIUpdateOrg(update, request(http.MethodPatch, `{"default_role":"admin","require_2fa":true}`))
	if update.Code != http.StatusOK {
		t.Fatalf("PATCH settings status=%d body=%s", update.Code, update.Body)
	}
	prefs, err := orgs.GetOrCreateOrgPreferences(context.Background(), org.ID)
	if err != nil || prefs.DefaultMemberRole != "admin" || !prefs.Require2FA {
		t.Fatalf("updated preferences=%#v err=%v", prefs, err)
	}

	invalid := httptest.NewRecorder()
	h.APIUpdateOrg(invalid, request(http.MethodPatch, `{"default_role":"owner"}`))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid role status=%d body=%s", invalid.Code, invalid.Body)
	}
}

func TestOrganizationInvitePreferenceBlocksAdminInvites(t *testing.T) {
	h, orgs, auth, st := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "org-invite-owner", "org-invite-owner@caslink.test")
	admin := registerTestUser(t, auth, "org-invite-admin", "org-invite-admin@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Invite Policy", "invite-policy")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMemberByUserID(context.Background(), org.ID, admin.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE org_preferences SET allow_invites=0 WHERE org_id=?`, org.ID); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/invite-policy/invites", strings.NewReader(`{"email":"new@caslink.test"}`))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("slug", org.Slug)
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	r = r.WithContext(context.WithValue(ctx, UserContextKey, admin))
	response := httptest.NewRecorder()
	h.APICreateOrgInvite(response, r)
	if response.Code != http.StatusForbidden {
		t.Fatalf("admin invite status=%d body=%s", response.Code, response.Body)
	}
}
