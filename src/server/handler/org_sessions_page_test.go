package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestOrgSessionsPageRequiresOrganizationManager(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "orgsessionowner", "orgsessionowner@caslink.test")
	member := registerTestUser(t, authService, "orgsessionmember", "orgsessionmember@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Session Page Org", "session-page-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatalf("AddMemberByUserID failed: %v", err)
	}
	for range 26 {
		if _, _, err := authService.CreateUserSessionWithMetadata(context.Background(), member.ID, false, "192.0.2.80", "Browser/1"); err != nil {
			t.Fatalf("CreateUserSessionWithMetadata failed: %v", err)
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/security/sessions", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, member)
	response := httptest.NewRecorder()
	h.OrgSessionsPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("member request status = %d, want %d", response.Code, http.StatusForbidden)
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/security/sessions", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response = httptest.NewRecorder()
	h.OrgSessionsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("owner request status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	for _, fragment := range []string{"Session Page Org", "sessions · page 1", "192.0.2.80", "Browser/1", "page=2", `method="POST"`, `name="csrf_token"`, "/revoke"} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("organization session page is missing %q", fragment)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/security/sessions?page=2", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response = httptest.NewRecorder()
	h.OrgSessionsPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "page=1") {
		t.Fatalf("second page did not include previous-page navigation: status=%d body=%s", response.Code, response.Body.String())
	}
	sessions, _, err := orgService.ListOrgSessions(context.Background(), org.ID, 1, 1)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("list org sessions for revoke: sessions=%d err=%v", len(sessions), err)
	}
	revoke := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/security/sessions/"+sessions[0].SessionID+"/revoke", nil)
	revoke = withChiURLParam(revoke, "slug", org.Slug)
	revoke = withChiURLParam(revoke, "session_id", sessions[0].SessionID)
	revoke = withUser(revoke, owner)
	revokeResponse := httptest.NewRecorder()
	h.OrgRevokeSessionAction(revokeResponse, revoke)
	if revokeResponse.Code != http.StatusSeeOther || revokeResponse.Header().Get("Location") != "/orgs/"+org.Slug+"/security/sessions" || revokeResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("revoke action status=%d headers=%v body=%s", revokeResponse.Code, revokeResponse.Header(), revokeResponse.Body.String())
	}
}

func TestOrgSecurityAndAuditExportPagesRequireManagers(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	h.SetOrgAuditService(service.NewOrgAuditService(st))
	owner := registerTestUser(t, authService, "orgsecurityowner", "orgsecurityowner@caslink.test")
	member := registerTestUser(t, authService, "orgsecuritymember", "orgsecuritymember@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Security Page Org", "security-page-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	for _, page := range []struct {
		path    string
		handler http.HandlerFunc
		content string
	}{
		{"/orgs/" + org.Slug + "/security", h.OrgSecurityPage, "/security/sessions"},
		{"/orgs/" + org.Slug + "/security/audit/export", h.OrgAuditPage, `name="format"`},
	} {
		request := withChiURLParam(httptest.NewRequest(http.MethodGet, page.path, nil), "slug", org.Slug)
		request = withUser(request, member)
		response := httptest.NewRecorder()
		page.handler(response, request)
		if response.Code != http.StatusForbidden {
			t.Errorf("member page %s status=%d, want 403", page.path, response.Code)
		}
		request = withChiURLParam(httptest.NewRequest(http.MethodGet, page.path, nil), "slug", org.Slug)
		request = withUser(request, owner)
		response = httptest.NewRecorder()
		page.handler(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), page.content) {
			t.Errorf("owner page %s status=%d body=%s", page.path, response.Code, response.Body.String())
		}
	}
}
