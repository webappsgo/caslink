package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminOrganizationAuditPageAuthorizationFiltersAndEntries(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	unauthorized := httptest.NewRecorder()
	h.AdminOrgAudit(unauthorized, withChiURLParam(httptest.NewRequest(http.MethodGet, "/server/admin/orgs/missing/audit", nil), "slug", "missing"))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated status = %d, want redirect", unauthorized.Code)
	}
	cookie := seedAdminSession(t, h, auth)
	request := func(slug, query string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/server/admin/orgs/"+slug+"/audit"+query, nil)
		r.AddCookie(cookie)
		return withChiURLParam(r, "slug", slug)
	}
	missing := httptest.NewRecorder()
	h.AdminOrgAudit(missing, request("missing", ""))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing organization status = %d, want 404", missing.Code)
	}

	user := registerTestUser(t, service.NewAuthService(st), "audit-page-owner", "audit-page-owner@caslink.test")
	orgService := service.NewOrgService(st)
	org, err := orgService.CreateOrganization(t.Context(), user.ID, "Audit page", "audit-page")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.orgAuditService.Record(t.Context(), org.ID, &user.ID, "org.member.added", "user:42", "role=member"); err != nil {
		t.Fatal(err)
	}
	invalid := httptest.NewRecorder()
	h.AdminOrgAudit(invalid, request("audit-page", "?actor=not-a-number"))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid-filter status = %d, want 400", invalid.Code)
	}
	valid := httptest.NewRecorder()
	h.AdminOrgAudit(valid, request("audit-page", "?event_type=org.member.added"))
	if valid.Code != http.StatusOK || !strings.Contains(valid.Body.String(), "org.member.added") || !strings.Contains(valid.Body.String(), "Organization Audit") {
		t.Fatalf("audit page status/content invalid: %d %s", valid.Code, valid.Body.String())
	}
}
