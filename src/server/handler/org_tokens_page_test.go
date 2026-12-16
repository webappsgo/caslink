package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestOrgTokensPageRequiresOrganizationManager(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "tokenpageowner", "tokenpageowner@caslink.test")
	member := registerTestUser(t, authService, "tokenpagemember", "tokenpagemember@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Token Page Org", "token-page-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatalf("AddMemberByUserID failed: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/tokens?lang=fr", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.OrgTokensPage)).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	if want := i18n.T("fr", "errors.unauthorized"); !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French organization-token error missing translated message %q: %s", want, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/tokens", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, member)
	response = httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("member request status = %d, want %d", response.Code, http.StatusForbidden)
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/tokens", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response = httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("owner request status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	for _, fragment := range []string{`method="POST"`, `name="csrf_token"`, `name="scope"`, `name="expiration"`, `name="custom_expiration"`, `value="default" selected`} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("organization token page is missing control %q", fragment)
		}
	}
}

func TestOrgTokensPageCreatesConfiguredDefaultExpiry(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	orgService.SetTokenExpiryPolicy(30*24*time.Hour, 60*24*time.Hour)
	owner := registerTestUser(t, authService, "tokendefaultowner", "tokendefaultowner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Token Default Org", "token-default-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	form := "action=create&name=release-bot&scope=read&expiration=default"
	request := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/tokens", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response := httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}

	tokens, err := orgService.ListOrgTokens(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ExpiresAt == nil {
		t.Fatalf("created token metadata = %+v", tokens)
	}
	remaining := time.Until(*tokens[0].ExpiresAt)
	if remaining < 29*24*time.Hour || remaining > 30*24*time.Hour {
		t.Fatalf("default token expiry remaining = %s, want about 30 days", remaining)
	}
}

func TestOrgTokensPageCreatesScopedExpiringTokenOnce(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "tokencreateowner", "tokencreateowner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Token Create Org", "token-create-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	form := "action=create&name=release-bot&scope=read&expiration=7d"
	request := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/tokens", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response := httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("created token response cache policy = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	if !strings.Contains(response.Body.String(), "org_") || !strings.Contains(response.Body.String(), "Copy this token now") {
		t.Fatal("creation response did not show the one-time token and warning")
	}

	tokens, err := orgService.ListOrgTokens(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 1 || tokens[0].Name != "release-bot" || len(tokens[0].Permissions) != 1 || tokens[0].Permissions[0] != "read" {
		t.Fatalf("created token metadata = %+v", tokens)
	}
	if tokens[0].ExpiresAt == nil || !tokens[0].ExpiresAt.After(time.Now()) {
		t.Fatalf("token expiry was not saved in the future: %+v", tokens[0].ExpiresAt)
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/tokens", nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response = httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if strings.Contains(response.Body.String(), "org_") {
		t.Fatal("subsequent GET exposed a raw token that should only be shown once")
	}
}

func TestOrgTokensPageRevokesOnlyOrganizationToken(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "tokenrevokeowner", "tokenrevokeowner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Token Revoke Org", "token-revoke-org")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	token, _, err := orgService.CreateOrgToken(context.Background(), org.ID, owner.ID, "revoke-me", []string{"read"})
	if err != nil {
		t.Fatalf("CreateOrgToken failed: %v", err)
	}

	form := "action=revoke&token_id=" + strconv.FormatInt(token.ID, 10)
	request := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/tokens", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response := httptest.NewRecorder()
	h.OrgTokensPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/orgs/"+org.Slug+"/tokens?revoked=1" {
		t.Fatalf("revoke response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	tokens, err := orgService.ListOrgTokens(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 0 {
		t.Fatalf("expected revoked token to be removed, got %d tokens", len(tokens))
	}
}

func TestParseOrgTokenExpiry(t *testing.T) {
	now := time.Date(2026, time.January, 15, 12, 30, 0, 0, time.UTC)
	for _, test := range []struct {
		period string
		want   time.Time
	}{
		{period: "never"},
		{period: "7d", want: now.AddDate(0, 0, 7)},
		{period: "1m", want: now.AddDate(0, 1, 0)},
		{period: "6m", want: now.AddDate(0, 6, 0)},
		{period: "1y", want: now.AddDate(1, 0, 0)},
		{period: "custom", want: time.Date(2026, time.January, 20, 23, 59, 59, 999999999, time.UTC)},
	} {
		date := ""
		if test.period == "custom" {
			date = "2026-01-20"
		}
		expiresAt, err := parseOrgTokenExpiry(now, test.period, date)
		if err != nil {
			t.Fatalf("parseOrgTokenExpiry(%q) error: %v", test.period, err)
		}
		if test.want.IsZero() {
			if expiresAt != nil {
				t.Errorf("parseOrgTokenExpiry(%q) = %v, want no expiry", test.period, expiresAt)
			}
		} else if expiresAt == nil || !expiresAt.Equal(test.want) {
			t.Errorf("parseOrgTokenExpiry(%q) = %v, want %v", test.period, expiresAt, test.want)
		}
	}
	if _, err := parseOrgTokenExpiry(now, "custom", "2026-01-14"); err == nil {
		t.Error("past custom date was accepted")
	}
	if _, err := parseOrgTokenExpiry(now, "unsupported", ""); err == nil {
		t.Error("unsupported expiration was accepted")
	}
}
