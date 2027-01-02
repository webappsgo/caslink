package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/acmedns"
	"github.com/webappsgo/caslink/src/server/store"
)

func newDomainTestHandler(t *testing.T) (*DomainHandler, *service.OrgService, *service.AuthService, *service.User) {
	t.Helper()

	st := newSchemaTestStore(t)
	domainService := service.NewDomainService(st, config.CustomDomainsConfig{})
	orgService := service.NewOrgService(st)
	authService := service.NewAuthService(st)

	user, err := authService.RegisterUser(context.Background(), "alice", "alice@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	auditService := service.NewAuditService(st)
	return NewDomainHandler(domainService, authService, orgService, auditService), orgService, authService, user
}

func TestListUserDomainsLocalizesAuthenticationError(t *testing.T) {
	h := NewDomainHandler(nil, nil, nil, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ListUserDomains)).ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	if !strings.Contains(response.Body.String(), i18n.T("fr", "errors.unauthorized")) {
		t.Fatalf("response does not contain the French message: %s", response.Body.String())
	}
}

// TestListUserDomainsUnauthenticated verifies 401 when no user is attached.
func TestListUserDomainsUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil)
	w := httptest.NewRecorder()
	h.ListUserDomains(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if body.OK {
		t.Errorf("expected ok:false")
	}
	if body.Error != "UNAUTHORIZED" {
		t.Errorf("expected UNAUTHORIZED, got %q", body.Error)
	}
}

// TestListUserDomainsEmpty verifies a 200 with an empty domains list for a
// user with none configured.
func TestListUserDomainsEmpty(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.ListUserDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPISetUserDomainTargetSupportsMainNamespaceOnly(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	domain, err := h.domainService.AddDomain(context.Background(), "user", user.ID, "target.example.com")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/target.example.com/target", strings.NewReader(`{"target":null}`))
	request = withUser(request, user)
	request = withChiURLParam(request, "domain", domain.Domain)
	response := httptest.NewRecorder()
	h.APISetUserDomainTarget(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Domain struct {
				Target json.RawMessage `json:"target"`
			} `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || string(body.Data.Domain.Target) != "null" {
		t.Fatalf("response target = %s, ok=%v", body.Data.Domain.Target, body.OK)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/target.example.com/target", strings.NewReader(`{"target":{"type":"profile","id":"12"}}`))
	request = withUser(request, user)
	request = withChiURLParam(request, "domain", domain.Domain)
	response = httptest.NewRecorder()
	h.APISetUserDomainTarget(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unsupported target status = %d, want 404: %s", response.Code, response.Body.String())
	}
}

func TestAPISetUserDomainUseRequiresStrictBoolean(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	domain, err := h.domainService.AddDomain(context.Background(), "user", user.ID, "boolean.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []struct {
		name  string
		field string
		run   func(http.ResponseWriter, *http.Request)
	}{
		{"web", "web_enabled", h.APISetUserDomainWeb},
		{"subdomains", "cover_subdomains", h.APISetUserDomainSubdomains},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, body := range []string{`{"` + endpoint.field + `":"false"}`, `{"` + endpoint.field + `":0}`, `{"` + endpoint.field + `":false,"extra":true}`, `{"` + endpoint.field + `":false,"` + endpoint.field + `":true}`, `{"` + endpoint.field + `":false} {}`} {
				r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/boolean.example.com/"+endpoint.name, strings.NewReader(body))
				r = withUser(r, user)
				r = withChiURLParam(r, "domain", domain.Domain)
				w := httptest.NewRecorder()
				endpoint.run(w, r)
				if w.Code != http.StatusBadRequest {
					t.Errorf("body %s status=%d, want 400", body, w.Code)
				}
			}
			r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/boolean.example.com/"+endpoint.name, strings.NewReader(`{"`+endpoint.field+`":false}`))
			r = withUser(r, user)
			r = withChiURLParam(r, "domain", domain.Domain)
			w := httptest.NewRecorder()
			endpoint.run(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("boolean false status=%d, want 200: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAPIOrgDomainReadsRequireOwnerOrAdmin(t *testing.T) {
	h, orgs, auth, owner := newDomainTestHandler(t)
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Domain Access Org", "domain-access-org")
	if err != nil {
		t.Fatal(err)
	}
	member, err := auth.RegisterUser(context.Background(), "domainreader", "domainreader@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMemberByEmail(context.Background(), org.ID, member.Email, "member"); err != nil {
		t.Fatal(err)
	}
	domainName := seedOrgDomain(t, h, org.ID, "readrestricted.example.com")
	token := &service.TokenRecord{OwnerType: "user", OwnerID: member.ID}
	for _, endpoint := range []struct {
		name string
		path string
		run  func(http.ResponseWriter, *http.Request)
	}{
		{"list", "/domains", h.APIListOrgDomains},
		{"detail", "/domains/" + domainName, h.APIGetOrgDomain},
		{"dns", "/domains/" + domainName + "/dns", h.APIOrgDomainDNS},
		{"ssl", "/domains/" + domainName + "/ssl", h.APIOrgDomainSSL},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+endpoint.path, nil), token)
			r = withChiURLParam(r, "slug", org.Slug)
			r = withChiURLParam(r, "domain", domainName)
			w := httptest.NewRecorder()
			endpoint.run(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("member status=%d, want 403: %s", w.Code, w.Body.String())
			}
		})
	}
}

// TestAddUserDomainUnauthenticated verifies 401 when no user is attached.
func TestAddUserDomainUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"caslink.test"}`))
	w := httptest.NewRecorder()
	h.AddUserDomain(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestAddUserDomainInvalidBody verifies 400 on malformed JSON, using the
// canonical error envelope.
func TestAddUserDomainInvalidBody(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader("{not json"))
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddUserDomain(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if body.Error != "BAD_REQUEST" {
		t.Errorf("expected BAD_REQUEST, got %q", body.Error)
	}
}

// TestAddUserDomainSuccess verifies the happy path creates a domain and
// returns 201.
func TestAddUserDomainSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"links.caslink.test"}`))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddUserDomain(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Domain map[string]json.RawMessage `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, key := range []string{"id", "domain", "web_enabled", "cover_subdomains", "status", "verification_status", "verification_token"} {
		if _, ok := body.Data.Domain[key]; !ok {
			t.Errorf("domain response is missing %q: %s", key, w.Body.String())
		}
	}
	for _, key := range []string{"ID", "Domain", "VerificationToken", "SSLCredentials", "SSLCertPEM", "SSLKeyPEM"} {
		if _, ok := body.Data.Domain[key]; ok {
			t.Errorf("domain response exposed non-contract field %q", key)
		}
	}
}

// TestAddUserDomainDuplicateRejected verifies adding the same domain twice
// fails with 400 (service-level "domain already exists" error).
func TestAddUserDomainDuplicateRejected(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	body := `{"domain":"dup.caslink.test"}`
	r1 := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(body))
	r1 = withUser(r1, user)
	w1 := httptest.NewRecorder()
	h.AddUserDomain(w1, r1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("expected first add to succeed with 201, got %d: %s", w1.Code, w1.Body.String())
	}

	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(body))
	r2 = withUser(r2, user)
	w2 := httptest.NewRecorder()
	h.AddUserDomain(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected duplicate add to fail with 400, got %d: %s", w2.Code, w2.Body.String())
	}
}

// TestVerifyUserDomainUnauthenticated verifies 401 when no user is attached.
func TestVerifyUserDomainUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/caslink.test/verify", nil)
	r = withChiURLParam(r, "domain", "caslink.test")
	w := httptest.NewRecorder()
	h.VerifyUserDomain(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestVerifyUserDomainNotFound verifies 404 when the named domain does not
// belong to (or does not exist for) the authenticated user.
func TestVerifyUserDomainNotFound(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/nope.caslink.test/verify", nil)
	r = withChiURLParam(r, "domain", "nope.caslink.test")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.VerifyUserDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if body.Error != "NOT_FOUND" {
		t.Errorf("expected NOT_FOUND, got %q", body.Error)
	}
}

// TestVerifyUserDomainOwnedButUnverifiable verifies that a domain the user
// does own reaches the real DNS-TXT verification step (VerifyDomain) rather
// than being rejected earlier as not-found, and since no such DNS record
// exists in this hermetic test environment, verification fails with 400 —
// never silently bypassed/mocked.
func TestVerifyUserDomainOwnedButUnverifiable(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	addBody := `{"domain":"unverified.example.invalid"}`
	addReq := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(addBody))
	addReq = withUser(addReq, user)
	addW := httptest.NewRecorder()
	h.AddUserDomain(addW, addReq)
	if addW.Code != http.StatusCreated {
		t.Fatalf("expected add to succeed with 201, got %d: %s", addW.Code, addW.Body.String())
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/unverified.example.invalid/verify", nil)
	r = withChiURLParam(r, "domain", "unverified.example.invalid")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.VerifyUserDomain(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (no DNS TXT record present), got %d: %s", w.Code, w.Body.String())
	}
}

// TestListOrgDomainsUnauthenticated verifies 401 when no user is attached.
func TestListOrgDomainsUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/acme/domains", nil)
	r = withChiURLParam(r, "slug", "acme")
	w := httptest.NewRecorder()
	h.ListOrgDomains(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestListOrgDomainsOrgNotFound verifies 404 for an unknown org slug.
func TestListOrgDomainsOrgNotFound(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/nonexistent/domains", nil)
	r = withChiURLParam(r, "slug", "nonexistent")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.ListOrgDomains(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// TestListOrgDomainsForbiddenForNonMember verifies 403 when the requesting
// user is not a member of the organization.
func TestListOrgDomainsForbiddenForNonMember(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	owner := &service.User{ID: 99, Username: "owner"}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.ListOrgDomains(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// TestListOrgDomainsSuccessForOwner verifies the organization owner can list domains.
func TestListOrgDomainsSuccessForOwner(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.ListOrgDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAddOrgDomainUnauthenticated verifies 401 when no user is attached.
func TestAddOrgDomainUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/acme/domains", strings.NewReader(`{"domain":"acme.caslink.test"}`))
	r = withChiURLParam(r, "slug", "acme")
	w := httptest.NewRecorder()
	h.AddOrgDomain(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestAddOrgDomainOrgNotFound verifies 404 for an unknown org slug.
func TestAddOrgDomainOrgNotFound(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/nonexistent/domains", strings.NewReader(`{"domain":"x.caslink.test"}`))
	r = withChiURLParam(r, "slug", "nonexistent")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddOrgDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAddOrgDomainForbiddenForMemberRole verifies a plain "member" (not
// owner/admin) cannot add a domain.
func TestAddOrgDomainForbiddenForMemberRole(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)

	owner, err := authService.RegisterUser(context.Background(), "orgowner", "owner@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "alice@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader(`{"domain":"acme.caslink.test"}`))
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddOrgDomain(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAddOrgDomainSuccessForOwner verifies the org owner can add a domain,
// and the response uses the canonical {ok:true,data:{...}} envelope with the
// "domain" key living directly inside data (no double-wrapped inner "ok").
func TestAddOrgDomainSuccessForOwner(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader(`{"domain":"acme.caslink.test"}`))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddOrgDomain(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !env.OK {
		t.Errorf("expected ok:true, got %v", env.OK)
	}
	if _, hasDomain := env.Data["domain"]; !hasDomain {
		t.Errorf("expected a domain field in the response, got %v", env.Data)
	}
	if _, doubleWrapped := env.Data["ok"]; doubleWrapped {
		t.Errorf("data must not carry a nested ok key (double-wrapped envelope): %v", env.Data)
	}
}

// TestVerifyOrgDomainUnauthenticated verifies 401 when no user is attached.
func TestVerifyOrgDomainUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/acme/domains/acme.caslink.test/verify", nil)
	r = withChiURLParam(r, "slug", "acme")
	r = withChiURLParam(r, "domain", "acme.caslink.test")
	w := httptest.NewRecorder()
	h.VerifyOrgDomain(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestVerifyOrgDomainForbiddenForMemberRole verifies a plain "member" cannot
// trigger verification.
func TestVerifyOrgDomainForbiddenForMemberRole(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)

	owner, err := authService.RegisterUser(context.Background(), "orgowner", "owner@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "alice@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains/acme.caslink.test/verify", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", "acme.caslink.test")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.VerifyOrgDomain(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// TestVerifyOrgDomainNotFound verifies 404 when the named domain is not one of
// the organization's domains, even for an authorized owner.
func TestVerifyOrgDomainNotFound(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains/nope.caslink.test/verify", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", "nope.caslink.test")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.VerifyOrgDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// TestVerifyOrgDomainOwnedButUnverifiable verifies that a domain the org does
// own reaches the real DNS-TXT verification step (VerifyDomain) rather than
// being rejected earlier as not-found; with no such DNS record present it
// fails with 400 — never silently bypassed.
func TestVerifyOrgDomainOwnedButUnverifiable(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	addReq := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader(`{"domain":"unverified.example.invalid"}`))
	addReq = withChiURLParam(addReq, "slug", org.Slug)
	addReq = withUser(addReq, user)
	addW := httptest.NewRecorder()
	h.AddOrgDomain(addW, addReq)
	if addW.Code != http.StatusCreated {
		t.Fatalf("expected add to succeed with 201, got %d: %s", addW.Code, addW.Body.String())
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains/unverified.example.invalid/verify", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", "unverified.example.invalid")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.VerifyOrgDomain(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (no DNS TXT record present), got %d: %s", w.Code, w.Body.String())
	}
}

// TestAddOrgDomainInvalidBody verifies 400 on malformed JSON for an
// authorized (owner) caller.
func TestAddOrgDomainInvalidBody(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader("{not json"))
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.AddOrgDomain(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// ---- API mirror handlers (/api/v1) -------------------------------------

// TestAPIListUserDomainsBearerUserToken verifies the bearer path resolves the
// token owner and returns 200 with the canonical envelope.
func TestAPIListUserDomainsBearerUserToken(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil), rec)
	w := httptest.NewRecorder()
	h.APIListUserDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !env.OK {
		t.Errorf("expected ok:true")
	}
	if _, ok := env.Data["domains"]; !ok {
		t.Errorf("expected a domains field, got %v", env.Data)
	}
}

// TestAPIListUserDomainsBearerNonUserTokenRejected verifies an admin- or
// org-scoped token cannot reach a user-owned domain list.
func TestAPIListUserDomainsBearerNonUserTokenRejected(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	rec := &service.TokenRecord{OwnerType: "admin", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil), rec)
	w := httptest.NewRecorder()
	h.APIListUserDomains(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIListUserDomainsUnauthenticated verifies 401 with neither session nor
// bearer token.
func TestAPIListUserDomainsUnauthenticated(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil)
	w := httptest.NewRecorder()
	h.APIListUserDomains(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestAPIAddUserDomainBearerSuccess verifies the bearer path can create a
// domain and returns 201 with the DNS instructions.
func TestAPIAddUserDomainBearerSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"api.caslink.test"}`)), rec)
	w := httptest.NewRecorder()
	h.APIAddUserDomain(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, ok := env.Data["dns_instructions"]; !ok {
		t.Errorf("expected dns_instructions in response, got %v", env.Data)
	}
}

// TestAPIVerifyUserDomainNotFound verifies 404 when the named domain is not
// owned by the bearer's user.
func TestAPIVerifyUserDomainNotFound(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/nope.caslink.test/verify", nil), rec)
	r = withChiURLParam(r, "domain", "nope.caslink.test")
	w := httptest.NewRecorder()
	h.APIVerifyUserDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIListOrgDomainsBearerNonMemberForbidden verifies a user-scoped bearer
// token for a non-member gets 403.
func TestAPIListOrgDomainsBearerNonMemberForbidden(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)

	owner, err := authService.RegisterUser(context.Background(), "orgowner2", "owner2@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains", nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	w := httptest.NewRecorder()
	h.APIListOrgDomains(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIAddOrgDomainBearerMemberRoleForbidden verifies a plain member cannot
// add an org domain via the API.
func TestAPIAddOrgDomainBearerMemberRoleForbidden(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)

	owner, err := authService.RegisterUser(context.Background(), "orgowner3", "owner3@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "alice@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader(`{"domain":"acme.caslink.test"}`)), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	w := httptest.NewRecorder()
	h.APIAddOrgDomain(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIAddOrgDomainBearerOwnerSuccess verifies the org owner can add a domain
// via the API bearer path.
func TestAPIAddOrgDomainBearerOwnerSuccess(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains", strings.NewReader(`{"domain":"acme.caslink.test"}`)), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	w := httptest.NewRecorder()
	h.APIAddOrgDomain(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
}

// seedUserDomain adds a domain for the given user directly through the service
// and returns its stored name (normalized). Used by the admin-handler tests.
func seedUserDomain(t *testing.T, h *DomainHandler, userID int64, name string) string {
	t.Helper()
	d, err := h.domainService.AddDomain(context.Background(), "user", userID, name)
	if err != nil {
		t.Fatalf("seed AddDomain(%q) failed: %v", name, err)
	}
	return d.Domain
}

// adminBearerReq builds a request carrying an admin-scoped bearer record and a
// chi {domain} URL param, mirroring what RequireBearerAdmin admits at runtime.
func adminBearerReq(method, target, domain string) *http.Request {
	rec := &service.TokenRecord{OwnerType: "admin", OwnerID: 1}
	r := withBearer(httptest.NewRequest(method, target, nil), rec)
	if domain != "" {
		r = withChiURLParam(r, "domain", domain)
	}
	return r
}

// TestAPIAdminListDomains verifies the admin list returns every owner's domain
// with the canonical paginated envelope.
func TestAPIAdminListDomains(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	seedUserDomain(t, h, user.ID, "one.caslink.test")
	seedUserDomain(t, h, user.ID, "two.caslink.test")

	r := adminBearerReq(http.MethodGet, "/api/v1/server/admin/domains", "")
	w := httptest.NewRecorder()
	h.APIAdminListDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !body.OK {
		t.Errorf("expected ok:true")
	}
	if body.Pagination == nil || body.Pagination.Total != 2 {
		t.Errorf("expected pagination total 2, got %+v", body.Pagination)
	}
}

// TestAPIAdminGetDomain verifies detail lookup by name, and 404 for unknown.
func TestAPIAdminGetDomain(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "get.caslink.test")

	r := adminBearerReq(http.MethodGet, "/api/v1/server/admin/domains/"+name, name)
	w := httptest.NewRecorder()
	h.APIAdminGetDomain(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	r2 := adminBearerReq(http.MethodGet, "/api/v1/server/admin/domains/nope.caslink.test", "nope.caslink.test")
	w2 := httptest.NewRecorder()
	h.APIAdminGetDomain(w2, r2)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown domain, got %d", w2.Code)
	}
}

// TestAPIAdminSuspendUnsuspendDomain verifies suspend then unsuspend flips the
// stored status, and that both succeed for an admin.
func TestAPIAdminSuspendUnsuspendDomain(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "susp.caslink.test")

	rs := adminBearerReq(http.MethodPost, "/api/v1/server/admin/domains/"+name+"/suspend", name)
	ws := httptest.NewRecorder()
	h.APIAdminSuspendDomain(ws, rs)
	if ws.Code != http.StatusOK {
		t.Fatalf("suspend: expected 200, got %d: %s", ws.Code, ws.Body.String())
	}
	if d, err := h.domainService.GetDomainByName(context.Background(), name); err != nil || d.Status != "suspended" {
		t.Fatalf("expected status suspended, got %v (err %v)", statusOf(d), err)
	}

	ru := adminBearerReq(http.MethodPost, "/api/v1/server/admin/domains/"+name+"/unsuspend", name)
	wu := httptest.NewRecorder()
	h.APIAdminUnsuspendDomain(wu, ru)
	if wu.Code != http.StatusOK {
		t.Fatalf("unsuspend: expected 200, got %d: %s", wu.Code, wu.Body.String())
	}
	if d, err := h.domainService.GetDomainByName(context.Background(), name); err != nil || d.Status == "suspended" {
		t.Fatalf("expected non-suspended status after unsuspend, got %v (err %v)", statusOf(d), err)
	}
}

// TestAPIAdminDeleteDomain verifies force-delete removes the domain (404 after).
func TestAPIAdminDeleteDomain(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "del.caslink.test")

	r := adminBearerReq(http.MethodDelete, "/api/v1/server/admin/domains/"+name, name)
	w := httptest.NewRecorder()
	h.APIAdminDeleteDomain(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("delete: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err == nil {
		t.Fatalf("expected domain gone after delete")
	}
}

// TestAPIAdminSuspendDomainNotFound verifies 404 when suspending an unknown
// domain rather than a 400 or a panic.
func TestAPIAdminSuspendDomainNotFound(t *testing.T) {
	h, _, _, _ := newDomainTestHandler(t)
	r := adminBearerReq(http.MethodPost, "/api/v1/server/admin/domains/ghost.caslink.test/suspend", "ghost.caslink.test")
	w := httptest.NewRecorder()
	h.APIAdminSuspendDomain(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIAdminSSLRenewRequiresExistingConfiguredDomain(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "renew.caslink.test")
	r := adminBearerReq(http.MethodPost, "/api/v1/server/admin/domains/"+name+"/ssl/renew", name)
	w := httptest.NewRecorder()
	h.APIAdminSSLRenew(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "SSL not configured") {
		t.Fatalf("renew without configured SSL status=%d body=%s", w.Code, w.Body.String())
	}

	missing := adminBearerReq(http.MethodPost, "/api/v1/server/admin/domains/missing.caslink.test/ssl/renew", "missing.caslink.test")
	missingResponse := httptest.NewRecorder()
	h.APIAdminSSLRenew(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("renew missing domain status=%d body=%s", missingResponse.Code, missingResponse.Body.String())
	}
}

// statusOf is a nil-safe accessor for a domain's status in test failure text.
func statusOf(d *service.CustomDomain) string {
	if d == nil {
		return "<nil>"
	}
	return d.Status
}

// seedOrgDomain adds an org-owned domain directly through the service layer.
func seedOrgDomain(t *testing.T, h *DomainHandler, orgID int64, name string) string {
	t.Helper()
	d, err := h.domainService.AddDomain(context.Background(), "org", orgID, name)
	if err != nil {
		t.Fatalf("seed org AddDomain(%q) failed: %v", name, err)
	}
	return d.Domain
}

// ---- user domain detail / dns / delete (CRUD parity) -------------------

// TestAPIGetUserDomainSuccess verifies the owner can read a single domain and
// gets both the domain object and its dns_instructions.
func TestAPIGetUserDomainSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "detail.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/"+name, nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIGetUserDomain(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, ok := env.Data["domain"]; !ok {
		t.Errorf("expected a domain field, got %v", env.Data)
	}
	if _, ok := env.Data["dns_instructions"]; !ok {
		t.Errorf("expected dns_instructions, got %v", env.Data)
	}
}

// TestAPIGetUserDomainNotFoundForOtherUser verifies one user cannot read
// another user's domain — it 404s rather than leaking the record.
func TestAPIGetUserDomainNotFoundForOtherUser(t *testing.T) {
	h, _, authService, owner := newDomainTestHandler(t)
	name := seedUserDomain(t, h, owner.ID, "private.caslink.test")

	other, err := authService.RegisterUser(context.Background(), "bob", "bob@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: other.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/"+name, nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIGetUserDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-user read, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIUserDomainDNSSuccess verifies the DNS-instructions-only endpoint.
func TestAPIUserDomainDNSSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "dns.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/"+name+"/dns", nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIUserDomainDNS(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, ok := env.Data["dns_instructions"]; !ok {
		t.Errorf("expected dns_instructions, got %v", env.Data)
	}
}

// TestAPIDeleteUserDomainSuccess verifies the owner deletes their domain and
// the row is actually removed.
func TestAPIDeleteUserDomainSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "gone.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodDelete, "/api/v1/users/domains/"+name, nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIDeleteUserDomain(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err == nil {
		t.Fatalf("expected domain gone after delete")
	}
}

// TestAPIDeleteUserDomainCrossOwnerRejected verifies one user cannot delete
// another user's domain — 404, and the row survives.
func TestAPIDeleteUserDomainCrossOwnerRejected(t *testing.T) {
	h, _, authService, owner := newDomainTestHandler(t)
	name := seedUserDomain(t, h, owner.ID, "keep.caslink.test")

	other, err := authService.RegisterUser(context.Background(), "mallory", "mallory@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: other.ID}
	r := withBearer(httptest.NewRequest(http.MethodDelete, "/api/v1/users/domains/"+name, nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIDeleteUserDomain(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-user delete, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err != nil {
		t.Fatalf("cross-user delete must not remove the row: %v", err)
	}
}

// ---- org domain detail / delete (CRUD parity) --------------------------

// TestAPIGetOrgDomainSuccessForOwner verifies the organization owner can read a domain.
func TestAPIGetOrgDomainSuccessForOwner(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)
	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	name := seedOrgDomain(t, h, org.ID, "org.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains/"+name, nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIGetOrgDomain(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIDeleteOrgDomainSuccessForOwner verifies the org owner deletes a domain
// and the row is removed.
func TestAPIDeleteOrgDomainSuccessForOwner(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)
	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	name := seedOrgDomain(t, h, org.ID, "orgdel.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/domains/"+name, nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIDeleteOrgDomain(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err == nil {
		t.Fatalf("expected org domain gone after delete")
	}
}

// TestAPIDeleteOrgDomainForbiddenForMember verifies a plain member (not
// owner/admin) cannot delete an org domain, and the row survives.
func TestAPIDeleteOrgDomainForbiddenForMember(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)
	owner, err := authService.RegisterUser(context.Background(), "orgowner3", "owner3@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "alice@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}
	name := seedOrgDomain(t, h, org.ID, "orgkeep.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/domains/"+name, nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIDeleteOrgDomain(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for member delete, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err != nil {
		t.Fatalf("forbidden delete must not remove the row: %v", err)
	}
}

// ---- user/org domain SSL status (read-only) ----------------------------

// TestAPIUserDomainSSLSuccess verifies the owner can read the SSL status and
// gets the ssl object back.
func TestAPIUserDomainSSLSuccess(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	name := seedUserDomain(t, h, user.ID, "ssl.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/"+name+"/ssl", nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIUserDomainSSL(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	ssl, ok := env.Data["ssl"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected ssl object, got %v", env.Data)
	}
	if ssl["challenge_type"] != "auto" {
		t.Errorf("expected automatic challenge selection, got %v", ssl["challenge_type"])
	}
	if auto, _ := ssl["auto_managed"].(bool); auto {
		t.Errorf("expected unverified domain SSL to remain unmanaged, got %v", ssl["auto_managed"])
	}
}

// TestAPIUserDomainSSLNotFoundForOtherUser verifies one user cannot read
// another user's SSL status — it 404s rather than leaking the record.
func TestAPIUserDomainSSLNotFoundForOtherUser(t *testing.T) {
	h, _, authService, owner := newDomainTestHandler(t)
	name := seedUserDomain(t, h, owner.ID, "sslprivate.caslink.test")

	other, err := authService.RegisterUser(context.Background(), "carol", "carol@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: other.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/"+name+"/ssl", nil), rec)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIUserDomainSSL(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-user ssl read, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIOrgDomainSSLSuccessForOwner verifies the organization owner can read SSL status.
func TestAPIOrgDomainSSLSuccessForOwner(t *testing.T) {
	h, orgService, _, user := newDomainTestHandler(t)
	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	name := seedOrgDomain(t, h, org.ID, "orgssl.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains/"+name+"/ssl", nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIOrgDomainSSL(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIOrgDomainSSLForbiddenForNonMember verifies a non-member cannot read
// an org domain's SSL status.
func TestAPIOrgDomainSSLForbiddenForNonMember(t *testing.T) {
	h, orgService, authService, user := newDomainTestHandler(t)
	owner, err := authService.RegisterUser(context.Background(), "sslowner", "sslowner@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	name := seedOrgDomain(t, h, org.ID, "orgsslkeep.caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/domains/"+name+"/ssl", nil), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", name)
	w := httptest.NewRecorder()
	h.APIOrgDomainSSL(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-member ssl read, got %d: %s", w.Code, w.Body.String())
	}
}

// ---- user/org domain SSL configure + renew (POST) ----------------------

// handlerSSLKey returns a deterministic 32-byte AES key for handler SSL tests.
func handlerSSLKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 7)
	}
	return k
}

// newSSLDomainTestHandler mirrors newDomainTestHandler but enables the DNS-01
// issuance path on the domain service with the supplied mock issuer, and also
// returns the backing store so tests can insert verified domains directly (the
// issuance path requires a verified+active row).
func newSSLDomainTestHandler(t *testing.T, issuer acmedns.Issuer) (*DomainHandler, *service.OrgService, *service.AuthService, *service.User, *store.Store) {
	t.Helper()

	st := newSchemaTestStore(t)
	domainService := service.NewDomainService(st, config.CustomDomainsConfig{})
	domainService.EnableDNS01SSL(issuer, handlerSSLKey(), 1, "admin@caslink.test", true, nil)
	orgService := service.NewOrgService(st)
	authService := service.NewAuthService(st)

	user, err := authService.RegisterUser(context.Background(), "alice", "alice@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	auditService := service.NewAuditService(st)
	return NewDomainHandler(domainService, authService, orgService, auditService), orgService, authService, user, st
}

// insertVerifiedDomainRow inserts a verified+active custom_domains row so the
// SSL issuance path can run against it in handler tests.
func insertVerifiedDomainRow(t *testing.T, st *store.Store, ownerType string, ownerID int64, domain string, wildcard bool) {
	t.Helper()
	_, err := st.UsersDB.Exec(
		`INSERT INTO custom_domains
		 (owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verified_at, status, ssl_status)
		 VALUES (?, ?, ?, 0, ?, 'verified', ?, 'active', 'none')`,
		ownerType, ownerID, domain, wildcard, time.Now())
	if err != nil {
		t.Fatalf("insert verified domain %q: %v", domain, err)
	}
}

// registerHandlerTestProvider registers a DNS provider factory (requiring an
// api_token) under a unique name for the duration of a handler test.
func registerHandlerTestProvider(name string) {
	acmedns.RegisterProvider(name, func(creds map[string]string) (acmedns.DNSChallengeProvider, error) {
		if creds["api_token"] == "" {
			return nil, errors.New("missing api_token")
		}
		return acmedns.NewMockProvider(name), nil
	})
}

// TestAPIUserDomainSSLConfigureUnauthenticated verifies 401 with no acting user.
func TestAPIUserDomainSSLConfigureUnauthenticated(t *testing.T) {
	h, _, _, _, _ := newSSLDomainTestHandler(t, &acmedns.MockIssuer{})

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/x.caslink.test/ssl", strings.NewReader(`{"challenge":"auto"}`))
	r = withChiURLParam(r, "domain", "x.caslink.test")
	w := httptest.NewRecorder()
	h.APIUserDomainSSLConfigure(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestAPIUserDomainSSLConfigureAutoStatusOnly verifies the automatic-challenge
// path issues nothing synchronously and returns the current SSL status plus a
// message noting issuance is automatic.
func TestAPIUserDomainSSLConfigureAutoStatusOnly(t *testing.T) {
	h, _, _, user, st := newSSLDomainTestHandler(t, &acmedns.MockIssuer{})
	insertVerifiedDomainRow(t, st, "user", user.ID, "auto.caslink.test", false)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/auto.caslink.test/ssl", strings.NewReader(`{"challenge":"auto"}`)), rec)
	r = withChiURLParam(r, "domain", "auto.caslink.test")
	w := httptest.NewRecorder()
	h.APIUserDomainSSLConfigure(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, ok := env.Data["message"]; !ok {
		t.Errorf("expected a message noting automatic issuance, got %v", env.Data)
	}
	if _, ok := env.Data["ssl"].(map[string]interface{}); !ok {
		t.Errorf("expected ssl status object, got %v", env.Data)
	}
}

// TestAPIUserDomainSSLConfigureDNS01Success verifies the dns-01 path stores the
// provider, synchronously issues, and returns active SSL status.
func TestAPIUserDomainSSLConfigureDNS01Success(t *testing.T) {
	prov := "handler-dns01-provider"
	registerHandlerTestProvider(prov)
	issuer := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM: []byte("CERT"), KeyPEM: []byte("KEY"), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}}
	h, _, _, user, st := newSSLDomainTestHandler(t, issuer)
	insertVerifiedDomainRow(t, st, "user", user.ID, "dns01.caslink.test", false)

	body := `{"challenge":"dns-01","provider":"` + prov + `","credentials":{"api_token":"tok"}}`
	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/dns01.caslink.test/ssl", strings.NewReader(body)), rec)
	r = withChiURLParam(r, "domain", "dns01.caslink.test")
	w := httptest.NewRecorder()
	h.APIUserDomainSSLConfigure(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	ssl, ok := env.Data["ssl"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected ssl object, got %v", env.Data)
	}
	if ssl["status"] != "active" {
		t.Errorf("expected ssl status active, got %v", ssl["status"])
	}
	if d := issuer.Domains(); len(d) != 1 || d[0] != "dns01.caslink.test" {
		t.Errorf("issuer called with %v, want [dns01.caslink.test]", d)
	}
}

// TestAPIUserDomainSSLConfigureDNS01BadCredentials verifies a provider that
// rejects the supplied credentials maps to a 400.
func TestAPIUserDomainSSLConfigureDNS01BadCredentials(t *testing.T) {
	prov := "handler-dns01-badcreds"
	registerHandlerTestProvider(prov)
	h, _, _, user, st := newSSLDomainTestHandler(t, &acmedns.MockIssuer{})
	insertVerifiedDomainRow(t, st, "user", user.ID, "badcreds.caslink.test", false)

	body := `{"challenge":"dns-01","provider":"` + prov + `","credentials":{}}`
	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/badcreds.caslink.test/ssl", strings.NewReader(body)), rec)
	r = withChiURLParam(r, "domain", "badcreds.caslink.test")
	w := httptest.NewRecorder()
	h.APIUserDomainSSLConfigure(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad credentials, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIUserDomainSSLRenewNoProvider verifies renew on a verified domain with
// no DNS provider configured returns 400 (SSL not configured).
func TestAPIUserDomainSSLRenewNoProvider(t *testing.T) {
	h, _, _, user, st := newSSLDomainTestHandler(t, &acmedns.MockIssuer{})
	insertVerifiedDomainRow(t, st, "user", user.ID, "renewnp.caslink.test", false)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/renewnp.caslink.test/ssl/renew", nil), rec)
	r = withChiURLParam(r, "domain", "renewnp.caslink.test")
	w := httptest.NewRecorder()
	h.APIUserDomainSSLRenew(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for renew without provider, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIUserDomainSSLRenewSuccess verifies renew re-issues via the configured
// DNS provider after an initial dns-01 configure.
func TestAPIUserDomainSSLRenewSuccess(t *testing.T) {
	prov := "handler-renew-provider"
	registerHandlerTestProvider(prov)
	issuer := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM: []byte("CERT"), KeyPEM: []byte("KEY"), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}}
	h, _, _, user, st := newSSLDomainTestHandler(t, issuer)
	insertVerifiedDomainRow(t, st, "user", user.ID, "renew.caslink.test", false)

	configBody := `{"challenge":"dns-01","provider":"` + prov + `","credentials":{"api_token":"tok"}}`
	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	cr := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/renew.caslink.test/ssl", strings.NewReader(configBody)), rec)
	cr = withChiURLParam(cr, "domain", "renew.caslink.test")
	cw := httptest.NewRecorder()
	h.APIUserDomainSSLConfigure(cw, cr)
	if cw.Code != http.StatusOK {
		t.Fatalf("configure precondition failed: %d: %s", cw.Code, cw.Body.String())
	}

	rr := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/renew.caslink.test/ssl/renew", nil), rec)
	rr = withChiURLParam(rr, "domain", "renew.caslink.test")
	rw := httptest.NewRecorder()
	h.APIUserDomainSSLRenew(rw, rr)

	if rw.Code != http.StatusOK {
		t.Fatalf("expected 200 on renew, got %d: %s", rw.Code, rw.Body.String())
	}
}

// TestAPIOrgDomainSSLConfigureForbiddenForMember verifies a plain member cannot
// configure SSL for an org domain.
func TestAPIOrgDomainSSLConfigureForbiddenForMember(t *testing.T) {
	h, orgService, authService, user, st := newSSLDomainTestHandler(t, &acmedns.MockIssuer{})
	owner, err := authService.RegisterUser(context.Background(), "orgowner", "owner@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "alice@caslink.test", "member"); err != nil {
		t.Fatalf("AddMemberByEmail failed: %v", err)
	}
	insertVerifiedDomainRow(t, st, "org", org.ID, "orgssl.caslink.test", false)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains/orgssl.caslink.test/ssl", strings.NewReader(`{"challenge":"auto"}`)), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", "orgssl.caslink.test")
	w := httptest.NewRecorder()
	h.APIOrgDomainSSLConfigure(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for member configure, got %d: %s", w.Code, w.Body.String())
	}
}

// TestAPIOrgDomainSSLConfigureDNS01SuccessForOwner verifies the org owner can
// configure dns-01 SSL and it issues.
func TestAPIOrgDomainSSLConfigureDNS01SuccessForOwner(t *testing.T) {
	prov := "handler-org-dns01-provider"
	registerHandlerTestProvider(prov)
	issuer := &acmedns.MockIssuer{Result: &acmedns.CertResult{
		CertPEM: []byte("CERT"), KeyPEM: []byte("KEY"), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}}
	h, orgService, _, user, st := newSSLDomainTestHandler(t, issuer)
	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Corp", "acme")
	if err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	insertVerifiedDomainRow(t, st, "org", org.ID, "orgdns01.caslink.test", false)

	body := `{"challenge":"dns-01","provider":"` + prov + `","credentials":{"api_token":"tok"}}`
	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/domains/orgdns01.caslink.test/ssl", strings.NewReader(body)), rec)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "domain", "orgdns01.caslink.test")
	w := httptest.NewRecorder()
	h.APIOrgDomainSSLConfigure(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if d := issuer.Domains(); len(d) != 1 || d[0] != "orgdns01.caslink.test" {
		t.Errorf("issuer called with %v, want [orgdns01.caslink.test]", d)
	}
}
