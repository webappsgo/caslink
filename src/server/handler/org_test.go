package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// newOrgTestHandler builds an OrgHandler backed by a real schema store, a
// real OrgService/AuthService, and a real template renderer, mirroring
// newAuthUserTestHandler in auth_user_test.go.
func newOrgTestHandler(t *testing.T) (*OrgHandler, *service.OrgService, *service.AuthService, *store.Store) {
	t.Helper()

	st := newSchemaTestStore(t)
	orgService := service.NewOrgService(st)
	authService := service.NewAuthService(st)
	inviteService := service.NewInviteService(st)
	cfg := config.DefaultConfig()
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}

	h := NewOrgHandler(orgService, authService, inviteService, renderer, cfg)
	h.SetTokenService(service.NewTokenService(st))
	h.SetURLServices(service.NewURLService(st), service.NewAnalyticsService(st))
	return h, orgService, authService, st
}

type recordingOrgInviteMailer struct {
	url string
	err error
}

func (m *recordingOrgInviteMailer) SendOrganizationInvite(_, _, _, inviteURL, _ string) error {
	m.url = inviteURL
	return m.err
}

// registerTestUser registers a real user via AuthService and returns it,
// failing the test on error.
func registerTestUser(t *testing.T, authService *service.AuthService, username, email string) *service.User {
	t.Helper()
	u, err := authService.RegisterUser(context.Background(), username, email, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("seed RegisterUser(%q) failed: %v", username, err)
	}
	return u
}

func verifyOrgTestUsers(t *testing.T, st *store.Store, users ...*service.User) {
	t.Helper()
	for _, user := range users {
		if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
			t.Fatalf("verify test user %q: %v", user.Username, err)
		}
	}
}

// makeOrgPrivate flips an org's visibility to private via the real service,
// preserving its name (UpdateOrganization re-validates the name).
func makeOrgPrivate(t *testing.T, orgService *service.OrgService, orgID int64, name string) {
	t.Helper()
	if err := orgService.UpdateOrganization(context.Background(), orgID, service.OrgProfileUpdate{
		Name:       name,
		Visibility: "private",
	}); err != nil {
		t.Fatalf("makeOrgPrivate UpdateOrganization failed: %v", err)
	}
}

// decodeErrorEnvelope decodes the canonical {"ok":false,"error":"CODE",
// "message":"..."} error shape used throughout org.go's JSON handlers.
func decodeErrorEnvelope(t *testing.T, body []byte) map[string]string {
	t.Helper()
	var env struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode failed: %v (%s)", err, body)
	}
	if env.OK {
		t.Fatalf("expected ok:false, got ok:true (%s)", body)
	}
	return map[string]string{"error": env.Error, "message": env.Message}
}

// ---------------------------------------------------------------------
// ListOrgs (HTML)
// ---------------------------------------------------------------------

func TestListOrgsUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/orgs?lang=fr", nil)
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ListOrgs)).ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	if want := i18n.T("fr", "errors.unauthorized"); !strings.Contains(w.Body.String(), want) {
		t.Fatalf("French authorization error missing translated message %q: %s", want, w.Body.String())
	}
}

func TestListOrgsSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "alice", "alice@caslink.test")

	if _, err := orgService.CreateOrganization(context.Background(), user.ID, "Acme Inc", "acme-inc"); err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/orgs", nil)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.ListOrgs(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("Acme")) {
		t.Errorf("expected rendered page to mention the org name, got: %s", w.Body.String())
	}
}

func TestAPIOrgAuditExportSupportsPDFRequestAndDownload(t *testing.T) {
	h, orgs, auth, st := newOrgTestHandler(t)
	user := registerTestUser(t, auth, "audit-owner", "audit-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), user.ID, "Audit Export Org", "audit-export-org")
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	audit := service.NewOrgAuditService(st)
	h.SetOrgAuditService(audit)
	if err := audit.Record(context.Background(), org.ID, &user.ID, "org.member.added", "user:23", "role=member"); err != nil {
		t.Fatalf("record audit event: %v", err)
	}
	token := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/audit-export-org/security/audit/export", strings.NewReader(`{"format":"pdf"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withBearer(request, token)
	request = withChiURLParam(request, "slug", "audit-export-org")
	response := httptest.NewRecorder()
	h.APIOrgAuditExport(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("PDF export request status = %d, body = %s", response.Code, response.Body.String())
	}
	var env struct {
		Data struct {
			ExportID string `json:"export_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &env); err != nil || env.Data.ExportID == "" {
		t.Fatalf("decode PDF export response: export_id=%q err=%v body=%s", env.Data.ExportID, err, response.Body.String())
	}
	download := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/audit-export-org/security/audit/export/"+env.Data.ExportID, nil)
	download = withBearer(download, token)
	download = withChiURLParam(download, "slug", "audit-export-org")
	download = withChiURLParam(download, "export_id", env.Data.ExportID)
	downloadResponse := httptest.NewRecorder()
	h.APIGetOrgAuditExport(downloadResponse, download)
	if downloadResponse.Code != http.StatusOK {
		t.Fatalf("PDF download status = %d, body = %s", downloadResponse.Code, downloadResponse.Body.String())
	}
	if got := downloadResponse.Header().Get("Content-Type"); got != "application/pdf" {
		t.Errorf("PDF download Content-Type = %q", got)
	}
	if got := downloadResponse.Header().Get("Content-Disposition"); !strings.Contains(got, ".pdf\"") {
		t.Errorf("PDF download filename extension missing: %q", got)
	}
	if !strings.HasPrefix(downloadResponse.Body.String(), "%PDF-1.7") {
		t.Error("download response does not contain a PDF document")
	}
}

// ---------------------------------------------------------------------
// CreateOrgPage / CreateOrg (HTML form)
// ---------------------------------------------------------------------

func TestCreateOrgPageUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/orgs/new", nil)
	w := httptest.NewRecorder()
	h.CreateOrgPage(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestCreateOrgPageAuthorized(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "bob", "bob@caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/orgs/new", nil)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrgPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `id="org-form"`) || !strings.Contains(w.Body.String(), `action="/orgs/new"`) {
		t.Fatal("organization creation form does not post to its canonical POST route")
	}
}

func TestCreateOrgFormNameTooShort(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "carl", "carl@caslink.test")

	form := url.Values{"name": {"ab"}, "slug": {"ab-org"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered form), got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("between 3 and 40 characters")) {
		t.Errorf("expected validation error message in body, got: %s", w.Body.String())
	}
}

func TestCreateOrgFormNameTooLong(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "dana", "dana@caslink.test")

	longName := strings.Repeat("x", 41)
	form := url.Values{"name": {longName}, "slug": {"dana-org"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered form), got %d", w.Code)
	}
}

func TestCreateOrgFormInvalidSlug(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "erin2", "erin2@caslink.test")

	form := url.Values{"name": {"Valid Name"}, "slug": {"Not_Valid!"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered form), got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("slug must be")) {
		t.Errorf("expected slug validation error in body, got: %s", w.Body.String())
	}
}

func TestCreateOrgFormSuccess(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "frank2", "frank2@caslink.test")

	form := url.Values{"name": {"Frank Org"}, "slug": {"frank-org"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/orgs/frank-org/" {
		t.Errorf("expected redirect to /orgs/frank-org/, got %q", loc)
	}
}

func TestCreateOrgFormDuplicateSlug(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "greta", "greta@caslink.test")

	if _, err := orgService.CreateOrganization(context.Background(), user.ID, "Greta Org", "greta-org"); err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"name": {"Greta Org Two"}, "slug": {"greta-org"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered form with error), got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("already exists")) {
		t.Errorf("expected duplicate-slug error in body, got: %s", w.Body.String())
	}
}

// setOrgCreationMode flips the handler's live org creation mode (PART 35),
// leaving Enabled at its DefaultConfig value.
func setOrgCreationMode(h *OrgHandler, mode string) {
	h.config.Server.Orgs.Creation.Mode = mode
}

func TestCreateOrgInviteModeBlockedWithoutInvite(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	setOrgCreationMode(h, "invite")
	user := registerTestUser(t, authService, "ingrid", "ingrid@caslink.test")

	form := url.Values{"name": {"Ingrid Org"}, "slug": {"ingrid-org"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 under invite mode without an invite, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.orgService.GetOrganizationBySlug(context.Background(), "ingrid-org"); err == nil {
		t.Fatal("org must not have been created without a valid invite")
	}
}

func TestCreateOrgInviteModeAllowedWithInvite(t *testing.T) {
	h, _, authService, st := newOrgTestHandler(t)
	setOrgCreationMode(h, "invite")
	user := registerTestUser(t, authService, "isaac", "isaac@caslink.test")

	inviteSvc := service.NewInviteService(st)
	plaintext, _, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{
		Kind:      service.InviteKindOrgCreation,
		CreatedBy: user.ID,
	})
	if err != nil {
		t.Fatalf("CreateInvite failed: %v", err)
	}

	form := url.Values{"name": {"Isaac Org"}, "slug": {"isaac-org"}, "invite": {plaintext}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.CreateOrg(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect with a valid creation invite, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := h.orgService.GetOrganizationBySlug(context.Background(), "isaac-org"); err != nil {
		t.Fatalf("org should exist after invite-mode creation: %v", err)
	}
	// The single-use invite must be consumed by a successful creation.
	if _, err := inviteSvc.ValidateInvite(context.Background(), plaintext, service.InviteKindOrgCreation); err == nil {
		t.Fatal("creation invite should be consumed and no longer valid")
	}
}

// ---------------------------------------------------------------------
// OrgDashboard / OrgSettings / OrgMembers (HTML)
// ---------------------------------------------------------------------

func TestOrgDashboardNotFound(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "helen", "helen@caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/orgs/nope/", nil)
	r = withChiURLParam(r, "slug", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgDashboard(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestOrgDashboardUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/orgs/x/", nil)
	r = withChiURLParam(r, "slug", "x")
	w := httptest.NewRecorder()
	h.OrgDashboard(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestOrgDashboardSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "ian", "ian@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Ian Org", "ian-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgDashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `href="/orgs/ian-org/tokens"`) {
		t.Fatal("owner dashboard does not link to organization tokens")
	}
	if !strings.Contains(w.Body.String(), `<dl class="stats-grid grid mb-4">`) || !strings.Contains(w.Body.String(), `<dt class="stat-label">`) || !strings.Contains(w.Body.String(), `<dd class="stat-value">`) {
		t.Fatal("organization dashboard statistics do not use the shared semantic stats component")
	}
}

// TestOrgDashboardPrivateHiddenFromNonMember verifies PART 35 visibility on the
// web dashboard: a non-member of a private org gets 404, not a leaked view.
func TestOrgDashboardPrivateHiddenFromNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "ianp", "ianp@caslink.test")
	stranger := registerTestUser(t, authService, "ianx", "ianx@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Ian Private", "ian-private")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	makeOrgPrivate(t, orgService, org.ID, org.Name)

	r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.OrgDashboard(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-member of private org, got %d", w.Code)
	}
}

// TestOrgDashboardPublicViewableByNonMember verifies PART 35 visibility: a
// public org's dashboard is viewable by a non-member.
func TestOrgDashboardPublicViewableByNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "ianpub", "ianpub@caslink.test")
	stranger := registerTestUser(t, authService, "ianvis", "ianvis@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Ian Public Dash", "ian-public-dash")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.OrgDashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-member of public org, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `href="/orgs/ian-public-dash/tokens"`) {
		t.Fatal("public non-member dashboard exposed the organization token link")
	}
}

func TestOrgSettingsNotFound(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "jane", "jane@caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/orgs/nope/settings", nil)
	r = withChiURLParam(r, "slug", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgSettings(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestOrgSettingsSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	h.config.Server.Users.Profile.AllowAvatar = true
	user := registerTestUser(t, authService, "kyle", "kyle@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), user.ID, "Kyle Org", "kyle-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/settings", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgSettings(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	for _, fragment := range []string{`name="type" value="upload"`, `enctype="multipart/form-data"`, `name="type" value="gravatar"`, `name="csrf_token"`} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("organization settings page missing no-JavaScript avatar control %q", fragment)
		}
	}
	if strings.Contains(w.Body.String(), `id="transfer-member"`) {
		t.Fatal("organization settings rendered an ownership-transfer selector without eligible members")
	}
	if !strings.Contains(w.Body.String(), "Ownership transfer is available after another member joins.") {
		t.Fatal("organization settings omitted the ownership-transfer availability message")
	}
}

func TestOrgMembersSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "leo", "leo@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Leo Org", "leo-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	member := registerTestUser(t, authService, "mira", "mira@caslink.test")
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatalf("seed organization member: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/members", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembers(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("leo")) {
		t.Errorf("expected owner username in rendered members page, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `data-confirm="`+i18n.T("en", "pages.remove_member_confirm")+`"`) {
		t.Error("organization member confirmation is not localized")
	}
}

// ---------------------------------------------------------------------
// OrgMembersAction (POST form)
// ---------------------------------------------------------------------

func TestOrgMembersActionUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	form := url.Values{"action": {"remove"}, "user_id": {"1"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/x/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", "x")
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestOrgMembersActionOrgNotFound(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "mia", "mia@caslink.test")

	form := url.Values{"action": {"remove"}, "user_id": {"1"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/nope/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestOrgMembersActionForbiddenNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "nora", "nora@caslink.test")
	stranger := registerTestUser(t, authService, "oscar", "oscar@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Nora Org", "nora-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"action": {"remove"}, "user_id": {strconv.FormatInt(owner.ID, 10)}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-member, got %d", w.Code)
	}
}

func TestOrgMembersActionRemoveSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "pete", "pete@caslink.test")
	member := registerTestUser(t, authService, "quinn", "quinn@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Pete Org", "pete-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "quinn@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	form := url.Values{"action": {"remove"}, "user_id": {strconv.FormatInt(member.ID, 10)}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered members page), got %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("Member removed")) {
		t.Errorf("expected success flash in body, got: %s", w.Body.String())
	}

	isMember, _, err := orgService.IsMember(context.Background(), org.ID, member.ID)
	if err != nil {
		t.Fatalf("IsMember failed: %v", err)
	}
	if isMember {
		t.Error("expected member to be removed from the organization")
	}
}

func TestOrgMembersActionRemoveOwnerFails(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "rachel", "rachel@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Rachel Org", "rachel-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"action": {"remove"}, "user_id": {strconv.FormatInt(owner.ID, 10)}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered members page with error flash), got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("transfer ownership first")) {
		t.Errorf("expected owner-removal error flash in body, got: %s", w.Body.String())
	}

	isMember, role, err := orgService.IsMember(context.Background(), org.ID, owner.ID)
	if err != nil || !isMember || role != "owner" {
		t.Errorf("expected owner to remain a member with role owner, got isMember=%v role=%q err=%v", isMember, role, err)
	}
}

func TestOrgMembersActionChangeRoleSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "sam", "sam@caslink.test")
	member := registerTestUser(t, authService, "tina", "tina@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Sam Org", "sam-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "tina@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	form := url.Values{"action": {"change_role"}, "user_id": {strconv.FormatInt(member.ID, 10)}, "role": {"admin"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("Role updated")) {
		t.Errorf("expected success flash in body, got: %s", w.Body.String())
	}

	_, role, err := orgService.IsMember(context.Background(), org.ID, member.ID)
	if err != nil || role != "admin" {
		t.Errorf("expected member role to be admin, got %q err=%v", role, err)
	}
}

func TestOrgMemberRoutesUseMembershipIDAndRedirect(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "route-owner", "route-owner@caslink.test")
	member := registerTestUser(t, authService, "route-member", "route-member@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Route Contract Org", "route-contract-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	members, err := orgService.GetMembersWithUsernames(context.Background(), org.ID)
	if err != nil {
		t.Fatal(err)
	}
	var membershipID int64
	for _, candidate := range members {
		if candidate.UserID == member.ID {
			membershipID = candidate.ID
		}
	}
	if membershipID < 1 {
		t.Fatal("organization membership row was not found")
	}

	roleForm := url.Values{"role": {"admin"}}
	roleRequest := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members/"+strconv.FormatInt(membershipID, 10)+"/role", strings.NewReader(roleForm.Encode()))
	roleRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	roleRequest = withChiURLParam(roleRequest, "slug", org.Slug)
	roleRequest = withChiURLParam(roleRequest, "memberID", strconv.FormatInt(membershipID, 10))
	roleRequest = withUser(roleRequest, owner)
	roleResponse := httptest.NewRecorder()
	h.OrgMemberRoleAction(roleResponse, roleRequest)
	if roleResponse.Code != http.StatusSeeOther || roleResponse.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=role_updated" {
		t.Fatalf("role action response = %d %q, want redirect to member list", roleResponse.Code, roleResponse.Header().Get("Location"))
	}
	if _, role, err := orgService.IsMember(context.Background(), org.ID, member.ID); err != nil || role != "admin" {
		t.Fatalf("member role = %q, error = %v, want admin", role, err)
	}

	removeRequest := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members/"+strconv.FormatInt(membershipID, 10)+"/remove", nil)
	removeRequest = withChiURLParam(removeRequest, "slug", org.Slug)
	removeRequest = withChiURLParam(removeRequest, "memberID", strconv.FormatInt(membershipID, 10))
	removeRequest = withUser(removeRequest, owner)
	removeResponse := httptest.NewRecorder()
	h.OrgMemberRemoveAction(removeResponse, removeRequest)
	if removeResponse.Code != http.StatusSeeOther || removeResponse.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=member_removed" {
		t.Fatalf("remove action response = %d %q, want redirect to member list", removeResponse.Code, removeResponse.Header().Get("Location"))
	}
	if isMember, _, err := orgService.IsMember(context.Background(), org.ID, member.ID); err != nil || isMember {
		t.Fatalf("member remains after removal = %v, error = %v", isMember, err)
	}
}

func TestOrgSettingsAndAvatarActionsUsePostRedirectGet(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	h.config.Server.Users.Profile.AllowAvatar = true
	owner := registerTestUser(t, authService, "prg-owner", "prg-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "PRG Contract Org", "prg-contract-org")
	if err != nil {
		t.Fatal(err)
	}

	settingsForm := url.Values{
		"action":      {"update"},
		"name":        {"Updated PRG Org"},
		"description": {"updated"},
		"visibility":  {"public"},
	}
	settingsRequest := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/settings", strings.NewReader(settingsForm.Encode()))
	settingsRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	settingsRequest = withChiURLParam(settingsRequest, "slug", org.Slug)
	settingsRequest = withUser(settingsRequest, owner)
	settingsResponse := httptest.NewRecorder()
	h.OrgSettingsSave(settingsResponse, settingsRequest)
	if settingsResponse.Code != http.StatusSeeOther || settingsResponse.Header().Get("Location") != "/orgs/"+org.Slug+"/settings?status=settings_saved" {
		t.Fatalf("settings response = %d %q, want settings redirect", settingsResponse.Code, settingsResponse.Header().Get("Location"))
	}

	avatarForm := url.Values{"type": {"gravatar"}}
	avatarRequest := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/avatar", strings.NewReader(avatarForm.Encode()))
	avatarRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	avatarRequest = withChiURLParam(avatarRequest, "slug", org.Slug)
	avatarRequest = withUser(avatarRequest, owner)
	avatarResponse := httptest.NewRecorder()
	h.OrgAvatarAction(avatarResponse, avatarRequest)
	if avatarResponse.Code != http.StatusSeeOther || avatarResponse.Header().Get("Location") != "/orgs/"+org.Slug+"/settings?status=avatar_saved" {
		t.Fatalf("avatar response = %d %q, want avatar redirect", avatarResponse.Code, avatarResponse.Header().Get("Location"))
	}
}

func TestOrgAuditUsesCanonicalSettingsAndMembershipEvents(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	h.SetOrgAuditService(service.NewOrgAuditService(st))
	owner := registerTestUser(t, authService, "org-audit-owner", "org-audit-owner@caslink.test")
	member := registerTestUser(t, authService, "org-audit-member", "org-audit-member@caslink.test")
	verifyOrgTestUsers(t, st, owner, member)
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Audit Contract Org", "audit-contract-org")
	if err != nil {
		t.Fatal(err)
	}

	settingsRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/orgs/"+org.Slug, strings.NewReader(`{"description":"Updated contract description"}`))
	settingsRequest.Header.Set("Content-Type", "application/json")
	settingsRequest = withChiURLParam(settingsRequest, "slug", org.Slug)
	settingsRequest = withUser(settingsRequest, owner)
	settingsResponse := httptest.NewRecorder()
	h.APIUpdateOrg(settingsResponse, settingsRequest)
	if settingsResponse.Code != http.StatusOK {
		t.Fatalf("settings update status = %d: %s", settingsResponse.Code, settingsResponse.Body.String())
	}

	addRequest := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/members", strings.NewReader(`{"user_id":`+strconv.FormatInt(member.ID, 10)+`,"role":"member"}`))
	addRequest.Header.Set("Content-Type", "application/json")
	addRequest = withChiURLParam(addRequest, "slug", org.Slug)
	addRequest = withUser(addRequest, owner)
	addResponse := httptest.NewRecorder()
	h.APIAddOrgMember(addResponse, addRequest)
	if addResponse.Code != http.StatusCreated {
		t.Fatalf("member add status = %d: %s", addResponse.Code, addResponse.Body.String())
	}

	events, _, err := service.NewOrgAuditService(st).List(context.Background(), org.ID, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"org.settings_updated": "changed_keys=description",
		"org.member_joined":    "role=member;join_method=direct",
	}
	for action, details := range want {
		found := false
		for _, event := range events {
			if event.Action == action && strings.Contains(event.Details, details) && event.ActorID != nil && *event.ActorID == owner.ID {
				found = true
			}
		}
		if !found {
			t.Errorf("missing canonical %s audit event containing %q: %#v", action, details, events)
		}
	}
}

func TestOrgAuditInvitationEmailIsMasked(t *testing.T) {
	if got, want := maskOrgAuditEmail("invitee@example.test"), "i***@example.test"; got != want {
		t.Fatalf("maskOrgAuditEmail() = %q, want %q", got, want)
	}
}

func TestOrgMembersActionChangeRoleInvalid(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "uma", "uma@caslink.test")
	member := registerTestUser(t, authService, "vic", "vic@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Uma Org", "uma-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "vic@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	form := url.Values{"action": {"change_role"}, "user_id": {strconv.FormatInt(member.ID, 10)}, "role": {"owner"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("must be")) {
		t.Errorf("expected invalid-role error flash in body, got: %s", w.Body.String())
	}
}

func TestOrgMemberInviteActionDeliveryFailureDoesNotCreateMembership(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	h.config.Server.Orgs.Invites.ExpirationDays = 1
	owner := registerTestUser(t, authService, "walt", "walt@caslink.test")
	invitee := registerTestUser(t, authService, "xena", "xena@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Walt Org", "walt-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"email": {"xena@caslink.test"}, "role": {"member"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/invites", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_unavailable" {
		t.Fatalf("expected redirect to members page with delivery status, got %d location=%q", w.Code, w.Header().Get("Location"))
	}
	if isMember, _, err := orgService.IsMember(context.Background(), org.ID, invitee.ID); err != nil || isMember {
		t.Fatalf("email invitation must not create membership before acceptance: isMember=%v err=%v", isMember, err)
	}
	invites, err := service.NewInviteService(st).ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil || len(invites) != 0 {
		t.Fatalf("undelivered invite must not persist, got invites=%v err=%v", invites, err)
	}
}

func TestOrgMemberInvitePageLimitsAdminRoleToOwner(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "invite-page-owner", "invite-page-owner@caslink.test")
	admin := registerTestUser(t, authService, "invite-page-nina", "invite-page-nina@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Invite Page Org", "invite-page-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgService.AddActiveMember(context.Background(), org.ID, admin.ID, "admin", false); err != nil {
		t.Fatal(err)
	}
	getPage := func(actor *service.User) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Slug+"/members/invite", nil)
		r = withChiURLParam(r, "slug", org.Slug)
		r = withUser(r, actor)
		w := httptest.NewRecorder()
		h.OrgMemberInvitePage(w, r)
		return w
	}
	ownerPage := getPage(owner)
	if ownerPage.Code != http.StatusOK || !bytes.Contains(ownerPage.Body.Bytes(), []byte(`<option value="admin">`)) {
		t.Fatalf("owner should see the admin invite role: status=%d body=%s", ownerPage.Code, ownerPage.Body.String())
	}
	if !bytes.Contains(ownerPage.Body.Bytes(), []byte(`action="/orgs/invite-page-org/invites"`)) {
		t.Fatalf("invite form should submit to the spec route: %s", ownerPage.Body.String())
	}
	adminPage := getPage(admin)
	if adminPage.Code != http.StatusOK || bytes.Contains(adminPage.Body.Bytes(), []byte(`<option value="admin">`)) {
		t.Fatalf("admin must not see the admin invite role: status=%d body=%s", adminPage.Code, adminPage.Body.String())
	}
}

func TestOrgMemberInviteActionNoAccount(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "yuki", "yuki@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Yuki Org", "yuki-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"email": {"nobody@caslink.test"}, "role": {"member"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/invites", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_unavailable" {
		t.Fatalf("expected redirect to members page, got %d location=%q", w.Code, w.Header().Get("Location"))
	}

	inviteSvc := service.NewInviteService(st)
	invites, err := inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil {
		t.Fatalf("ListInvitesByKind failed: %v", err)
	}
	if len(invites) != 0 {
		t.Fatalf("undelivered invite must not persist, got %d records", len(invites))
	}
}

func TestOrgMemberInviteActionPersistsOnlyAfterEmailDelivery(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	mailer := &recordingOrgInviteMailer{}
	h.SetEmailService(mailer)
	h.config.Server.Domains = []string{"caslink.example.com"}
	owner := registerTestUser(t, authService, "sent-invite-owner", "sent-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Sent Invite Org", "sent-invite-org")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"email": {"sent-recipient@caslink.test"}, "role": {"member"}}
	r := httptest.NewRequest(http.MethodPost, "https://caslink.example.com/orgs/"+org.Slug+"/invites", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_created" {
		t.Fatalf("successful browser delivery status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	parsed, err := url.Parse(mailer.url)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(parsed.Path, "/orgs/invite/accept/")
	if token == "" || strings.Contains(token, "/") {
		t.Fatalf("delivered invite path=%q", parsed.Path)
	}
	invite, err := service.NewInviteService(st).ValidateInvite(context.Background(), token, service.InviteKindOrgMembership)
	if err != nil || invite.Email != "sent-recipient@caslink.test" {
		t.Fatalf("delivered browser invite=%+v err=%v", invite, err)
	}
}

func TestOrgMemberInviteActionDoesNotPersistWhenDeliveryUnavailable(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "audit-invite-owner", "audit-invite-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Audit Invite Org", "audit-invite-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TRIGGER reject_org_audit BEFORE INSERT ON org_audit_log BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	h.SetOrgAuditService(service.NewOrgAuditService(st))
	form := url.Values{"email": {"audit-invitee@caslink.test"}, "role": {"member"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/invites", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_unavailable" {
		t.Fatalf("unavailable mail must redirect with an error status: status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	invites, err := service.NewInviteService(st).ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil || len(invites) != 0 {
		t.Fatalf("undelivered invite must not persist: invites=%v err=%v", invites, err)
	}
}

func TestOrgMemberLeaveActionRejectsOwnerAndRemovesMember(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "leave-owner", "leave-owner@caslink.test")
	member := registerTestUser(t, auth, "leave-member", "leave-member@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Leave Org", "leave-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.AddActiveMember(context.Background(), org.ID, member.ID, "member", false); err != nil {
		t.Fatal(err)
	}
	post := func(actor *service.User) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members/leave", nil)
		r = withChiURLParam(r, "slug", org.Slug)
		r = withUser(r, actor)
		w := httptest.NewRecorder()
		h.OrgMemberLeaveAction(w, r)
		return w
	}
	if got := post(owner); got.Code != http.StatusConflict {
		t.Fatalf("owner leave status=%d, want 409", got.Code)
	}
	if got := post(member); got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/orgs/"+org.Slug+"/members" {
		t.Fatalf("member leave status=%d location=%q", got.Code, got.Header().Get("Location"))
	}
	if isMember, _, err := orgs.IsMember(context.Background(), org.ID, member.ID); err != nil || isMember {
		t.Fatalf("member should be removed: isMember=%v err=%v", isMember, err)
	}
}

func TestOrgTransferOwnershipActionValidatesAndTransfers(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "transfer-owner", "transfer-owner@caslink.test")
	member := registerTestUser(t, auth, "transfer-member", "transfer-member@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Transfer Org", "transfer-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.AddActiveMember(context.Background(), org.ID, member.ID, "member", false); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"member_id": {strconv.FormatInt(member.ID, 10)}, "password": {"correct-horse-battery-staple"}, "confirm": {org.Slug}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/transfer", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgTransferOwnershipAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/settings" {
		t.Fatalf("transfer status=%d location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if updated, err := orgs.GetOrganizationBySlug(context.Background(), org.Slug); err != nil || updated.OwnerID != member.ID {
		t.Fatalf("new owner id=%v err=%v", updated, err)
	}
	if _, role, err := orgs.IsMember(context.Background(), org.ID, owner.ID); err != nil || role != "admin" {
		t.Fatalf("old owner role=%q err=%v, want admin", role, err)
	}
}

func TestOrgMembersActionDirectAddValidatesActiveUserAndAdminRole(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "zoe", "zoe@caslink.test")
	admin := registerTestUser(t, authService, "yara", "yara@caslink.test")
	active := registerTestUser(t, authService, "xander", "xander@caslink.test")
	otherActive := registerTestUser(t, authService, "wanda", "wanda@caslink.test")
	verifyOrgTestUsers(t, st, owner, admin, active, otherActive)
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Zoe Org", "zoe-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if _, err := orgService.AddActiveMember(context.Background(), org.ID, admin.ID, "admin", false); err != nil {
		t.Fatalf("seed AddActiveMember failed: %v", err)
	}
	post := func(actor *service.User, userID int64, role string) *httptest.ResponseRecorder {
		form := url.Values{"action": {"add_existing"}, "user_id": {strconv.FormatInt(userID, 10)}, "role": {role}}
		r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withChiURLParam(r, "slug", org.Slug)
		r = withUser(r, actor)
		w := httptest.NewRecorder()
		h.OrgMembersAction(w, r)
		return w
	}
	if w := post(owner, active.ID, "member"); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("Member added")) {
		t.Fatalf("owner should add an active user: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := post(owner, 999999, "member"); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("Active user not found")) {
		t.Fatalf("unknown account should be rejected: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := post(admin, otherActive.ID, "admin"); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("Only the organization owner")) {
		t.Fatalf("admins must not add admins: status=%d body=%s", w.Code, w.Body.String())
	}
	inviteForm := url.Values{"email": {"invitee@caslink.test"}, "role": {"admin"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/zoe-org/invites", strings.NewReader(inviteForm.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, admin)
	w := httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_forbidden" {
		t.Fatalf("admins must not invite admins: status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	if bytes.Contains(w.Body.Bytes(), []byte(`<option value="admin">`)) {
		t.Fatal("admin inviter must not see the admin invite role")
	}
	invites, err := service.NewInviteService(st).ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil || len(invites) != 0 {
		t.Fatalf("forbidden browser role grant created an invite: invites=%v err=%v", invites, err)
	}
	invalidForm := url.Values{"email": {"invalid-role@caslink.test"}, "role": {"owner"}}
	r = httptest.NewRequest(http.MethodPost, "/orgs/zoe-org/invites", strings.NewReader(invalidForm.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w = httptest.NewRecorder()
	h.OrgMemberInviteAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/orgs/"+org.Slug+"/members?status=invite_invalid" {
		t.Fatalf("invalid invitation role should be rejected: status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
}

// TestOrgAcceptInviteJoinsOrg verifies GET is confirmation-only and POST consumes atomically.
func TestOrgAcceptInviteJoinsOrg(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "amy", "amy@caslink.test")
	invitee := registerTestUser(t, authService, "bob", "bob@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Amy Org", "amy-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE users SET email_verified=1 WHERE id=?`, invitee.ID); err != nil {
		t.Fatal(err)
	}
	inviteSvc := service.NewInviteService(st)
	token, _, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{Kind: service.InviteKindOrgMembership, Email: invitee.Email, OrgID: org.ID, Role: "admin", CreatedBy: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	path := "/orgs/invite/accept/" + token
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get = withChiURLParam(get, "token", token)
	get = withUser(get, invitee)
	getW := httptest.NewRecorder()
	h.OrgAcceptInvite(getW, get)
	if getW.Code != http.StatusOK || !bytes.Contains(getW.Body.Bytes(), []byte(`name="confirm"`)) {
		t.Fatalf("confirmation GET status=%d body=%s", getW.Code, getW.Body.String())
	}
	if _, err := inviteSvc.ValidateInvite(context.Background(), token, service.InviteKindOrgMembership); err != nil {
		t.Fatalf("GET consumed invite: %v", err)
	}
	form := url.Values{"confirm": {"accept"}}
	post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = withChiURLParam(post, "token", token)
	post = withUser(post, invitee)
	postW := httptest.NewRecorder()
	h.OrgAcceptInviteAction(postW, post)
	if postW.Code != http.StatusSeeOther || postW.Header().Get("Location") != "/orgs/"+org.Slug {
		t.Fatalf("accept POST status=%d location=%q body=%s", postW.Code, postW.Header().Get("Location"), postW.Body.String())
	}
	if isMember, role, err := orgService.IsMember(context.Background(), org.ID, invitee.ID); err != nil || !isMember || role != "admin" {
		t.Fatalf("membership isMember=%v role=%q err=%v", isMember, role, err)
	}
	if _, err := inviteSvc.ValidateInvite(context.Background(), token, service.InviteKindOrgMembership); err == nil {
		t.Fatal("consumed invitation remained usable")
	}
}

func TestAPIAcceptOrgInviteJoinsVerifiedAccount(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "api-invite-owner", "api-invite-owner@caslink.test")
	invitee := registerTestUser(t, authService, "api-invitee", "api-invitee@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "API Invite Org", "api-invite-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE users SET email_verified=1 WHERE id=?`, invitee.ID); err != nil {
		t.Fatal(err)
	}
	token, _, err := h.inviteService.CreateInvite(context.Background(), service.CreateInviteParams{Kind: service.InviteKindOrgMembership, Email: invitee.Email, OrgID: org.ID, Role: "member", CreatedBy: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/invite/accept/"+token, nil)
	request = withChiURLParam(request, "token", token)
	request = withUser(request, invitee)
	response := httptest.NewRecorder()
	h.APIAcceptOrgInvite(response, request)
	var accepted struct {
		Data struct {
			Org struct {
				Slug string `json:"slug"`
				Name string `json:"name"`
			} `json:"org"`
			Role     string    `json:"role"`
			JoinedAt time.Time `json:"joined_at"`
		} `json:"data"`
	}
	decodeErr := json.Unmarshal(response.Body.Bytes(), &accepted)
	if response.Code != http.StatusOK || decodeErr != nil || accepted.Data.Org.Slug != org.Slug || accepted.Data.Org.Name != org.Name || accepted.Data.Role != "member" || accepted.Data.JoinedAt.IsZero() {
		t.Fatalf("API invite acceptance status=%d body=%s", response.Code, response.Body.String())
	}
	if member, role, err := orgService.IsMember(context.Background(), org.ID, invitee.ID); err != nil || !member || role != "member" {
		t.Fatalf("invite membership member=%t role=%q err=%v", member, role, err)
	}
	duplicateToken, _, err := h.inviteService.CreateInvite(context.Background(), service.CreateInviteParams{Kind: service.InviteKindOrgMembership, Email: invitee.Email, OrgID: org.ID, Role: "member", CreatedBy: owner.ID})
	if err != nil {
		t.Fatalf("create duplicate membership invite: %v", err)
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/invite/accept/"+duplicateToken, nil)
	duplicate = withChiURLParam(duplicate, "token", duplicateToken)
	duplicate = withUser(duplicate, invitee)
	duplicateResponse := httptest.NewRecorder()
	h.APIAcceptOrgInvite(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict || !strings.Contains(duplicateResponse.Body.String(), "ALREADY_MEMBER") {
		t.Fatalf("duplicate membership acceptance status/body = %d %s", duplicateResponse.Code, duplicateResponse.Body.String())
	}
}

func TestOrgAcceptInviteEmailMismatchDoesNotConsume(t *testing.T) {
	h, _, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "invite-owner", "owner@caslink.test")
	wrong := registerTestUser(t, authService, "wrong-invitee", "wrong@caslink.test")
	org, err := service.NewOrgService(st).CreateOrganization(context.Background(), owner.ID, "Invite Org", "invite-org")
	if err != nil {
		t.Fatal(err)
	}
	inviteSvc := service.NewInviteService(st)
	token, _, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{Kind: service.InviteKindOrgMembership, Email: "target@caslink.test", OrgID: org.ID, Role: "member"})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"confirm": {"accept"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/invite/accept/"+token, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "token", token)
	r = withUser(r, wrong)
	w := httptest.NewRecorder()
	h.OrgAcceptInviteAction(w, r)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "target@caslink.test") {
		t.Fatalf("mismatch response status=%d body=%s", w.Code, w.Body.String())
	}
	if _, err := inviteSvc.ValidateInvite(context.Background(), token, service.InviteKindOrgMembership); err != nil {
		t.Fatalf("mismatch consumed invite: %v", err)
	}
}

func TestOrgAcceptInviteBadToken(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "cara", "cara@caslink.test")
	r := httptest.NewRequest(http.MethodGet, "/orgs/invite/accept/nope", nil)
	r = withChiURLParam(r, "token", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.OrgAcceptInvite(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for invalid token, got %d", w.Code)
	}
}

// TestAPICreateOrgInviteUnavailableDoesNotPersist verifies failed delivery creates no record.
func TestAPICreateOrgInviteUnavailableDoesNotPersist(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "dan", "dan@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Dan Org", "dan-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"email":"newbie@caslink.test","role":"admin"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)

	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "INVITE_DELIVERY_UNAVAILABLE") {
		t.Fatalf("expected delivery-unavailable 503, got %d: %s", w.Code, w.Body.String())
	}
	if got := decodeErrorEnvelope(t, w.Body.Bytes())["error"]; got != "INVITE_DELIVERY_UNAVAILABLE" {
		t.Fatalf("delivery failure error code=%q", got)
	}
	if strings.Contains(w.Body.String(), `"token"`) || strings.Contains(w.Body.String(), `"accept_url"`) {
		t.Fatalf("delivery error exposed invite material: %s", w.Body.String())
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM invites WHERE email=?`, "newbie@caslink.test").Scan(&count); err != nil || count != 0 {
		t.Fatalf("undelivered API invite count=%d err=%v, want zero", count, err)
	}
}

func TestAPICreateOrgInviteReturnsSentOnlyAfterEmailDelivery(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	mailer := &recordingOrgInviteMailer{}
	h.SetEmailService(mailer)
	h.config.Server.Domains = []string{"caslink.example.com"}
	owner := registerTestUser(t, authService, "delivered-invite-owner", "delivered-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Delivered Org", "delivered-org")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"email":"recipient@caslink.test","role":"member"}`
	r := httptest.NewRequest(http.MethodPost, "https://caslink.example.com/api/v1/orgs/delivered-org/invites", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Status   string `json:"status"`
			Delivery string `json:"delivery"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Status != "pending" || response.Data.Delivery != "sent" {
		t.Fatalf("successful delivery response=%+v", response.Data)
	}
	if strings.Contains(w.Body.String(), `"token"`) || strings.Contains(w.Body.String(), `"accept_url"`) {
		t.Fatalf("API response exposed invite material: %s", w.Body.String())
	}
	parsed, err := url.Parse(mailer.url)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "caslink.example.com" {
		t.Fatalf("delivered invite URL=%q err=%v", mailer.url, err)
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "orgs" || parts[1] != "invite" || parts[2] != "accept" || parts[3] == "" {
		t.Fatalf("delivered invite path=%q", parsed.Path)
	}
	invite, err := service.NewInviteService(st).ValidateInvite(context.Background(), parts[3], service.InviteKindOrgMembership)
	if err != nil || invite.Email != "recipient@caslink.test" {
		t.Fatalf("delivered invite validation=%+v err=%v", invite, err)
	}
}

func TestAPICreateOrgInviteExplicitExpiry(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "expiry-owner", "expiry-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Expiry Org", "expiry-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	expiresAt := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	body, err := json.Marshal(map[string]string{
		"email":      "expiry@caslink.test",
		"expires_at": expiresAt.Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected delivery-unavailable 503, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPICreateOrgInviteRejectsInvalidExpiry(t *testing.T) {
	overLimit := `"` + time.Now().UTC().Add(31*24*time.Hour).Format(time.RFC3339) + `"`
	cases := []struct {
		name      string
		expiresAt string
	}{
		{name: "past", expiresAt: `"2000-01-01T00:00:00Z"`},
		{name: "non UTC offset", expiresAt: `"2035-01-01T00:00:00+01:00"`},
		{name: "malformed", expiresAt: `"not-a-time"`},
		{name: "over 30 days", expiresAt: overLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, orgService, authService, st := newOrgTestHandler(t)
			safeName := strings.ReplaceAll(tc.name, " ", "-")
			unique := "exp-" + safeName + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			owner := registerTestUser(t, authService, "owner-"+unique, "owner-"+unique+"@caslink.test")
			org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Expiry Org", unique)
			if err != nil {
				t.Fatalf("seed CreateOrganization failed: %v", err)
			}
			inviteEmail := "invalid-expiry-" + unique + "@caslink.test"
			body := `{"email":"` + inviteEmail + `","expires_at":` + tc.expiresAt + `}`
			r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r = withChiURLParam(r, "slug", org.Slug)
			r = withUser(r, owner)
			w := httptest.NewRecorder()
			h.APICreateOrgInvite(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400: %s", w.Code, w.Body.String())
			}
			var count int
			if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM invites WHERE email=?`, inviteEmail).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Errorf("invalid expiry created %d invitations", count)
			}
		})
	}
}

// TestAPICreateOrgInviteForbiddenMember blocks a plain member from inviting.
func TestAPICreateOrgInviteForbiddenMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "erin", "erin@caslink.test")
	member := registerTestUser(t, authService, "finn", "finn@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Erin Org", "erin-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "finn@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	body := `{"email":"x@caslink.test","role":"member"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, member)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for plain member, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPICreateOrgInviteAdminCannotGrantAdminRole(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "invite-owner", "invite-owner@caslink.test")
	admin := registerTestUser(t, authService, "invite-nina", "invite-nina@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Invite Role Org", "invite-role-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orgService.AddActiveMember(context.Background(), org.ID, admin.ID, "admin", false); err != nil {
		t.Fatal(err)
	}
	body := `{"email":"new-admin@caslink.test","role":"admin"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, admin)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("admin role invite status=%d, want 403: %s", w.Code, w.Body.String())
	}
	invites, err := service.NewInviteService(st).ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil || len(invites) != 0 {
		t.Fatalf("forbidden role grant created an invite: invites=%v err=%v", invites, err)
	}
}

func TestAPICreateOrgInviteRejectsInvalidRole(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "invite-validation-owner", "invite-validation-owner@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Invite Validation Org", "invite-validation-org")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(`{"email":"invalid-role@caslink.test","role":"owner"}`))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid role status=%d, want 400: %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/invites", strings.NewReader(`{"email":"not-an-email","role":"member"}`))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w = httptest.NewRecorder()
	h.APICreateOrgInvite(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid email status=%d, want 400: %s", w.Code, w.Body.String())
	}
	invites, err := service.NewInviteService(st).ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil || len(invites) != 0 {
		t.Fatalf("invalid requests created an invite: invites=%v err=%v", invites, err)
	}
}

// TestAPIListAndRevokeOrgInvite lists then revokes a pending invite via the API.
func TestAPIListAndRevokeOrgInvite(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "gwen", "gwen@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Gwen Org", "gwen-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	inviteSvc := service.NewInviteService(st)
	_, inv, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{
		Kind:  service.InviteKindOrgMembership,
		Email: "pending@caslink.test",
		OrgID: org.ID,
		Role:  "member",
	})
	if err != nil {
		t.Fatalf("CreateInvite failed: %v", err)
	}

	// List.
	lr := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/invites", nil)
	lr = withChiURLParam(lr, "slug", org.Slug)
	lr = withUser(lr, owner)
	lw := httptest.NewRecorder()
	h.APIListOrgInvites(lw, lr)
	if lw.Code != http.StatusOK {
		t.Fatalf("list: expected 200, got %d: %s", lw.Code, lw.Body.String())
	}
	if !bytes.Contains(lw.Body.Bytes(), []byte("pending@caslink.test")) {
		t.Errorf("expected pending invite in list, got: %s", lw.Body.String())
	}

	// Revoke.
	dr := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/invites/"+strconv.FormatInt(inv.ID, 10), nil)
	dr = withChiURLParam(dr, "slug", org.Slug)
	dr = withChiURLParam(dr, "inviteID", strconv.FormatInt(inv.ID, 10))
	dr = withUser(dr, owner)
	dw := httptest.NewRecorder()
	h.APIRevokeOrgInvite(dw, dr)
	if dw.Code != http.StatusOK {
		t.Fatalf("revoke: expected 200, got %d: %s", dw.Code, dw.Body.String())
	}

	invites, err := inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindOrgMembership, org.ID)
	if err != nil {
		t.Fatalf("ListInvitesByKind failed: %v", err)
	}
	if len(invites) != 0 {
		t.Errorf("expected no active invites after revoke, got %d", len(invites))
	}
}

func TestOrgMembersActionUnknownAction(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "zack", "zack@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Zack Org", "zack-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	form := url.Values{"action": {"self-destruct"}}
	r := httptest.NewRequest(http.MethodPost, "/orgs/"+org.Slug+"/members", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.OrgMembersAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("Unknown action")) {
		t.Errorf("expected unknown-action error flash in body, got: %s", w.Body.String())
	}
}

// ---------------------------------------------------------------------
// APIListOrgs / APICreateOrg (JSON)
// ---------------------------------------------------------------------

func TestAPIListOrgsUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	w := httptest.NewRecorder()
	h.APIListOrgs(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAPIListOrgsSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "amy", "amy@caslink.test")
	if _, err := orgService.CreateOrganization(context.Background(), user.ID, "Amy Org", "amy-org"); err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APIListOrgs(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		Data struct {
			Organizations []map[string]interface{} `json:"organizations"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(env.Data.Organizations) != 1 {
		t.Fatalf("expected 1 organization, got %d", len(env.Data.Organizations))
	}
	organization := env.Data.Organizations[0]
	if organization["name"] != "Amy Org" || organization["slug"] != "amy-org" || organization["role"] != "owner" || organization["member_count"] != float64(1) {
		t.Fatalf("organization list item omitted public fields: %#v", organization)
	}
}

func TestAPICreateOrgUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	body := `{"name":"Some Org","slug":"some-org"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAPICreateOrgReturnsOrganizationIdentity(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "org-api-owner", "org-api-owner@caslink.test")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(`{"name":"API Organization","slug":"api-organization"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withUser(request, user)
	response := httptest.NewRecorder()
	h.APICreateOrg(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want 201: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Organization model.Organization `json:"organization"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !envelope.OK || envelope.Data.Organization.ID <= 0 || envelope.Data.Organization.Name != "API Organization" || envelope.Data.Organization.Slug != "api-organization" {
		t.Fatalf("create response organization = %+v (ok=%t)", envelope.Data.Organization, envelope.OK)
	}
}

func TestAPICreateOrgInvalidBody(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "ben", "ben@caslink.test")

	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader("not-json"))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestAPICreateOrgNameTooShort(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "cara", "cara@caslink.test")

	body := `{"name":"ab","slug":"cara-org"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestAPICreateOrgInvalidSlug(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "dean", "dean@caslink.test")

	body := `{"name":"Dean Org","slug":"Not Valid!"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	env := decodeErrorEnvelope(t, w.Body.Bytes())
	if env["error"] != "BAD_REQUEST" {
		t.Errorf("unexpected error code: %q", env["error"])
	}
	if env["message"] == "" {
		t.Errorf("expected a slug validation message, got empty")
	}
}

func TestAPICreateOrgSuccess(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "ellie", "ellie@caslink.test")

	body := `{"name":"Ellie Org","slug":"ellie-org"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		Data struct {
			Success bool `json:"success"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !env.Data.Success {
		t.Error("expected success=true")
	}
}

func TestAPICreateOrgAutoSlug(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "farah", "farah@caslink.test")

	body := `{"name":"Farah Widgets"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPICreateOrgDuplicateSlug(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "gabe", "gabe@caslink.test")
	if _, err := orgService.CreateOrganization(context.Background(), user.ID, "Gabe Org", "gabe-org"); err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"name":"Gabe Org Two","slug":"gabe-org"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APICreateOrg(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------
// APIGetOrg
// ---------------------------------------------------------------------

func TestAPIGetOrgUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/x", nil)
	r = withChiURLParam(r, "slug", "x")
	w := httptest.NewRecorder()
	h.APIGetOrg(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAPIGetOrgNotFound(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "hugo", "hugo@caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/nope", nil)
	r = withChiURLParam(r, "slug", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APIGetOrg(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

// TestAPIGetOrgPrivateHiddenFromNonMember verifies PART 35 visibility: a
// private org must return 404 (not 403) to a non-member so its existence is
// not leaked.
func TestAPIGetOrgPrivateHiddenFromNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "iris", "iris@caslink.test")
	stranger := registerTestUser(t, authService, "jack2", "jack2@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Iris Org", "iris-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	makeOrgPrivate(t, orgService, org.ID, org.Name)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug, nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.APIGetOrg(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-member of private org, got %d", w.Code)
	}
}

// TestAPIGetOrgPublicViewableByNonMember verifies PART 35 visibility: a public
// org is viewable by any authenticated user, member or not.
func TestAPIGetOrgPublicViewableByNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "iris3", "iris3@caslink.test")
	stranger := registerTestUser(t, authService, "jack3", "jack3@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Iris Public", "iris-public")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug, nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.APIGetOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-member of public org, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIGetOrgSuccessMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "kim", "kim@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Kim Org", "kim-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug, nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIGetOrg(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------
// APIGetMembers
// ---------------------------------------------------------------------

// TestAPIGetMembersPrivateHiddenFromNonMember verifies PART 35 visibility: the
// members list of a private org returns 404 (not 403) to a non-member so the
// org's existence is not leaked.
func TestAPIGetMembersPrivateHiddenFromNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "liam", "liam@caslink.test")
	stranger := registerTestUser(t, authService, "mona", "mona@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Liam Org", "liam-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	makeOrgPrivate(t, orgService, org.ID, org.Name)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.APIGetMembers(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-member of private org, got %d", w.Code)
	}
}

// TestAPIGetMembersPublicViewableByNonMember verifies PART 35 visibility: a
// public org and its members are viewable by any authenticated user.
func TestAPIGetMembersPublicViewableByNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "liam2", "liam2@caslink.test")
	stranger := registerTestUser(t, authService, "mona2", "mona2@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Liam Public", "liam-public")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.APIGetMembers(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-member of public org, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIGetMembersSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "noah", "noah@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Noah Org", "noah-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIGetMembers(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIGetMembersNotFound(t *testing.T) {
	h, _, authService, _ := newOrgTestHandler(t)
	user := registerTestUser(t, authService, "opal", "opal@caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/nope/members", nil)
	r = withChiURLParam(r, "slug", "nope")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.APIGetMembers(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestAPIOrgMemberDetailRoleUpdateAndRemove(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "mira", "mira@caslink.test")
	target := registerTestUser(t, authService, "niko", "niko@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Member API Org", "member-api-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, target.ID, "member"); err != nil {
		t.Fatalf("seed AddMemberByUserID failed: %v", err)
	}
	members, err := orgService.GetMembersWithUsernames(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("GetMembersWithUsernames failed: %v", err)
	}
	var memberID int64
	for _, member := range members {
		if member.UserID == target.ID {
			memberID = member.ID
		}
	}
	if memberID == 0 {
		t.Fatal("target organization membership was not created")
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET visibility='private', org_visibility=0 WHERE id=?`, target.ID); err != nil {
		t.Fatalf("set target privacy: %v", err)
	}

	detailRequest := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(memberID, 10), nil)
	detailRequest = withChiURLParam(detailRequest, "slug", org.Slug)
	detailRequest = withChiURLParam(detailRequest, "member_id", strconv.FormatInt(memberID, 10))
	detailRequest = withUser(detailRequest, owner)
	detailResponse := httptest.NewRecorder()
	h.APIGetOrgMember(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusOK {
		t.Fatalf("GET member status = %d: %s", detailResponse.Code, detailResponse.Body.String())
	}
	var detailEnvelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(detailResponse.Body.Bytes(), &detailEnvelope); err != nil {
		t.Fatalf("decode member response: %v", err)
	}
	detail := detailEnvelope.Data
	if detail["username"] != target.Username || detail["role"] != "member" || detail["profile_visibility"] != "hidden" {
		t.Fatalf("member response does not contain the expected minimal profile: %#v", detail)
	}
	if _, exposed := detail["email"]; exposed {
		t.Fatal("member response exposed a private email address")
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET org_visibility=1, display_name='Niko' WHERE id=?`, target.ID); err != nil {
		t.Fatalf("enable organization profile visibility: %v", err)
	}
	visibleRequest := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(memberID, 10), nil)
	visibleRequest = withChiURLParam(visibleRequest, "slug", org.Slug)
	visibleRequest = withChiURLParam(visibleRequest, "member_id", strconv.FormatInt(memberID, 10))
	visibleRequest = withUser(visibleRequest, owner)
	visibleResponse := httptest.NewRecorder()
	h.APIGetOrgMember(visibleResponse, visibleRequest)
	var visibleEnvelope struct {
		Data map[string]any `json:"data"`
	}
	if visibleResponse.Code != http.StatusOK || json.Unmarshal(visibleResponse.Body.Bytes(), &visibleEnvelope) != nil {
		t.Fatalf("visible member request failed: %d %s", visibleResponse.Code, visibleResponse.Body.String())
	}
	if visibleEnvelope.Data["profile_visibility"] != "org_only" || visibleEnvelope.Data["display_name"] != "Niko" {
		t.Fatalf("org-visible profile missing basic fields: %#v", visibleEnvelope.Data)
	}
	if _, exposed := visibleEnvelope.Data["email"]; exposed {
		t.Fatal("org-visible profile exposed a private email address")
	}

	updateRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(memberID, 10), strings.NewReader(`{"role":"admin"}`))
	updateRequest.Header.Set("Content-Type", "application/json")
	updateRequest = withChiURLParam(updateRequest, "slug", org.Slug)
	updateRequest = withChiURLParam(updateRequest, "member_id", strconv.FormatInt(memberID, 10))
	updateRequest = withUser(updateRequest, owner)
	updateResponse := httptest.NewRecorder()
	h.APIUpdateOrgMember(updateResponse, updateRequest)
	if updateResponse.Code != http.StatusOK {
		t.Fatalf("PATCH member status = %d: %s", updateResponse.Code, updateResponse.Body.String())
	}
	if isMember, role, err := orgService.IsMember(context.Background(), org.ID, target.ID); err != nil || !isMember || role != "admin" {
		t.Fatalf("updated member role = %q, isMember=%v, err=%v", role, isMember, err)
	}

	removeRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(memberID, 10), nil)
	removeRequest = withChiURLParam(removeRequest, "slug", org.Slug)
	removeRequest = withChiURLParam(removeRequest, "member_id", strconv.FormatInt(memberID, 10))
	removeRequest = withUser(removeRequest, owner)
	removeResponse := httptest.NewRecorder()
	h.APIRemoveOrgMember(removeResponse, removeRequest)
	if removeResponse.Code != http.StatusOK {
		t.Fatalf("DELETE member status = %d: %s", removeResponse.Code, removeResponse.Body.String())
	}
	if isMember, _, err := orgService.IsMember(context.Background(), org.ID, target.ID); err != nil || isMember {
		t.Fatalf("member remains after DELETE, isMember=%v err=%v", isMember, err)
	}
}

func TestAPIOrgMemberMutationsRequireManagerAndProtectOwner(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "orla", "orla@caslink.test")
	member := registerTestUser(t, authService, "pax", "pax@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Member Guard Org", "member-guard-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatalf("seed AddMemberByUserID failed: %v", err)
	}
	members, err := orgService.GetMembersWithUsernames(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("GetMembersWithUsernames failed: %v", err)
	}
	var memberID int64
	for _, item := range members {
		if item.UserID == member.ID {
			memberID = item.ID
		}
	}

	for _, test := range []struct {
		name   string
		method string
		body   string
		want   int
	}{
		{name: "member cannot update role", method: http.MethodPatch, body: `{"role":"admin"}`, want: http.StatusForbidden},
		{name: "member cannot remove member", method: http.MethodDelete, want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(memberID, 10), strings.NewReader(test.body))
			request = withChiURLParam(request, "slug", org.Slug)
			request = withChiURLParam(request, "member_id", strconv.FormatInt(memberID, 10))
			request = withUser(request, member)
			response := httptest.NewRecorder()
			if test.method == http.MethodPatch {
				h.APIUpdateOrgMember(response, request)
			} else {
				h.APIRemoveOrgMember(response, request)
			}
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}

	var ownerMemberID int64
	for _, item := range members {
		if item.UserID == owner.ID {
			ownerMemberID = item.ID
		}
	}
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/members/"+strconv.FormatInt(ownerMemberID, 10), nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withChiURLParam(request, "member_id", strconv.FormatInt(ownerMemberID, 10))
	request = withUser(request, owner)
	response := httptest.NewRecorder()
	h.APIRemoveOrgMember(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("removing owner status = %d, want 409: %s", response.Code, response.Body.String())
	}
}

func TestAPIGetOrgMemberHidesPrivateOrganizationFromNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "quinn", "quinn@caslink.test")
	stranger := registerTestUser(t, authService, "rhea", "rhea@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Private Member Org", "private-member-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	makeOrgPrivate(t, orgService, org.ID, org.Name)
	members, err := orgService.GetMembersWithUsernames(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("GetMembersWithUsernames failed: %v", err)
	}
	memberID := strconv.FormatInt(members[0].ID, 10)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/members/"+memberID, nil)
	request = withChiURLParam(request, "slug", org.Slug)
	request = withChiURLParam(request, "member_id", memberID)
	request = withUser(request, stranger)
	response := httptest.NewRecorder()
	h.APIGetOrgMember(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("private organization member status = %d, want 404: %s", response.Code, response.Body.String())
	}
}

// ---------------------------------------------------------------------
// APICreateOrgToken / APIListOrgTokens / APIRevokeOrgToken
// ---------------------------------------------------------------------

func TestAPICreateOrgTokenForbiddenMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "paul", "paul@caslink.test")
	member := registerTestUser(t, authService, "quincy", "quincy@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Paul Org", "paul-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "quincy@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	body := `{"name":"ci-token"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/tokens", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, member)
	w := httptest.NewRecorder()
	h.APICreateOrgToken(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for plain member, got %d", w.Code)
	}
}

func TestAPICreateOrgTokenMissingName(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "rick", "rick@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Rick Org", "rick-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"name":""}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/tokens", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgToken(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestAPICreateOrgTokenSuccessOwner(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "sara2", "sara2@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Sara Org", "sara-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"name":"ci-token","permissions":["links:read"]}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/tokens", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APICreateOrgToken(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	// Canonical single-wrap shape: {"ok":true,"data":{"token":...,"org_token":...}}.
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !env.OK || env.Data.Token == "" {
		t.Errorf("expected ok=true and a non-empty plaintext token, got %+v", env)
	}
}

func TestAPIRotateOrgTokenPreservesIdentityAndReturnsReplacementOnce(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "rotate-org-owner", "rotate-org-owner@caslink.test")
	org, err := orgs.CreateOrganization(t.Context(), owner.ID, "Rotation Org", "rotation-org")
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	token, oldPlaintext, err := orgs.CreateOrgToken(t.Context(), org.ID, owner.ID, "automation", []string{"read"})
	if err != nil {
		t.Fatalf("create organization token: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/rotation-org/tokens/"+strconv.FormatInt(token.ID, 10)+"/rotate", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "tokenID", strconv.FormatInt(token.ID, 10))
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIRotateOrgToken(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("rotation status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			ID    int64  `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || body.Data.ID != token.ID || !strings.HasPrefix(body.Data.Token, "org_") || strings.Count(w.Body.String(), body.Data.Token) != 1 {
		t.Fatalf("unexpected rotation response: %s", w.Body.String())
	}
	if _, err := h.tokenService.ValidateToken(t.Context(), oldPlaintext); err == nil {
		t.Fatal("old token remained valid after rotation")
	}
}

func TestAPIListOrgTokensForbiddenNonMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "toby", "toby@caslink.test")
	stranger := registerTestUser(t, authService, "uzi", "uzi@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Toby Org", "toby-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/tokens", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, stranger)
	w := httptest.NewRecorder()
	h.APIListOrgTokens(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestAPIListOrgTokensSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "vera", "vera@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Vera Org", "vera-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if _, _, err := orgService.CreateOrgToken(context.Background(), org.ID, owner.ID, "seed-token", nil); err != nil {
		t.Fatalf("seed CreateOrgToken failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org.Slug+"/tokens", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIListOrgTokens(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Canonical single-wrap shape: {"ok":true,"data":[...tokens]}.
	var env struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(env.Data) != 1 {
		t.Fatalf("expected 1 token, got %d", len(env.Data))
	}
}

func TestAPIRevokeOrgTokenInvalidID(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "walt2", "walt2@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Walt2 Org", "walt2-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/tokens/nope", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "tokenID", "nope")
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIRevokeOrgToken(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestAPIRevokeOrgTokenForbiddenMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "xander", "xander@caslink.test")
	member := registerTestUser(t, authService, "yara", "yara@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Xander Org", "xander-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "yara@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}
	tok, _, err := orgService.CreateOrgToken(context.Background(), org.ID, owner.ID, "seed-token", nil)
	if err != nil {
		t.Fatalf("seed CreateOrgToken failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/tokens/"+strconv.FormatInt(tok.ID, 10), nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "tokenID", strconv.FormatInt(tok.ID, 10))
	r = withUser(r, member)
	w := httptest.NewRecorder()
	h.APIRevokeOrgToken(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestAPIRevokeOrgTokenNotFound(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "zeke", "zeke@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Zeke Org", "zeke-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/tokens/999999", nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "tokenID", "999999")
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIRevokeOrgToken(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestAPIRevokeOrgTokenSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "abby", "abby@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Abby Org", "abby-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	tok, _, err := orgService.CreateOrgToken(context.Background(), org.ID, owner.ID, "seed-token", nil)
	if err != nil {
		t.Fatalf("seed CreateOrgToken failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/"+org.Slug+"/tokens/"+strconv.FormatInt(tok.ID, 10), nil)
	r = withChiURLParam(r, "slug", org.Slug)
	r = withChiURLParam(r, "tokenID", strconv.FormatInt(tok.ID, 10))
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APIRevokeOrgToken(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	tokens, err := orgService.ListOrgTokens(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("ListOrgTokens failed: %v", err)
	}
	if len(tokens) != 0 {
		t.Errorf("expected the token to be revoked, still have %d", len(tokens))
	}
}

// ---------------------------------------------------------------------
// APITransferOrgOwnership
// ---------------------------------------------------------------------

func TestAPITransferOrgOwnershipUnauthorized(t *testing.T) {
	h, _, _, _ := newOrgTestHandler(t)

	body := `{"new_owner_id":1}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/x/transfer", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", "x")
	w := httptest.NewRecorder()
	h.APITransferOrgOwnership(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAPITransferOrgOwnershipMissingNewOwner(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "cody", "cody@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Cody Org", "cody-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"new_owner_id":0}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/transfer", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APITransferOrgOwnership(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestAPITransferOrgOwnershipNotOwner(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "drew", "drew@caslink.test")
	member := registerTestUser(t, authService, "ezra", "ezra@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Drew Org", "drew-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "ezra@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	body := `{"new_owner_id":` + strconv.FormatInt(member.ID, 10) + `}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/transfer", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, member)
	w := httptest.NewRecorder()
	h.APITransferOrgOwnership(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (caller is not the owner), got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPITransferOrgOwnershipNewOwnerNotMember(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "finn", "finn@caslink.test")
	outsider := registerTestUser(t, authService, "gwen", "gwen@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Finn Org", "finn-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}

	body := `{"new_owner_id":` + strconv.FormatInt(outsider.ID, 10) + `}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/transfer", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APITransferOrgOwnership(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPITransferOrgOwnershipSuccess(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "holly", "holly@caslink.test")
	newOwner := registerTestUser(t, authService, "ivo", "ivo@caslink.test")

	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Holly Org", "holly-org")
	if err != nil {
		t.Fatalf("seed CreateOrganization failed: %v", err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, "ivo@caslink.test", "member"); err != nil {
		t.Fatalf("seed AddMemberByEmail failed: %v", err)
	}

	body := `{"new_owner_id":` + strconv.FormatInt(newOwner.ID, 10) + `}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/transfer", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withChiURLParam(r, "slug", org.Slug)
	r = withUser(r, owner)
	w := httptest.NewRecorder()
	h.APITransferOrgOwnership(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	_, oldRole, err := orgService.IsMember(context.Background(), org.ID, owner.ID)
	if err != nil || oldRole != "admin" {
		t.Errorf("expected old owner demoted to admin, got role=%q err=%v", oldRole, err)
	}
	_, newRole, err := orgService.IsMember(context.Background(), org.ID, newOwner.ID)
	if err != nil || newRole != "owner" {
		t.Errorf("expected new owner promoted to owner, got role=%q err=%v", newRole, err)
	}
}

func TestAPIAddOrgMemberEnforcesRoleAndAccountRules(t *testing.T) {
	h, orgService, authService, st := newOrgTestHandler(t)
	owner := registerTestUser(t, authService, "member-owner", "member-owner@caslink.test")
	orgAdmin := registerTestUser(t, authService, "member-nina", "member-nina@caslink.test")
	newMember := registerTestUser(t, authService, "member-target", "member-target@caslink.test")
	suspended := registerTestUser(t, authService, "member-disabled", "member-disabled@caslink.test")
	verifyOrgTestUsers(t, st, owner, orgAdmin, newMember, suspended)
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "Member API Org", "member-api-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgService.AddMemberByEmail(context.Background(), org.ID, orgAdmin.Email, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET suspended = 1 WHERE id = ?`, suspended.ID); err != nil {
		t.Fatal(err)
	}
	post := func(actor *service.User, targetID int64, role string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"user_id": targetID, "role": role})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/members", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r = withChiURLParam(r, "slug", org.Slug)
		r = withUser(r, actor)
		w := httptest.NewRecorder()
		h.APIAddOrgMember(w, r)
		return w
	}
	created := post(owner, newMember.ID, "")
	if created.Code != http.StatusCreated || !strings.Contains(compactJSONForTest(t, created.Body.String()), `"role":"member"`) {
		t.Fatalf("add member status=%d body=%s", created.Code, created.Body.String())
	}
	if got := post(orgAdmin, suspended.ID, "member").Code; got != http.StatusNotFound {
		t.Fatalf("inactive user status=%d, want 404", got)
	}
	if got := post(orgAdmin, suspended.ID, "admin").Code; got != http.StatusForbidden {
		t.Fatalf("admin role grant status=%d, want 403", got)
	}
	if got := post(owner, newMember.ID, "member").Code; got != http.StatusConflict {
		t.Fatalf("duplicate membership status=%d, want 409", got)
	}
}

func TestAPIAddOrgMemberDoesNotRequireEmailWhenSMTPIsUnavailable(t *testing.T) {
	h, orgService, authService, _ := newOrgTestHandler(t)
	h.config.Server.Users.Registration.RequireEmailVerification = true
	owner := registerTestUser(t, authService, "member-no-smtp-owner", "member-no-smtp-owner@caslink.test")
	member := registerTestUser(t, authService, "member-no-smtp-target", "member-no-smtp-target@caslink.test")
	org, err := orgService.CreateOrganization(context.Background(), owner.ID, "No SMTP Org", "no-smtp-org")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"user_id":` + strconv.FormatInt(member.ID, 10) + `}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.Slug+"/members", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = withChiURLParam(request, "slug", org.Slug)
	request = withUser(request, owner)
	response := httptest.NewRecorder()
	h.APIAddOrgMember(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("direct-add status=%d, want 201 when SMTP is unavailable: %s", response.Code, response.Body.String())
	}
}
