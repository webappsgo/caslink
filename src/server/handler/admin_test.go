package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/scheduler"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// newAdminTestHandler builds an AdminHandler backed by real, in-memory
// schema-backed services (no mocks), mirroring newAuthUserTestHandler in
// auth_user_test.go. Scheduler setup is excluded unless a test needs it.
func newAdminTestHandler(t *testing.T) (*AdminHandler, *service.AuthService, *store.Store) {
	return newAdminTestHandlerWithScheduler(t, false)
}

func newAdminTestHandlerWithScheduler(t *testing.T, startScheduler bool) (*AdminHandler, *service.AuthService, *store.Store) {
	t.Helper()

	st := newSchemaTestStore(t)
	for _, schema := range []string{
		`CREATE TABLE IF NOT EXISTS srv_cluster_join_tokens (id TEXT PRIMARY KEY,token_hash TEXT NOT NULL UNIQUE,hostname TEXT NOT NULL DEFAULT '',label TEXT,created_by TEXT,created_on TEXT NOT NULL DEFAULT '',created_at DATETIME NOT NULL,expires_at DATETIME NOT NULL,used_at DATETIME,used_by TEXT,lockout_until DATETIME)`,
		`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`,
		`CREATE TABLE IF NOT EXISTS srv_nodes (id TEXT PRIMARY KEY,hostname TEXT NOT NULL,display_name TEXT NOT NULL DEFAULT '',public_url TEXT NOT NULL DEFAULT '',ip_address TEXT NOT NULL DEFAULT '',version TEXT NOT NULL DEFAULT '',commit_hash TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'healthy',joined_at DATETIME NOT NULL,last_heartbeat DATETIME NOT NULL,uptime_seconds BIGINT NOT NULL DEFAULT 0,system_info TEXT NOT NULL DEFAULT '{}',installation_secret_version INTEGER NOT NULL DEFAULT 0,server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,csrf_token_secret_version INTEGER NOT NULL DEFAULT 0,learned_origins_version TEXT NOT NULL DEFAULT '')`,
	} {
		if _, err := st.ServerDB.Exec(schema); err != nil {
			t.Fatalf("create test cluster schema: %v", err)
		}
	}
	authService := service.NewAuthService(st)
	userAdminService := service.NewUserAdminService(st)
	auditService := service.NewAuditService(st)
	domainService := service.NewDomainService(st, config.CustomDomainsConfig{})
	cfg := config.DefaultConfig()

	noTor := func() *apktor.TorManager { return nil }

	var sched *scheduler.Scheduler
	if startScheduler {
		// Start registers the built-in tasks and seeds their persisted states.
		sched = scheduler.New(st, "", "", "", "", "test-version", nil, cfg.Server.Security, false, config.BackupRetentionConfig{}, cfg.Server.Scheduler)
		sched.Start()
		t.Cleanup(sched.Stop)
	}

	h := NewAdminHandler(authService, userAdminService, auditService, domainService, sched, "test-version", "development", "admin", cfg, t.TempDir(), st, noTor)
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("create template renderer: %v", err)
	}
	h.SetRenderer(renderer)
	return h, authService, st
}

// seedAdminSession creates a primary admin fixture and a valid session cookie.
func seedAdminSession(t *testing.T, h *AdminHandler, authService *service.AuthService) *http.Cookie {
	t.Helper()
	now := time.Now().UTC()
	result, err := h.store.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username,email,password_hash,password_changed_at,is_primary,created_at) VALUES(?,?,?,?,1,?)`, "steward", "admin@caslink.test", "", now.Unix(), now)
	if err != nil {
		t.Fatalf("insert admin session fixture: %v", err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read admin fixture ID: %v", err)
	}
	sessionID, err := authService.CreateSession(t.Context(), adminID, false)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	return &http.Cookie{Name: authService.SessionCookieName("admin"), Value: sessionID}
}

func seedAdminSessionWithPassword(t *testing.T, h *AdminHandler, authService *service.AuthService, password string) *http.Cookie {
	t.Helper()
	if err := authService.CreatePrimaryAdmin(t.Context(), "steward", password, "admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := authService.AuthenticateAdmin(t.Context(), "steward", password)
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}
	sessionID, err := authService.CreateSession(t.Context(), admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	return &http.Cookie{Name: authService.SessionCookieName("admin"), Value: sessionID}
}

func TestLoginPageRendersFormWhenNoAdminExists(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	w := httptest.NewRecorder()
	h.LoginPage(w, r)

	// No admin exists yet, so NeedsSetup() redirects to the configured setup route.
	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/admin/setup" {
		t.Fatalf("expected redirect to setup, got %q", loc)
	}
}

func TestLoginPageRendersLoginFormWhenAdminExists(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	if err := authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	w := httptest.NewRecorder()
	h.LoginPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `action="/server/auth/login"`) {
		t.Fatalf("expected login form in body, got %q", w.Body.String())
	}
}

func TestLoginPageRedirectsWhenAlreadyAuthenticated(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.LoginPage(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/admin" {
		t.Fatalf("expected redirect to dashboard, got %q", loc)
	}
}

func TestLoginSuccessSetsSessionCookieAndRedirects(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	if err := authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	form := url.Values{"username": {"steward"}, "password": {"SuperSecret123!"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/server/admin" {
		t.Fatalf("expected redirect to dashboard, got %q", loc)
	}
	found := false
	for _, c := range w.Result().Cookies() {
		if c.Name == "admin_session" && c.Value != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected admin_session cookie to be set")
	}
}

func TestLoginFailureWrongPasswordShowsError(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	if err := authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}

	form := url.Values{"username": {"steward"}, "password": {"totally-wrong"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-render login with error), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid username or password") {
		t.Fatalf("expected invalid-credentials error in body, got %q", w.Body.String())
	}
}

func TestLoginFailureUnknownUserShowsError(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	form := url.Values{"username": {"nobody"}, "password": {"whatever12345"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid username or password") {
		t.Fatalf("expected invalid-credentials error in body, got %q", w.Body.String())
	}
}

func TestLoginInvalidFormDataShowsError(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/server/admin/login", strings.NewReader("%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid form data") {
		t.Fatalf("expected invalid form data message, got %q", w.Body.String())
	}
}

func TestLogoutClearsSessionAndRedirects(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.Logout(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Fatalf("expected redirect to base path, got %q", loc)
	}

	// The session should now be invalid.
	admin, err := authService.ValidateSession(t.Context(), cookie.Value)
	if err == nil && admin != nil {
		t.Fatalf("expected session to be invalidated after logout")
	}
}

func TestGetAdminFromSessionNilWithoutCookie(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
	if admin := h.getAdminFromSession(r); admin != nil {
		t.Fatalf("expected nil admin without a session cookie, got %+v", admin)
	}
}

func TestGetAdminFromSessionNilWithInvalidCookie(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: "admin_session", Value: "not-a-real-session"})
	if admin := h.getAdminFromSession(r); admin != nil {
		t.Fatalf("expected nil admin with an invalid session cookie, got %+v", admin)
	}
}

func TestGetAdminFromSessionValidCookie(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
	r.AddCookie(cookie)
	admin := h.getAdminFromSession(r)
	if admin == nil {
		t.Fatalf("expected a valid admin from a valid session cookie")
	}
	if admin.Username != "steward" {
		t.Fatalf("expected username 'admin', got %q", admin.Username)
	}
}

func TestDashboardUnauthenticatedRedirects(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/admin" {
		t.Fatalf("expected redirect to base path, got %q", loc)
	}
}

func TestDashboardAuthenticatedRenders(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Dashboard") {
		t.Fatalf("expected dashboard content in body")
	}
	body := w.Body.String()
	if !strings.Contains(body, `<a class="skip-link" href="#main-content">`) || !strings.Contains(body, `<a class="skip-link" href="#admin-navigation">`) {
		t.Fatalf("expected content and navigation skip links before the admin chrome")
	}
	if !strings.Contains(body, i18n.T("en", "admin.security.mfa_recommendation")) || !strings.Contains(body, `href="/server/admin/steward/profile/security"`) {
		t.Fatal("administrator without MFA must see a localized recommendation and a link to personal security settings")
	}
	if strings.Count(body, `<a class="skip-link" href="#main-content">`) != 1 || strings.Count(body, `<a class="skip-link" href="#admin-navigation">`) != 1 {
		t.Fatalf("expected exactly one content and navigation skip link")
	}
	if strings.Index(body, `href="#main-content"`) > strings.Index(body, `<header class="topbar">`) || strings.Index(body, `href="#admin-navigation"`) > strings.Index(body, `<header class="topbar">`) {
		t.Fatalf("expected skip links to precede the admin header")
	}
	for _, landmark := range []string{`<header class="topbar">`, `<nav class="sidebar" id="admin-navigation"`, `<main id="main-content" class="site-main`, `<footer class="admin-footer">`} {
		if !strings.Contains(body, landmark) {
			t.Errorf("expected admin landmark %q", landmark)
		}
	}
}

func TestDashboardDoesNotRecommendMFAWhenAdminHasFactor(t *testing.T) {
	for _, test := range []struct {
		name string
		seed func(*testing.T, *store.Store, *service.Admin)
	}{
		{
			name: "totp",
			seed: func(t *testing.T, st *store.Store, admin *service.Admin) {
				t.Helper()
				if _, err := st.UsersDB.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',?,'enc:v1:dashboard-test','active')`, admin.ID); err != nil {
					t.Fatalf("enable TOTP: %v", err)
				}
			},
		},
		{
			name: "passkey",
			seed: func(t *testing.T, st *store.Store, admin *service.Admin) {
				t.Helper()
				_, err := st.UsersDB.Exec(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, 'active')`, "dashboard-key", "dashboard-credential", admin.ID, "Work key", "public-key", "localhost", `{}`)
				if err != nil {
					t.Fatalf("insert active passkey: %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, auth, st := newAdminTestHandler(t)
			cookie := seedAdminSession(t, h, auth)
			admin, err := auth.GetAdminByUsername(t.Context(), "steward")
			if err != nil {
				t.Fatalf("load administrator: %v", err)
			}
			test.seed(t, st, admin)
			request := httptest.NewRequest(http.MethodGet, "/server/admin/dashboard", nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			h.Dashboard(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("dashboard status=%d body=%s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), i18n.T("en", "admin.security.mfa_recommendation")) {
				t.Fatal("administrator with an active MFA factor must not see an enrollment recommendation")
			}
		})
	}
}

func TestUserListUnauthenticatedRedirects(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	w := httptest.NewRecorder()
	h.UserList(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
}

func TestUserListAuthenticatedRenders(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.UserList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	breadcrumb := strings.Index(body, `class="breadcrumb"`)
	title := strings.Index(body, `class="page-title"`)
	if breadcrumb < 0 || title < 0 || breadcrumb > title {
		t.Fatalf("expected the admin breadcrumb before the page title")
	}
	directory := strings.Index(body, `aria-labelledby="user-directory-title"`)
	search := strings.Index(body, `role="search"`)
	if directory < 0 || search < directory || !strings.Contains(body, `<h2 id="user-directory-title">User directory</h2>`) {
		t.Fatalf("expected the user search and results in the labelled directory card")
	}
}

// withChiParam attaches a chi route param to the request context, mirroring
// what the chi router would inject at match time — required since these
// handlers are invoked directly rather than through the router.
func withChiParam(r *http.Request, key, value string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestUserDetailAuthenticatedNotFound(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/users/999", nil)
	r.AddCookie(cookie)
	r = withChiParam(r, "id", "999")
	w := httptest.NewRecorder()
	h.UserDetail(w, r)

	// UserDetail renders a raw http.Error (plain text, no themed error card)
	// for a missing user rather than a 200 error card.
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIUserListReturnsCanonicalEnvelope(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/users", nil)
	w := httptest.NewRecorder()
	h.APIUserList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	// APIUserList must use the canonical list envelope per AI.md PART 9 /
	// .claude/rules/api-rules.md: {"ok":true,"data":[...],"pagination":{...}}.
	var body struct {
		OK         bool `json:"ok"`
		Data       any  `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !body.OK {
		t.Fatalf("expected ok:true, got %s", w.Body.String())
	}
	if body.Pagination.Page != 1 {
		t.Errorf("pagination.page = %d, want 1", body.Pagination.Page)
	}
	if body.Pagination.Limit != 250 {
		t.Errorf("pagination.limit = %d, want 250", body.Pagination.Limit)
	}
}

func TestAPIUserDetailNotFoundReturnsError(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/users/999?lang=fr", nil)
	r = withChiParam(r, "id", "999")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIUserDetail)).ServeHTTP(w, r)

	if w.Code == http.StatusOK {
		t.Fatalf("expected a non-200 error status for a missing user, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), i18n.T("fr", "errors.not_found")) {
		t.Fatalf("missing user error is not localized: %s", w.Body.String())
	}
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if body.OK {
		t.Fatalf("expected ok:false for a not-found user")
	}
}

func TestAPISuspendAndActivateUserNotFound(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users/999/suspend", strings.NewReader(`{}`))
	r = withChiParam(r, "id", "999")
	w := httptest.NewRecorder()
	h.APISuspendUser(w, r)
	if w.Code == http.StatusOK {
		t.Fatalf("expected a non-200 error status suspending a missing user, got %d", w.Code)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users/999/activate", nil)
	r2 = withChiParam(r2, "id", "999")
	w2 := httptest.NewRecorder()
	h.APIActivateUser(w2, r2)
	if w2.Code == http.StatusOK {
		t.Fatalf("expected a non-200 error status activating a missing user, got %d", w2.Code)
	}
}

func TestAPIRegenerateRecoveryKeysMissingUserReturnsNotFound(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	// ForceRegenerateRecoveryKeys verifies the target user exists before
	// deleting/inserting recovery_keys rows, per AI.md PART 9's standard
	// error code table (NOT_FOUND -> 404).
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users/999/recovery-keys", nil)
	r = withChiParam(r, "id", "999")
	w := httptest.NewRecorder()
	h.APIRegenerateRecoveryKeys(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing user, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegenerateRecoveryKeysPageUsesSharedShell(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	user := registerTestUser(t, authService, "recovery-page-user", "recovery-page@example.test")

	r := httptest.NewRequest(http.MethodPost, "/server/admin/users/"+strconv.FormatInt(user.ID, 10)+"/recovery-keys", nil)
	r.AddCookie(cookie)
	r = withChiParam(r, "id", strconv.FormatInt(user.ID, 10))
	w := httptest.NewRecorder()
	h.RegenerateRecoveryKeys(w, r)

	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `class="page-lead"`) || !strings.Contains(body, `class="section-card" aria-labelledby="recovery-codes-heading"`) || !strings.Contains(body, `id="recovery-codes-heading"`) {
		t.Fatalf("recovery-key page shell status=%d body=%s", w.Code, body)
	}
	if strings.Index(body, `class="breadcrumb"`) > strings.Index(body, `class="page-title"`) {
		t.Fatalf("recovery-key breadcrumb must precede the page title")
	}
}

func TestSuspendUserResponsesClearSiteDataAfterRevocation(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "suspend-header-user", "suspend-header@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(user.ID, 10)
	assertRevoked := func(t *testing.T, sessionID string) {
		t.Helper()
		if _, err := auth.ValidateUserSession(t.Context(), sessionID); err == nil {
			t.Fatal("suspended user's session remained valid")
		}
	}

	apiSession, err := auth.CreateUserSession(t.Context(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	apiRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users/"+id+"/suspend", strings.NewReader(`{"reason":"verified moderation request"}`))
	apiRequest = withChiParam(apiRequest, "id", id)
	apiResponse := httptest.NewRecorder()
	h.APISuspendUser(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || apiResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("API suspend status=%d headers=%v body=%s", apiResponse.Code, apiResponse.Header(), apiResponse.Body.String())
	}
	assertRevoked(t, apiSession)

	webUser, err := auth.RegisterUser(t.Context(), "suspend-header-web", "suspend-header-web@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	webID := strconv.FormatInt(webUser.ID, 10)
	webSession, err := auth.CreateUserSession(t.Context(), webUser.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	webRequest := httptest.NewRequest(http.MethodPost, "/server/admin/users/"+webID+"/suspend", strings.NewReader("reason=verified+moderation+request"))
	webRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webRequest.AddCookie(seedAdminSession(t, h, auth))
	webRequest = withChiParam(webRequest, "id", webID)
	webResponse := httptest.NewRecorder()
	h.SuspendUser(webResponse, webRequest)
	if webResponse.Code != http.StatusSeeOther || webResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("web suspend status=%d headers=%v body=%s", webResponse.Code, webResponse.Header(), webResponse.Body.String())
	}
	assertRevoked(t, webSession)
}

func TestSuspendActivateUserHTMLUnauthenticatedRedirect(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/server/admin/users/1/suspend", nil)
	r = withChiParam(r, "id", "1")
	w := httptest.NewRecorder()
	h.SuspendUser(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("expected 302 for unauthenticated suspend, got %d", w.Code)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/server/admin/users/1/activate", nil)
	r2 = withChiParam(r2, "id", "1")
	w2 := httptest.NewRecorder()
	h.ActivateUser(w2, r2)
	if w2.Code != http.StatusFound {
		t.Fatalf("expected 302 for unauthenticated activate, got %d", w2.Code)
	}
}
