package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPICreateUserReturnsOneTimeActivationLinkWhenSMTPUnavailable(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, authService)
	h.cfg.Server.Users.Registration.InviteExpiration = "1h"
	h.cfg.Server.Domains = []string{"caslink.example.com"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", strings.NewReader(`{"username":"direct-user","email":"Direct.User@example.test"}`))
	request.Host = "attacker.example.test"
	request.AddCookie(adminCookie)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateUser(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("activation response cache policy=%q", response.Header().Get("Cache-Control"))
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			ID            int64  `json:"id"`
			Username      string `json:"username"`
			Email         string `json:"email"`
			Status        string `json:"status"`
			ActivationURL string `json:"activation_url"`
			Delivery      string `json:"delivery"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(envelope.Data.ActivationURL)
	if err != nil {
		t.Fatalf("parse activation URL: %v", err)
	}
	token := strings.TrimPrefix(parsed.Path, "/server/auth/activate/")
	if !envelope.OK || envelope.Data.ID <= 0 || envelope.Data.Username != "direct-user" || envelope.Data.Status != "pending_activation" || envelope.Data.Delivery != "unavailable" || parsed.Host != "caslink.example.com" || token == "" {
		t.Fatalf("unexpected create response: %+v", envelope.Data)
	}
	if envelope.Data.Email == "Direct.User@example.test" || envelope.Data.Email == "direct.user@example.test" {
		t.Fatal("API response exposed the full user email")
	}
	if err := service.NewAuthService(st).ValidateUserActivationToken(t.Context(), token); err != nil {
		t.Fatalf("returned activation token is invalid: %v", err)
	}
	var passwordHash string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT password_hash FROM users WHERE id = ?`, envelope.Data.ID).Scan(&passwordHash); err != nil {
		t.Fatal(err)
	}
	if passwordHash != "" {
		t.Fatal("pending user has a password hash before activation")
	}
	events, _, err := h.auditService.ListEvents(t.Context(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	created := false
	for _, event := range events {
		if event.Action == "user.created" && event.UserType == "admin" && event.UserID != nil && *event.UserID == 1 && event.Details == "created_by=steward" {
			created = true
		}
	}
	if !created {
		t.Fatal("admin user creation audit event missing or incomplete")
	}
	duplicate := httptest.NewRecorder()
	h.APICreateUser(duplicate, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", strings.NewReader(`{"username":"direct-user","email":"other@example.test"}`)))
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate create status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
}

func TestAPICreateUserUsesConfiguredPublicOrigin(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, authService)
	h.cfg.Server.PublicOrigin = "https://links.example.com"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", strings.NewReader(`{"username":"origin-user","email":"origin-user@example.test"}`))
	request.Host = "caslink.example.com"
	request.AddCookie(adminCookie)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateUser(response, request)
	var envelope struct {
		Data struct {
			ActivationURL string `json:"activation_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(envelope.Data.ActivationURL)
	if err != nil {
		t.Fatalf("parse activation URL: %v", err)
	}
	if response.Code != http.StatusCreated || parsed.Scheme != "https" || parsed.Host != "links.example.com" {
		t.Fatalf("status=%d activation URL=%q", response.Code, envelope.Data.ActivationURL)
	}
}

func TestAPICreateUserRequiresConfiguredOriginBeforeCreatingAccount(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", strings.NewReader(`{"username":"unconfigured-origin-user","email":"user@example.test"}`))
	request.Host = "attacker.example.test"
	request.AddCookie(adminCookie)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateUser(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "PUBLIC_ORIGIN_REQUIRED") {
		t.Fatalf("status=%d body=%s; want 503 PUBLIC_ORIGIN_REQUIRED", response.Code, response.Body.String())
	}
	var count int
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM users WHERE username = ?`, "unconfigured-origin-user").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("created %d accounts without a configured public origin", count)
	}
}

func TestAdminUserCreationRequiresConfiguredOriginBeforeCreatingAccount(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, authService)
	form := url.Values{"username": {"unconfigured-page-user"}, "email": {"page-user@example.test"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/users", strings.NewReader(form.Encode()))
	request.Host = "attacker.example.test"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(adminCookie)
	response := httptest.NewRecorder()
	h.CreateUser(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "Service unavailable") {
		t.Fatalf("status=%d body=%s; want rendered 503 service-unavailable response", response.Code, response.Body.String())
	}
	var count int
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM users WHERE username = ?`, "unconfigured-page-user").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("created %d accounts without a configured public origin", count)
	}
}

func TestPendingUserActivationExpiryIsFixedAt24Hours(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.example.com"}
	h.cfg.Server.Users.Registration.InviteExpiration = "1h"
	started := time.Now().UTC()
	result, err := h.createPendingUser(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", nil), "fixed-expiry-user", "fixed@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExpiresAt.Before(started.Add(23*time.Hour+59*time.Minute)) || result.ExpiresAt.After(started.Add(24*time.Hour+time.Minute)) {
		t.Fatalf("activation expires at %s, expected a fixed 24-hour expiry", result.ExpiresAt)
	}
}

func TestAPICreateUserAcceptsRegularUserAdminRole(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}}); err != nil {
		t.Fatal(err)
	}
	adminCookie := seedAdminSession(t, h, authService)
	h.cfg.Server.Domains = []string{"caslink.example.com"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/users", strings.NewReader(`{"username":"roleholder","email":"regular-role@example.test","role":"admin"}`))
	request.AddCookie(adminCookie)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APICreateUser(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}
	var roleID string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT role_id FROM users WHERE username = ?`, "roleholder").Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	if roleID != "admin" {
		t.Fatalf("created regular-user role = %q, want admin", roleID)
	}
}

func TestAdminUserFormListsRegularUserAdminRole(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	if err := h.userRoleService.Seed(t.Context(), []service.UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}}); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.UserList(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `<option value="admin"`) || !strings.Contains(response.Body.String(), "Admin (regular user)") {
		t.Fatalf("regular-user admin role option missing: status=%d", response.Code)
	}
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("en", "admin.user_list.empty"),
		i18n.T("en", "admin.user_list.directory_empty_message"),
		`href="#create-user-title"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("empty regular-user directory missing %q: %s", expected, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), `class="data-table"`) {
		t.Fatal("empty regular-user directory rendered a blank table")
	}
}

func TestAdminUserListRendersLocalizedNoResultsForEscapedQuery(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users?lang=fr&q=%3Cneedle%3E", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.UserList)).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("no-results regular-user directory status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	queryTitle := strings.Replace(i18n.T("fr", "admin.user_list.no_results_for"), "{query}", "&lt;needle&gt;", 1)
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		queryTitle,
		i18n.T("fr", "admin.user_list.no_results_message"),
		`href="/server/admin/users"`,
		i18n.T("fr", "admin.user_list.clear_search"),
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("French no-results regular-user directory missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "<needle>") || strings.Contains(body, `class="data-table"`) {
		t.Fatal("no-results state exposed raw query text or rendered a blank table")
	}
}

func TestAdminUserListCreatesUserWithoutJavaScriptAndUsesModerationLink(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.example.com"}
	cookie := seedAdminSession(t, h, authService)
	if _, err := h.userRoleService.Create(t.Context(), "moderator", []string{"moderate"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(),
		`INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`,
		"list-user", "list-user@example.test", "placeholder"); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	request.AddCookie(cookie)
	h.UserList(list, request)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `method="post" action="/server/admin/users"`) {
		t.Fatalf("user list status=%d body=%s", list.Code, list.Body.String())
	}
	body := list.Body.String()
	start, end := strings.Index(body, "<tbody>"), strings.Index(body, "</tbody>")
	if start < 0 || end <= start {
		t.Fatal("user list table body is missing")
	}
	rows := body[start:end]
	if strings.Contains(rows, `href="/server/admin/users/`) || strings.Contains(rows, `action="/server/admin/users/`) {
		t.Fatal("user list still links to a legacy user detail or moderation action")
	}
	if !strings.Contains(rows, `href="/server/admin/moderation/users/`) {
		t.Fatal("user list does not link to the moderation detail")
	}
	if !strings.Contains(body, `option value="moderator"`) {
		t.Fatal("user creation form does not offer the configured moderator role")
	}
	form := url.Values{"username": {"web-direct-user"}, "email": {"web-direct@example.test"}, "role": {"user"}}
	create := httptest.NewRequest(http.MethodPost, "/server/admin/users", strings.NewReader(form.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(cookie)
	created := httptest.NewRecorder()
	h.CreateUser(created, create)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), "/server/auth/activate/") || !strings.Contains(created.Body.String(), "Pending activation") {
		t.Fatalf("create response status=%d body=%s", created.Code, created.Body.String())
	}
}
