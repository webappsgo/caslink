package handler

import (
	"context"
	"crypto/sha256"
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
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// newAuthUserTestHandler builds an AuthUserHandler backed by a real schema
// store, a real AuthService, and a real template renderer. It also returns
// the underlying store so callers can wire up other real services (e.g.
// TOTPService) against the exact same data.
func newAuthUserTestHandler(t *testing.T) (*AuthUserHandler, *service.AuthService, *store.Store) {
	t.Helper()

	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	cfg := config.DefaultConfig()
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}

	inviteService := service.NewInviteService(st)
	handler := NewAuthUserHandler(authService, inviteService, renderer, cfg)
	handler.SetTokenService(service.NewTokenService(st))
	handler.SetAdminHandler(&AdminHandler{
		authService:  authService,
		auditService: service.NewAuditService(st),
		adminPath:    cfg.Server.AdminPath,
		cfg:          cfg,
	})
	return handler, authService, st
}

func readAuditEventForTest(t *testing.T, st *store.Store, action string) (actorType, actorID, actorIP, details string) {
	t.Helper()
	err := st.ServerDB.QueryRowContext(context.Background(), `
		SELECT actor_type, actor_id, actor_ip, details
		FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1`, action,
	).Scan(&actorType, &actorID, &actorIP, &details)
	if err != nil {
		t.Fatalf("read audit event %q: %v", action, err)
	}
	return actorType, actorID, actorIP, details
}

// TestRegisterPageRenders verifies the registration page always renders.
func TestRegisterPageRenders(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	w := httptest.NewRecorder()
	h.RegisterPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `name="confirm_password"`) {
		t.Fatal("registration page omitted the required password confirmation control")
	}
}

func TestRegisterJSONRejectsUnsupportedPasswordConfirmation(t *testing.T) {
	h, authService, _ := newAuthUserTestHandler(t)
	body := `{"username":"confirm-user","email":"confirm@caslink.test","password":"longenoughpw","confirm_password":"different-password"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.Register(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsupported confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := authService.GetUserByUsername(context.Background(), "confirm-user"); err == nil {
		t.Fatal("unsupported request field created an account")
	}
}

// TestRegisterJSONInvalidUsername verifies an invalid username is rejected
// with 400 over the JSON API, via the canonical error envelope.
func TestRegisterJSONInvalidUsername(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	body := `{"username":"a","email":"carol@caslink.test","password":"longenoughpw"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.OK {
		t.Error("expected ok=false in the canonical error envelope")
	}
	if env.Error != "BAD_REQUEST" {
		t.Errorf("expected error code BAD_REQUEST, got %q", env.Error)
	}
}

// TestRegisterJSONInvalidEmail verifies an invalid email is rejected with
// 400 over the JSON API.
func TestRegisterJSONInvalidEmail(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	body := `{"username":"carol","email":"not-an-email","password":"longenoughpw"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPILogoutRevokesCurrentBearerToken(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	user, err := authService.RegisterUser(context.Background(), "logoutuser", "logout@example.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	tokens := service.NewTokenService(st)
	plaintext, err := tokens.CreateToken(context.Background(), user.ID, "user", "login", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := tokens.ValidateToken(context.Background(), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	request := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil), record)
	response := httptest.NewRecorder()
	h.APILogout(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"ok":true`) || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if _, err := tokens.ValidateToken(context.Background(), plaintext); err == nil {
		t.Fatal("logged-out bearer token remained valid")
	}
}

// TestRegisterJSONShortPassword verifies a too-short password is rejected
// with 400 over the JSON API.
func TestRegisterJSONShortPassword(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	body := `{"username":"carol","email":"carol@caslink.test","password":"short"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// TestRegisterJSONDuplicateUsername verifies registering an already-taken
// username/email fails with 400 against the real AuthService uniqueness
// check.
func TestRegisterJSONDuplicateUsername(t *testing.T) {
	h, authService, _ := newAuthUserTestHandler(t)

	if _, err := authService.RegisterUser(context.Background(), "carol", "carol@caslink.test", "correct-horse-battery-staple"); err != nil {
		t.Fatalf("seed RegisterUser failed: %v", err)
	}

	body := `{"username":"carol","email":"carol2@caslink.test","password":"longenoughpw"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate username, got %d: %s", w.Code, w.Body.String())
	}
}

// TestRegisterJSONSuccess verifies a well-formed registration succeeds,
// returns 201 with the canonical success envelope, and sets a user_session
// cookie usable via the real AuthService.
func TestRegisterJSONSuccess(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)

	body := `{"username":"dave","email":"dave@caslink.test","password":"longenoughpw"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data["success"] != true {
		t.Errorf("expected success=true, got %v", env.Data["success"])
	}

	var sessionCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == "user_session" {
			sessionCookie = c.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("expected a user_session cookie to be set")
	}
	if _, err := authService.ValidateUserSession(context.Background(), sessionCookie); err != nil {
		t.Errorf("expected the issued session to validate, got error: %v", err)
	}
	var ipAddress string
	if err := st.UsersDB.QueryRowContext(context.Background(), `SELECT ip_address FROM user_sessions WHERE user_id=(SELECT id FROM users WHERE username=?) ORDER BY created_at DESC LIMIT 1`, "dave").Scan(&ipAddress); err != nil {
		t.Fatalf("read registration session IP: %v", err)
	}
	if ipAddress == "" {
		t.Fatal("registration session did not retain the client IP")
	}
}

// TestRegisterFormSuccess verifies the form (no-JS) path redirects to the
// homepage on success.
func TestRegisterFormSuccess(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)

	form := url.Values{"username": {"erin"}, "email": {"erin@caslink.test"}, "password": {"longenoughpw"}, "confirm_password": {"longenoughpw"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/" {
		t.Errorf("expected redirect to /, got %q", loc)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "user.registered")
	if actorType != "user" || actorID == "" || actorIP != "" || !strings.Contains(details, "registration_method=form") {
		t.Fatalf("registration audit event = %q %q %q %q", actorType, actorID, actorIP, details)
	}
}

func TestRegisterFormPasswordConfirmationMismatch(t *testing.T) {
	h, authService, _ := newAuthUserTestHandler(t)
	form := url.Values{
		"username":         {"mismatch-user"},
		"email":            {"mismatch@caslink.test"},
		"password":         {"longenoughpw"},
		"confirm_password": {"different-password"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Register(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched registration confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := authService.GetUserByUsername(context.Background(), "mismatch-user"); err == nil {
		t.Fatal("mismatched registration confirmation created an account")
	}
}

// TestRegisterFormValidationError verifies the form (no-JS) path re-renders
// the registration page with a 422 status on a validation failure, instead
// of redirecting.
func TestRegisterFormValidationError(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	form := url.Values{"username": {"a"}, "email": {"frank@caslink.test"}, "password": {"longenoughpw"}, "confirm_password": {"longenoughpw"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", w.Code)
	}
}

// TestLoginPageRenders verifies the login page always renders.
func TestLoginPageRenders(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)
	h.SetPasskeysEnabled(true)
	h.cfg.Server.Auth.OIDC.Enabled = true
	h.cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", DisplayName: "Work login", Issuer: "https://idp.caslink.test", ClientID: "caslink"}}
	h.cfg.Server.Auth.LDAP.Enabled = true
	h.cfg.Server.Auth.LDAP.Providers = []config.LDAPProvider{{Name: "directory", Server: "ldap.example.test:636", BaseDN: "dc=example,dc=test"}}
	h.cfg.Server.Auth.SAML.Enabled = true
	h.cfg.Server.Auth.SAML.Providers = []config.SAMLProvider{{Name: "identity", Enabled: nil}}

	r := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	w := httptest.NewRecorder()
	h.LoginPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `href="/server/auth/oidc/work"`) || !strings.Contains(w.Body.String(), "Work login") {
		t.Fatal("configured OIDC provider was not rendered as a login option")
	}
	if !strings.Contains(w.Body.String(), `href="/server/auth/ldap"`) || !strings.Contains(w.Body.String(), `href="/server/auth/saml"`) || !strings.Contains(w.Body.String(), `Sign in with LDAP`) || !strings.Contains(w.Body.String(), `Sign in with SAML`) || !strings.Contains(w.Body.String(), `Sign in with Work login`) || !strings.Contains(w.Body.String(), `>or</p>`) {
		t.Fatal("enabled external auth providers were not rendered with shared localized login links")
	}
	if !strings.Contains(w.Body.String(), `data-passkey-login`) {
		t.Fatal("enabled passkey login option was not rendered")
	}
	h.cfg.Server.Auth.OIDC.Enabled = false
	h.cfg.Server.Auth.LDAP.Enabled = false
	h.cfg.Server.Auth.SAML.Enabled = false
	w = httptest.NewRecorder()
	h.LoginPage(w, r)
	if strings.Contains(w.Body.String(), `href="/server/auth/oidc/`) || strings.Contains(w.Body.String(), `href="/server/auth/ldap"`) || strings.Contains(w.Body.String(), `href="/server/auth/saml"`) || strings.Contains(w.Body.String(), `>or</p>`) {
		t.Fatal("disabled external auth providers remained on the shared login page")
	}
}

// TestLoginJSONInvalidCredentials verifies a wrong password is rejected
// with 401 via the canonical error envelope.
func TestLoginJSONInvalidCredentials(t *testing.T) {
	h, authService, _ := newAuthUserTestHandler(t)

	if _, err := authService.RegisterUser(context.Background(), "gina", "gina@caslink.test", "correct-horse-battery-staple"); err != nil {
		t.Fatalf("seed RegisterUser failed: %v", err)
	}

	body := `{"identifier":"gina","password":"wrong-password"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.OK {
		t.Error("expected ok=false in the canonical error envelope")
	}
}

// TestLoginJSONSuccessNo2FA verifies API login returns a 24-hour bearer token
// without setting a browser session cookie.
func TestLoginJSONSuccessNo2FA(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)

	if _, err := authService.RegisterUser(context.Background(), "hank", "hank@caslink.test", "correct-horse-battery-staple"); err != nil {
		t.Fatalf("seed RegisterUser failed: %v", err)
	}

	body := `{"identifier":"hank","password":"correct-horse-battery-staple"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var token string
	for _, c := range w.Result().Cookies() {
		t.Errorf("API login must not set cookies; got %q", c.Name)
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	token, _ = env.Data["token"].(string)
	if token == "" {
		t.Fatal("expected bearer token in data.token")
	}
	record, err := service.NewTokenService(st).ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("issued API token did not validate: %v", err)
	}
	if record.Name != "login" || record.OwnerType != "user" || record.ExpiresAt == nil || time.Until(*record.ExpiresAt) > 24*time.Hour || time.Until(*record.ExpiresAt) < 23*time.Hour {
		t.Errorf("unexpected login token record: %+v", record)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "user.login")
	if actorType != "user" || actorID == "" || actorIP != "" || !strings.Contains(details, "auth_method=password") {
		t.Errorf("user login audit record lacks required identity or auth method: %q %q %q %s", actorType, actorID, actorIP, details)
	}
}

func TestSharedLoginFailureAuditProtectsUserIdentifier(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	if _, err := authService.RegisterUser(context.Background(), "private-user", "private-user@caslink.test", "correct-horse-battery-staple"); err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(url.Values{
		"identifier": {"private-user@caslink.test"}, "password": {"wrong-password"},
	}.Encode()))
	r.RemoteAddr = "192.0.2.24:54321"
	r.Header.Set("User-Agent", "audit-test-agent")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login status = %d, want 401", w.Code)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "user.login_failed")
	if actorType != "anonymous" || actorID != "" || actorIP != "" {
		t.Errorf("failed user login identity = %q %q %q", actorType, actorID, actorIP)
	}
	if strings.Contains(details, "private-user") || strings.Contains(details, "@caslink.test") || !strings.Contains(details, "invalid_credentials") {
		t.Errorf("failed user login audit exposed identifier or omitted reason: %s", details)
	}
}

func TestBrowserLoginFromNewAddressCreatesSecurityNotification(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	ctx := context.Background()
	user, err := authService.RegisterUser(ctx, "newlogin", "newlogin@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authService.CreateUserSessionWithMetadata(ctx, user.ID, false, "198.51.100.7", "Browser A"); err != nil {
		t.Fatal(err)
	}
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	h.SetEmailService(service.NewEmailService(h.cfg))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
	r.RemoteAddr = "192.0.2.15:3456"
	r.Header.Set("User-Agent", "Browser A")
	w := httptest.NewRecorder()
	if err := h.createBrowserSession(w, r, "user", user.ID); err != nil {
		t.Fatalf("createBrowserSession: %v", err)
	}
	items, err := notifications.ListUserNotifications(ctx, user.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Type != "security" || !strings.Contains(strings.ToLower(items[0].Title), "login") {
		t.Fatalf("new-address login notifications = %+v", items)
	}
}

// TestLoginJSONRequires2FA verifies a correct-password login for a
// TOTP-enabled user returns a short-lived partial token and sets no cookies.
func TestLoginJSONRequires2FA(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)

	user, err := authService.RegisterUser(context.Background(), "ivan", "ivan@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("seed RegisterUser failed: %v", err)
	}

	// Enable 2FA directly via a real TOTPService bound to the same store the
	// handler's AuthService uses, so user.TOTPEnabled reflects reality on
	// the next AuthenticateUser call.
	totpService := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)
	secret, err := totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if _, err := totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	body := `{"identifier":"ivan","password":"correct-horse-battery-staple"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data["requires_2fa"] != true {
		t.Errorf("expected requires_2fa=true, got %v", env.Data["requires_2fa"])
	}

	if _, ok := env.Data["partial_token"].(string); !ok {
		t.Error("expected partial_token")
	}
	for _, c := range w.Result().Cookies() {
		t.Errorf("API login must not set cookies; got %q", c.Name)
	}
}

// TestLoginFormValidationError verifies the form (no-JS) path re-renders the
// login page with a 401 status on invalid credentials, instead of
// redirecting.
func TestLoginFormValidationError(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	form := url.Values{"identifier": {"nobody"}, "password": {"whatever12"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestSharedLoginAuthenticatesServerAdmin(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	if err := authService.CreatePrimaryAdmin(context.Background(), "steward", "correct-horse-battery-staple", "operator@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	form := url.Values{"identifier": {"steward"}, "password": {"correct-horse-battery-staple"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Location"); got != "/server/administration" {
		t.Errorf("Location = %q, want admin dashboard", got)
	}
	var session string
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "admin_session" {
			session = cookie.Value
			if cookie.Path != "/" {
				t.Errorf("admin session Path = %q, want /", cookie.Path)
			}
			if cookie.MaxAge != 30*24*60*60 {
				t.Errorf("admin session MaxAge = %d, want default 30 days", cookie.MaxAge)
			}
		}
	}
	if session == "" {
		t.Fatal("shared login did not issue admin_session cookie")
	}
	if _, err := authService.ValidateSession(context.Background(), session); err != nil {
		t.Errorf("issued administrator session is invalid: %v", err)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "admin.login")
	if actorType != "admin" || actorID == "" || actorIP != "" || !strings.Contains(details, "admin_username=steward") || !strings.Contains(details, "mfa_used=false") {
		t.Errorf("admin login audit record lacks required identity or MFA state: %q %q %q %s", actorType, actorID, actorIP, details)
	}
}

func TestSharedLoginAuthenticatesOperatorTokenAndTagsSession(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	if err := authService.CreatePrimaryAdmin(context.Background(), "steward", "correct-horse-battery-staple", "operator@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	token := "adm_0123456789abcdefghijklmnopqrstuv"
	hash := sha256.Sum256([]byte(token))
	h.SetOperatorTokenHashSource(func() []byte { return hash[:] })
	form := url.Values{"server_token": {token}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/administration" {
		t.Fatalf("operator-token login = %d %q: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	var session string
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "admin_session" {
			session = cookie.Value
		}
	}
	if session == "" {
		t.Fatal("operator-token login did not issue an admin session")
	}
	method, err := authService.AdminSessionAuthMethod(context.Background(), session)
	if err != nil || method != "server_token" {
		t.Fatalf("AdminSessionAuthMethod = %q, %v; want server_token", method, err)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "admin.login")
	if actorType != "admin" || actorID == "" || actorIP != "" || !strings.Contains(details, "auth_method=server_token") {
		t.Fatalf("operator-token login audit lacks provenance: %q %q %q %s", actorType, actorID, actorIP, details)
	}
}

func TestSharedLoginFailureAuditRecordsAdminAttemptedUsername(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	if err := authService.CreatePrimaryAdmin(context.Background(), "steward", "correct-horse-battery-staple", "operator@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(url.Values{
		"identifier": {"steward"}, "password": {"wrong-password"},
	}.Encode()))
	r.RemoteAddr = "192.0.2.25:54321"
	r.Header.Set("User-Agent", "audit-test-agent")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Login(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login status = %d, want 401", w.Code)
	}
	actorType, actorID, actorIP, details := readAuditEventForTest(t, st, "admin.login_failed")
	if actorType != "anonymous" || actorID != "" || actorIP != "" || !strings.Contains(details, "attempted_username=steward") || !strings.Contains(details, "reason=invalid_credentials") {
		t.Errorf("failed admin login audit record is incomplete: %q %q %q %s", actorType, actorID, actorIP, details)
	}
}

func TestSharedLogoutRevokesAdminSession(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)
	if err := authService.CreatePrimaryAdmin(context.Background(), "steward", "correct-horse-battery-staple", "operator@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin failed: %v", err)
	}
	admin, err := authService.AuthenticateAdmin(context.Background(), "steward", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("AuthenticateAdmin failed: %v", err)
	}
	session, err := authService.CreateSession(context.Background(), admin.ID, false)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	startedAt := time.Now().Add(-9 * time.Minute).Unix()
	if _, err := st.ServerDB.ExecContext(context.Background(), `UPDATE admin_sessions SET created_at=? WHERE id=?`, startedAt, session); err != nil {
		t.Fatalf("set admin session start time: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: "admin_session", Value: session, Path: "/"})
	w := httptest.NewRecorder()
	h.Logout(w, r)

	if _, err := authService.ValidateSession(context.Background(), session); err == nil {
		t.Fatal("shared logout left the administrator session valid")
	}
	cleared := false
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "admin_session" {
			cleared = cookie.MaxAge < 0 && cookie.Path == "/"
		}
	}
	if !cleared {
		t.Fatal("shared logout did not clear the root-path admin session cookie")
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "admin.logout")
	if actorType != "admin" || actorID == "" || !strings.Contains(details, "admin_username=steward") || !strings.Contains(details, "session_duration_seconds=") {
		t.Errorf("admin logout audit record lacks identity or session duration: %q %q %s", actorType, actorID, details)
	}
}

// TestLogoutWithCookieInvalidatesSession verifies Logout revokes the real
// session server-side (not just clearing the client cookie) — this is the
// regression test for the DeleteSession/RevokeSession table-mismatch bug
// fixed in auth_user.go.
func TestLogoutWithCookieInvalidatesSession(t *testing.T) {
	h, authService, st := newAuthUserTestHandler(t)

	user, err := authService.RegisterUser(context.Background(), "judy", "judy@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("seed RegisterUser failed: %v", err)
	}
	sessionID, err := authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}
	startedAt := time.Now().Add(-4 * time.Minute).Unix()
	if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE user_sessions SET created_at=? WHERE id=?`, startedAt, sessionID); err != nil {
		t.Fatalf("set user session start time: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	w := httptest.NewRecorder()
	h.Logout(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout response = %d headers=%v, want 303 and Clear-Site-Data", w.Code, w.Header())
	}

	for _, c := range w.Result().Cookies() {
		if c.Name == "user_session" && c.MaxAge >= 0 {
			t.Errorf("expected user_session cookie to be cleared (negative MaxAge), got %d", c.MaxAge)
		}
	}

	if _, err := authService.ValidateUserSession(context.Background(), sessionID); err == nil {
		t.Error("expected the session to be invalidated server-side after logout, but it still validates")
	}
	actorType, actorID, _, details := readAuditEventForTest(t, st, "user.logout")
	if actorType != "user" || actorID != strconv.FormatInt(user.ID, 10) || !strings.Contains(details, "session_duration_seconds=") {
		t.Errorf("user logout audit record lacks user ID or session duration: %q %q %s", actorType, actorID, details)
	}
}

// TestLogoutWithoutCookie verifies Logout is a no-op success (not an error)
// when no session cookie is present.
func TestLogoutWithoutCookie(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	w := httptest.NewRecorder()
	h.Logout(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout response = %d headers=%v, want 303 and Clear-Site-Data", w.Code, w.Header())
	}
}

func TestLogoutAlwaysClearsSiteDataAndRevokesSession(t *testing.T) {
	h, authService, _ := newAuthUserTestHandler(t)
	user, err := authService.RegisterUser(context.Background(), "site-data-disabled", "site-data-disabled@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	sessionID, err := authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	w := httptest.NewRecorder()
	h.Logout(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout response = %d headers=%v, want redirect with Clear-Site-Data", w.Code, w.Header())
	}
	if _, err := authService.ValidateUserSession(context.Background(), sessionID); err == nil {
		t.Fatal("session remained valid after logout")
	}
}

func TestLogoutRedirectsToRPInitiatedLogoutAfterRevokingLocalSession(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	if err := auth.CreatePrimaryAdmin(context.Background(), "rp-logout-admin", "correct-horse-battery-staple", "rp-logout@example.test"); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	if err := st.UsersDB.QueryRow(`SELECT id FROM admins WHERE username=?`, "rp-logout-admin").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateSessionWithMetadata(context.Background(), adminID, "192.0.2.30", "browser")
	if err != nil {
		t.Fatal(err)
	}
	redirected := false
	h.SetOIDCRPLogout(func(_ context.Context, _ *http.Request, accountType, cookie string) string {
		redirected = accountType == "admin" && cookie == sessionID
		return "https://idp.example.test/logout?state=opaque"
	})
	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: sessionID})
	w := httptest.NewRecorder()
	h.Logout(w, r)
	if !redirected || w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://idp.example.test/logout?state=opaque" || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout = %d location=%q callback=%t", w.Code, w.Header().Get("Location"), redirected)
	}
	if _, err := auth.ValidateSession(context.Background(), sessionID); err == nil {
		t.Fatal("RP-initiated logout left the local admin session active")
	}
}

// TestLogoutJSONAccept verifies Logout returns a JSON success body instead
// of redirecting when the client sends Accept: application/json.
func TestLogoutJSONAccept(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	h.Logout(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var env struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data["success"] != true {
		t.Errorf("expected success=true, got %v", env.Data["success"])
	}
}

// TestRegisterFormClosedWithoutInviteForbidden verifies that when public
// self-registration is closed (private mode), a form POST with no invite token
// is rejected with 403 and no account is created (PART 34).
func TestRegisterFormClosedWithoutInviteForbidden(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.Mode = "private"

	form := url.Values{"username": {"frank"}, "email": {"frank@caslink.test"}, "password": {"longenoughpw"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when registration is closed, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegisterRejectsEmailOutsideConfiguredDomain(t *testing.T) {
	h, auth, _ := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.AllowedEmailDomains = []string{"caslink.test"}

	form := url.Values{"username": {"domain-blocked"}, "email": {"person@example.test"}, "password": {"longenoughpw"}}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disallowed registration status = %d, want 422", w.Code)
	}
	if _, err := auth.GetUserByUsername(context.Background(), "domain-blocked"); err == nil {
		t.Fatal("disallowed email domain created an account")
	}
}

func TestRegistrationEmailDomainRules(t *testing.T) {
	tests := []struct {
		name    string
		email   string
		allowed []string
		blocked []string
		want    bool
	}{
		{name: "empty allow list permits any domain", email: "person@example.test", want: true},
		{name: "allowed domain matches without case sensitivity", email: "person@CASLINK.TEST", allowed: []string{"caslink.test"}, want: true},
		{name: "non-listed domain is rejected", email: "person@example.test", allowed: []string{"caslink.test"}, want: false},
		{name: "blocked domain overrides allow list", email: "person@caslink.test", allowed: []string{"caslink.test"}, blocked: []string{"@caslink.test"}, want: false},
		{name: "a subdomain is a different domain", email: "person@mail.caslink.test", allowed: []string{"caslink.test"}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := registrationEmailDomainAllowed(test.email, test.allowed, test.blocked); got != test.want {
				t.Fatalf("registrationEmailDomainAllowed(%q) = %v, want %v", test.email, got, test.want)
			}
		})
	}
}

// TestRegisterFormInviteCannotBypassPrivateMode verifies invite tokens are
// accepted only by the dedicated invite URL, never the public registration route.
func TestRegisterFormInviteCannotBypassPrivateMode(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.Mode = "private"

	inviteSvc := service.NewInviteService(st)
	plaintext, _, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration, Username: "grace",
	})
	if err != nil {
		t.Fatalf("CreateInvite failed: %v", err)
	}

	form := url.Values{
		"username": {"grace"},
		"email":    {"grace@caslink.test"},
		"password": {"longenoughpw"},
		"invite":   {plaintext},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Register(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for registration route in private mode, got %d: %s", w.Code, w.Body.String())
	}

	if _, verr := inviteSvc.ValidateInvite(context.Background(), plaintext, service.InviteKindUserRegistration); verr != nil {
		t.Fatalf("invite must remain valid for the dedicated acceptance route: %v", verr)
	}
}

// TestRegisterPageInviteDoesNotExposeRegistrationForm verifies private mode
// keeps the public registration route hidden even when an invite is supplied.
func TestRegisterPageInviteDoesNotExposeRegistrationForm(t *testing.T) {
	h, _, st := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.Mode = "private"

	inviteSvc := service.NewInviteService(st)
	plaintext, _, err := inviteSvc.CreateInvite(context.Background(), service.CreateInviteParams{
		Kind: service.InviteKindUserRegistration,
	})
	if err != nil {
		t.Fatalf("CreateInvite failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/server/auth/register?invite="+url.QueryEscape(plaintext), nil)
	w := httptest.NewRecorder()
	h.RegisterPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for private registration route, got %d", w.Code)
	}
}

// TestRegisterPageClosedWithoutInviteNotFound verifies private mode hides the
// public registration form when no valid invite is present.
func TestRegisterPageClosedWithoutInviteNotFound(t *testing.T) {
	h, _, _ := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Registration.Mode = "private"

	r := httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	w := httptest.NewRecorder()
	h.RegisterPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when registration is closed, got %d", w.Code)
	}
}

func TestAPIRefreshSessionRotatesCookieAndRejectsReplayAndBearer(t *testing.T) {
	h, auth, _ := newAuthUserTestHandler(t)
	user, err := auth.RegisterUser(context.Background(), "refresh-route", "refresh-route@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := auth.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: oldID})
	response := httptest.NewRecorder()
	h.APIRefreshSession(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"expires_at":`) {
		t.Fatalf("refresh status=%d body=%s", response.Code, response.Body.String())
	}
	var refreshedCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" {
			refreshedCookie = cookie
		}
	}
	if refreshedCookie == nil || refreshedCookie.Value == oldID || !refreshedCookie.HttpOnly || refreshedCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("refreshed cookie = %+v", refreshedCookie)
	}
	if _, err := auth.ValidateUserSession(context.Background(), oldID); err == nil {
		t.Fatal("old session ID remained valid after rotation")
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	replay.AddCookie(&http.Cookie{Name: "user_session", Value: oldID})
	replayResponse := httptest.NewRecorder()
	h.APIRefreshSession(replayResponse, replay)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("replay status=%d body=%s", replayResponse.Code, replayResponse.Body.String())
	}

	bearer := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	bearer.Header.Set("Authorization", "Bearer login-token")
	bearerResponse := httptest.NewRecorder()
	h.APIRefreshSession(bearerResponse, bearer)
	if bearerResponse.Code != http.StatusBadRequest {
		t.Fatalf("bearer refresh status=%d body=%s", bearerResponse.Code, bearerResponse.Body.String())
	}
}

func TestForcedPasswordChangeRotatesRestrictedSession(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	ctx := context.Background()
	user, err := auth.RegisterUser(ctx, "forced-change", "forced-change@caslink.test", "temporary-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	oldID, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	loginPage := httptest.NewRequest(http.MethodGet, "/server/auth/login?password_change_required=1", nil)
	loginPage.AddCookie(&http.Cookie{Name: "user_session", Value: oldID})
	loginPageResponse := httptest.NewRecorder()
	h.LoginPage(loginPageResponse, loginPage)
	if loginPageResponse.Code != http.StatusOK || !strings.Contains(loginPageResponse.Body.String(), `/server/auth/password/change-required`) || !strings.Contains(loginPageResponse.Body.String(), `name="new_password"`) {
		t.Fatalf("restricted login page status=%d body=%s", loginPageResponse.Code, loginPageResponse.Body.String())
	}
	form := url.Values{"new_password": {"replacement-password"}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: oldID})
	response := httptest.NewRecorder()
	h.ChangeRequiredPassword(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/dashboard" || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("change status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var rotated string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" {
			rotated = cookie.Value
		}
	}
	if rotated == "" || rotated == oldID {
		t.Fatalf("session cookie was not rotated: %q", rotated)
	}
	if _, err := auth.ValidateUserSession(ctx, oldID); err == nil {
		t.Fatal("old session remained valid")
	}
	if _, err := auth.ValidateUserSession(ctx, rotated); err != nil {
		t.Fatalf("rotated session invalid: %v", err)
	}
	if required, err := auth.PasswordChangeRequired(ctx, "user", user.ID); err != nil || required {
		t.Fatalf("password change required=%v err=%v, want false", required, err)
	}
	if err := auth.VerifyPassword(user.ID, "replacement-password"); err != nil {
		t.Fatalf("new password not active: %v", err)
	}
}

func TestForcedPasswordChangePageRequiresRestrictedSession(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	ctx := context.Background()
	user, err := auth.RegisterUser(ctx, "forced-page", "forced-page@caslink.test", "temporary-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	request.AddCookie(&http.Cookie{Name: auth.SessionCookieName("user"), Value: sessionID})
	response := httptest.NewRecorder()
	h.ChangeRequiredPasswordPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="new_password"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
		t.Fatalf("restricted page status=%d body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required?lang=fr", nil)
	response = httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ChangeRequiredPasswordPage)).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.forbidden")) {
		t.Fatalf("anonymous page status=%d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestTemporaryPasswordAPILoginReturnsRestrictedBearerToken(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	ctx := context.Background()
	user, err := auth.RegisterUser(ctx, "temporary-api", "temporary-api@caslink.test", "temporary-password")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"temporary-api","password":"temporary-password"}`))
	login.Header.Set("Content-Type", "application/json")
	loginResponse := httptest.NewRecorder()
	h.Login(loginResponse, login)
	compactLogin := compactJSONForTest(t, loginResponse.Body.String())
	if loginResponse.Code != http.StatusOK || !strings.Contains(compactLogin, `"must_change_password":true`) || !strings.Contains(compactLogin, `"token"`) {
		t.Fatalf("login status=%d body=%s", loginResponse.Code, loginResponse.Body.String())
	}
	var loginBody struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(loginResponse.Body.Bytes(), &loginBody); err != nil || loginBody.Data.Token == "" {
		t.Fatalf("forced-change API login did not return a restricted token: %v", err)
	}
	if len(loginResponse.Result().Cookies()) != 0 {
		t.Fatalf("forced-change API login returned browser cookies: %v", loginResponse.Result().Cookies())
	}
	change := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"replacement-password"}`))
	change.Header.Set("Content-Type", "application/json")
	changeResponse := httptest.NewRecorder()
	record, err := h.tokenService.ValidateToken(ctx, loginBody.Data.Token)
	if err != nil {
		t.Fatalf("ValidateToken before change: %v", err)
	}
	invalidChange := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"short"}`))
	invalidChange.Header.Set("Content-Type", "application/json")
	invalidChange = withBearer(invalidChange, record)
	invalidResponse := httptest.NewRecorder()
	h.ChangeRequiredPassword(invalidResponse, invalidChange)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid password status=%d body=%s, want 422", invalidResponse.Code, invalidResponse.Body.String())
	}
	change = withBearer(change, record)
	h.ChangeRequiredPassword(changeResponse, change)
	if changeResponse.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, changeResponse.Body.String()), `"changed":true`) {
		t.Fatalf("change status=%d body=%s", changeResponse.Code, changeResponse.Body.String())
	}
	if err := auth.VerifyPassword(user.ID, "replacement-password"); err != nil {
		t.Fatalf("new password not active: %v", err)
	}
	if required, err := auth.PasswordChangeRequired(ctx, "user", user.ID); err != nil || required {
		t.Fatalf("password restriction after API change=%v err=%v, want false", required, err)
	}
	if _, err := h.tokenService.ValidateToken(ctx, loginBody.Data.Token); err != nil {
		t.Fatalf("same bearer token invalid after password change: %v", err)
	}
	unrestrictedChange := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"another-replacement"}`))
	unrestrictedChange.Header.Set("Content-Type", "application/json")
	unrestrictedChange = withBearer(unrestrictedChange, record)
	unrestrictedResponse := httptest.NewRecorder()
	h.ChangeRequiredPassword(unrestrictedResponse, unrestrictedChange)
	if unrestrictedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unrestricted bearer change status=%d body=%s, want 401", unrestrictedResponse.Code, unrestrictedResponse.Body.String())
	}
}
