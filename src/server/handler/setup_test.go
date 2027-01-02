package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/service"
)

// newSetupTestHandler builds a SetupHandler backed by a real, in-memory
// SQLite AuthService, mirroring auth_user_test.go's convention.
func newSetupTestHandler(t *testing.T) (*SetupHandler, *service.AuthService) {
	t.Helper()

	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	cfg := config.DefaultConfig()
	h := NewSetupHandler(authService, cfg, "1.2.3")
	h.SetConfigDir(t.TempDir())
	return h, authService
}

func setupFormToken(t *testing.T, h *SetupHandler) string {
	t.Helper()
	token, err := config.EnsureSetupToken(h.configDir, true)
	if err != nil {
		t.Fatalf("create setup token: %v", err)
	}
	return token
}

// ---- itoa ----

func TestItoa(t *testing.T) {
	cases := []struct {
		in   int
		want string
	}{
		{0, "0"},
		{1, "1"},
		{8, "8"},
		{12, "12"},
		{999, "999"},
	}
	for _, tc := range cases {
		if got := itoa(tc.in); got != tc.want {
			t.Errorf("itoa(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestItoaNegative documents a bug: itoa's loop condition is `n > 0`, so a
// negative input never enters the loop and the function returns "" instead
// of e.g. "-5". Not app-breaking today (the only caller, MinLength, is
// always clamped to >=8 before reaching itoa), but flagged here as a latent
// bug per the reporting convention.
func TestItoaNegative(t *testing.T) {
	if got := itoa(-5); got != "" {
		t.Errorf("itoa(-5) = %q, want the documented (buggy) empty-string result %q", got, "")
	}
}

// ---- csrfTokenFromRequest ----

func TestCsrfTokenFromRequestNoCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/setup", nil)
	if got := csrfTokenFromRequest(r); got != "" {
		t.Errorf("expected empty string with no cookie, got %q", got)
	}
}

func TestCsrfTokenFromRequestWithCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/setup", nil)
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "abc123"})
	if got := csrfTokenFromRequest(r); got != "abc123" {
		t.Errorf("expected %q, got %q", "abc123", got)
	}
}

// ---- validatePassword ----

func TestValidatePasswordDefaultPolicy(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	if msg := h.validatePassword("short"); msg == "" {
		t.Error("expected an error for a password shorter than the default minimum of 8")
	}
	if msg := h.validatePassword("longenough"); msg != "" {
		t.Errorf("expected no error for a sufficiently long password under the default policy, got %q", msg)
	}
}

func TestValidatePasswordCustomMinLength(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.MinLength = 12

	if msg := h.validatePassword("elevenchars!"); msg != "" {
		t.Errorf("12-character password rejected under a 12-character policy: %q", msg)
	}
	if msg := h.validatePassword("short12char"); msg == "" {
		t.Error("expected a min-length error for an 11-char password under a 12-char policy")
	}
}

func TestValidatePasswordZeroOrNegativeMinLengthDefaultsToEight(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.MinLength = 0

	if msg := h.validatePassword("1234567"); msg == "" {
		t.Error("expected the zero MinLength to fall back to the default of 8 and reject a 7-char password")
	}
	if msg := h.validatePassword("12345678"); msg != "" {
		t.Errorf("expected an 8-char password to satisfy the default-8 fallback, got %q", msg)
	}
}

func TestValidatePasswordRequireUppercase(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.RequireUppercase = true

	if msg := h.validatePassword("alllowercase"); msg == "" {
		t.Error("expected an error when no uppercase letter is present")
	}
	if msg := h.validatePassword("hasOneUpper"); msg != "" {
		t.Errorf("expected success with an uppercase letter present, got %q", msg)
	}
}

func TestValidatePasswordRequireLowercase(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.RequireLowercase = true

	if msg := h.validatePassword("ALLUPPERCASE"); msg == "" {
		t.Error("expected an error when no lowercase letter is present")
	}
	if msg := h.validatePassword("HASoneLower"); msg != "" {
		t.Errorf("expected success with a lowercase letter present, got %q", msg)
	}
}

func TestValidatePasswordRequireNumber(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.RequireNumber = true

	if msg := h.validatePassword("nodigitshere"); msg == "" {
		t.Error("expected an error when no digit is present")
	}
	if msg := h.validatePassword("hasdigit1here"); msg != "" {
		t.Errorf("expected success with a digit present, got %q", msg)
	}
}

func TestValidatePasswordRequireSpecial(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	h.cfg.Server.Security.Password.RequireSpecial = true

	if msg := h.validatePassword("nospecialchars"); msg == "" {
		t.Error("expected an error when no special character is present")
	}
	if msg := h.validatePassword("has-special!"); msg != "" {
		t.Errorf("expected success with a special character present, got %q", msg)
	}
}

func TestValidatePasswordAllPoliciesCombined(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	p := &h.cfg.Server.Security.Password
	p.MinLength = 10
	p.RequireUppercase = true
	p.RequireLowercase = true
	p.RequireNumber = true
	p.RequireSpecial = true

	if msg := h.validatePassword("short"); msg == "" {
		t.Error("expected a length error for a too-short password")
	}
	if msg := h.validatePassword("alllowercase1!"); msg == "" {
		t.Error("expected an uppercase-required error")
	}
	if msg := h.validatePassword("ALLUPPERCASE1!"); msg == "" {
		t.Error("expected a lowercase-required error")
	}
	if msg := h.validatePassword("NoDigitsHere!"); msg == "" {
		t.Error("expected a number-required error")
	}
	if msg := h.validatePassword("NoSpecial123"); msg == "" {
		t.Error("expected a special-character-required error")
	}
	if msg := h.validatePassword("Valid1234!"); msg != "" {
		t.Errorf("expected a password satisfying every policy component to pass, got %q", msg)
	}
}

// ---- passwordHint ----

func TestPasswordHintDefaultPolicy(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	hint := h.passwordHint()
	if !strings.Contains(hint, "At least 8 characters") {
		t.Errorf("expected hint to mention the 8-character minimum, got %q", hint)
	}
	if strings.Contains(hint, "uppercase") || strings.Contains(hint, "special") {
		t.Errorf("expected no extra requirements mentioned under the default policy, got %q", hint)
	}
}

func TestPasswordHintAllPolicies(t *testing.T) {
	h, _ := newSetupTestHandler(t)
	p := &h.cfg.Server.Security.Password
	p.MinLength = 12
	p.RequireUppercase = true
	p.RequireLowercase = true
	p.RequireNumber = true
	p.RequireSpecial = true

	hint := h.passwordHint()
	for _, want := range []string{"At least 12 characters", "one uppercase letter", "one lowercase letter", "one number", "one special character"} {
		if !strings.Contains(hint, want) {
			t.Errorf("expected hint %q to contain %q", hint, want)
		}
	}
}

// ---- SetupPage / renderSetupForm ----

func TestSetupPageRenders(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/setup", nil)
	w := httptest.NewRecorder()
	h.SetupPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	adminPath := h.cfg.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	for _, want := range []string{"data-setup-wizard", `data-api-base="` + h.cfg.Server.APIBasePath() + `/server/` + adminPath + `/setup"`, `data-setup-step="6"`, `src="/static/js/app.js`, `aria-labelledby="setup-nojs-title"`, `<h2 id="setup-nojs-title">`} {
		if !strings.Contains(body, want) {
			t.Errorf("setup wizard page is missing %q", want)
		}
	}
	for _, want := range []string{`name="https_enabled"`, `name="letsencrypt_enabled"`, `name="letsencrypt_email"`, `name="letsencrypt_challenge"`, `name="letsencrypt_staging"`} {
		if !strings.Contains(body, want) {
			t.Errorf("setup wizard TLS review is missing %q", want)
		}
	}
	for _, forbidden := range []string{`name="multi_user"`, `name="certificate_source"`, `name="certificate_path"`, `name="private_key_path"`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("setup wizard exposes unsupported service control %q", forbidden)
		}
	}
}

func TestSetupWizardUsesOnlyDeclaredAPITargetSuffixes(t *testing.T) {
	script, err := os.ReadFile("../tmpl/static/js/app.js")
	if err != nil {
		t.Fatalf("read browser script: %v", err)
	}
	for _, suffix := range []string{"'/verify'", "'/account'", "'/token'", "'/config'", "'/security'", "'/services'", "'/complete'"} {
		if !strings.Contains(string(script), suffix) {
			t.Errorf("setup wizard does not target API suffix %s", suffix)
		}
	}
}

func TestGenerateSetupPasswordMeetsDefaultPolicy(t *testing.T) {
	password, err := generateSetupPassword(0)
	if err != nil {
		t.Fatalf("generate setup password: %v", err)
	}
	if len(password) < 32 {
		t.Fatalf("generated password length = %d, want at least 32", len(password))
	}
	for label, chars := range map[string]string{
		"uppercase": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"lowercase": "abcdefghijklmnopqrstuvwxyz",
		"digit":     "0123456789",
		"symbol":    "!@#$%^&*()-_=+[]{}:,.?",
	} {
		if !strings.ContainsAny(password, chars) {
			t.Errorf("generated password %q has no %s character", password, label)
		}
	}
	longPassword, err := generateSetupPassword(48)
	if err != nil {
		t.Fatalf("generate password for configured minimum: %v", err)
	}
	if len(longPassword) < 48 {
		t.Errorf("generated password length = %d, want at least configured minimum 48", len(longPassword))
	}
}

func TestSetupNoJSCompletesOrderedWizard(t *testing.T) {
	api, _, _, cfg, configDir := newSetupAPITestHandler(t)
	setup, _ := newSetupTestHandler(t)
	setup.cfg = cfg
	setup.configDir = configDir
	setup.SetSetupAPI(api)

	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}
	post := func(form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		if cookie != nil && form.Get("setup_token") == "" {
			form.Set("setup_token", cookie.Value)
		}
		r := httptest.NewRequest(http.MethodPost, "/server/admin/setup?nojs=1", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		setup.Setup(w, r)
		return w
	}

	verified := post(url.Values{"step": {"verify"}, "setup_token": {setupToken}}, nil)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `id="setup-nojs-account-title"`) {
		t.Fatalf("verify status = %d, want account page: %s", verified.Code, verified.Body.String())
	}
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == "setup_session" {
			t.Fatalf("setup verification issued a forbidden session cookie: %+v", cookie)
		}
	}
	session := &http.Cookie{Value: setupToken}
	pageBody := verified.Body.String()
	passwordPattern := regexp.MustCompile(`id="setup-nojs-password"[^>]*value="([^"]+)"`)
	confirmPattern := regexp.MustCompile(`id="setup-nojs-confirm"[^>]*value="([^"]+)"`)
	generatedPassword := passwordPattern.FindStringSubmatch(pageBody)
	confirmedPassword := confirmPattern.FindStringSubmatch(pageBody)
	if verified.Code != http.StatusOK || strings.Contains(pageBody, "<script") || len(generatedPassword) != 2 || len(confirmedPassword) != 2 || generatedPassword[1] == "" || generatedPassword[1] != confirmedPassword[1] {
		start := strings.Index(pageBody, `id="setup-nojs-account-title"`)
		if start < 0 {
			start = 0
		}
		end := min(len(pageBody), start+1200)
		t.Fatalf("no-JS account page must show matching generated password fields without scripts: status=%d password=%q confirmation=%q account_html=%q", verified.Code, generatedPassword, confirmedPassword, pageBody[start:end])
	}

	account := post(url.Values{"step": {"account"}, "username": {"steward"}, "email": {"steward@example.test"}, "password": {"strong-password-123"}, "confirm_password": {"strong-password-123"}}, session)
	if account.Code != http.StatusOK || !strings.Contains(account.Body.String(), `id="setup-nojs-token-title"`) {
		t.Fatalf("account step did not render the one-time token step: status=%d body=%s", account.Code, account.Body.String())
	}
	if !strings.Contains(account.Body.String(), "nojs_base") && strings.Contains(account.Body.String(), "<script") {
		t.Fatal("no-JS setup page rendered a script element")
	}
	backupMismatch := post(url.Values{"step": {"security"}, "two_factor": {"false"}, "backup_password": {"first-password"}, "confirm_password": {"different-password"}}, session)
	if backupMismatch.Code != http.StatusUnprocessableEntity || !strings.Contains(backupMismatch.Body.String(), "Passwords do not match") {
		t.Fatalf("backup password mismatch was not rejected: status=%d body=%s", backupMismatch.Code, backupMismatch.Body.String())
	}

	tokenPage := post(url.Values{"step": {"token"}}, session)
	if tokenPage.Code != http.StatusOK || !strings.Contains(tokenPage.Body.String(), `class="api-token"`) {
		t.Fatalf("token step did not disclose generated token once: status=%d body=%s", tokenPage.Code, tokenPage.Body.String())
	}
	setup.setupAPI.mu.Lock()
	firstToken := setup.setupAPI.state.token
	setup.setupAPI.mu.Unlock()
	tokenRejected := post(url.Values{"step": {"config"}}, session)
	if tokenRejected.Code != http.StatusOK || !strings.Contains(tokenRejected.Body.String(), `name="token_ack"`) || !strings.Contains(tokenRejected.Body.String(), `class="api-token"`) {
		t.Fatalf("missing token acknowledgment must disclose a replacement token with an acknowledgment form: status=%d body=%s", tokenRejected.Code, tokenRejected.Body.String())
	}
	setup.setupAPI.mu.Lock()
	replacementToken := setup.setupAPI.state.token
	setup.setupAPI.mu.Unlock()
	if replacementToken == "" || replacementToken == firstToken || strings.Contains(tokenRejected.Body.String(), firstToken) {
		t.Fatal("missing token acknowledgment reused or redisclosed the previous token")
	}
	acknowledged := post(url.Values{"step": {"config"}, "token_ack": {"1"}}, session)
	if acknowledged.Code != http.StatusOK || !strings.Contains(acknowledged.Body.String(), `id="setup-nojs-security-title"`) {
		t.Fatalf("token acknowledgment did not save config and render the next step: status=%d body=%s", acknowledged.Code, acknowledged.Body.String())
	}
	for _, step := range []struct {
		name string
		form url.Values
		want int
	}{
		{"config", url.Values{"step": {"config"}, "token_ack": {"1"}, "app_name": {"Caslink Test"}, "public_origin": {"https://caslink.example.com"}, "mode": {"development"}}, http.StatusOK},
		{"security", url.Values{"step": {"security"}, "two_factor": {"false"}}, http.StatusOK},
		{"services", url.Values{"step": {"services"}}, http.StatusOK},
		{"complete", url.Values{"step": {"complete"}}, http.StatusSeeOther},
	} {
		w := post(step.form, session)
		if w.Code != step.want {
			t.Fatalf("%s step status = %d, want %d: %s", step.name, w.Code, step.want, w.Body.String())
		}
		if step.name == "complete" && w.Header().Get("Location") != "/server/auth/login" {
			t.Fatalf("setup completion location = %q, want /server/auth/login", w.Header().Get("Location"))
		}
	}
	if _, err := os.Stat(filepath.Join(configDir, "setup_token.txt")); !os.IsNotExist(err) {
		t.Fatalf("setup token remains after completion, stat err=%v", err)
	}
}

func TestSetupNoJSRestoreVerificationRedirectsToLogin(t *testing.T) {
	api, auth, _, cfg, configDir := newSetupAPITestHandler(t)
	if err := auth.CreatePrimaryAdmin(t.Context(), "steward", "Strong-password-123!", "steward@example.test"); err != nil {
		t.Fatal(err)
	}
	appLogger, err := logger.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	api.store.SetAuditLogger(appLogger)
	setupToken, err := config.CreateSetupRecoveryToken(configDir)
	if err != nil {
		t.Fatal(err)
	}
	setup := NewSetupHandler(auth, cfg, "1.2.3")
	setup.SetConfigDir(configDir)
	setup.SetSetupAPI(api)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/setup?nojs=1", strings.NewReader(url.Values{
		"step":        {"verify"},
		"setup_token": {setupToken},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	setup.Setup(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("restore verification response = %d Location %q, want redirect to login: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, pending, err := config.ReadSetupRecoveryMarker(configDir); err != nil || pending {
		t.Fatalf("restore recovery marker pending=%t err=%v, want removed", pending, err)
	}
}

func TestSetupNoJSTOTPRequiresVerifiedCodeAndRecoveryAcknowledgement(t *testing.T) {
	adminHandler, auth, st := newAdminTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "admin"
	configDir := securityFeatureTempDir(t)
	tokens := service.NewTokenService(st)
	api := NewSetupAPIHandler(auth, tokens, cfg, configDir)
	api.SetAdminHandler(adminHandler)
	totpService := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)
	adminHandler.SetAdminTOTPServices(totpService, nil)
	setup := NewSetupHandler(auth, cfg, "1.2.3")
	setup.SetConfigDir(configDir)
	setup.SetSetupAPI(api)
	setupToken, err := config.EnsureSetupToken(configDir, true)
	if err != nil {
		t.Fatal(err)
	}

	post := func(form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		if cookie != nil && form.Get("setup_token") == "" {
			form.Set("setup_token", cookie.Value)
		}
		r := httptest.NewRequest(http.MethodPost, "/server/admin/setup?nojs=1", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		setup.Setup(w, r)
		return w
	}
	verified := post(url.Values{"step": {"verify"}, "setup_token": {setupToken}}, nil)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify = %d: %s", verified.Code, verified.Body.String())
	}
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == "setup_session" {
			t.Fatalf("setup verification issued a forbidden session cookie: %+v", cookie)
		}
	}
	session := &http.Cookie{Value: setupToken}
	if w := post(url.Values{"step": {"account"}, "username": {"steward"}, "email": {"steward@example.test"}, "password": {"Strong-password-123!"}, "confirm_password": {"Strong-password-123!"}}, session); w.Code != http.StatusOK {
		t.Fatalf("account = %d: %s", w.Code, w.Body.String())
	}
	if w := post(url.Values{"step": {"token"}}, session); w.Code != http.StatusOK {
		t.Fatalf("token = %d: %s", w.Code, w.Body.String())
	}
	if w := post(url.Values{"step": {"config"}, "token_ack": {"1"}}, session); w.Code != http.StatusOK {
		t.Fatalf("token acknowledgment = %d: %s", w.Code, w.Body.String())
	}
	if w := post(url.Values{"step": {"config"}, "token_ack": {"1"}, "app_name": {"Caslink"}, "public_origin": {"https://caslink.example.com"}, "mode": {"development"}}, session); w.Code != http.StatusOK {
		t.Fatalf("config = %d: %s", w.Code, w.Body.String())
	}
	security := post(url.Values{"step": {"security"}, "two_factor": {"true"}}, session)
	if security.Code != http.StatusOK || !strings.Contains(security.Body.String(), `name="setup_token"`) {
		t.Fatalf("security step did not render TOTP setup action: status=%d body=%s", security.Code, security.Body.String())
	}
	if start := post(url.Values{"step": {"security"}, "stage": {"start_totp"}}, session); start.Code != http.StatusOK || !strings.Contains(start.Body.String(), `id="setup-nojs-totp-code"`) {
		t.Fatalf("TOTP setup did not render code verification: status=%d body=%s", start.Code, start.Body.String())
	}
	api.mu.Lock()
	state := api.state
	api.mu.Unlock()
	if state == nil {
		t.Fatal("verified setup session was lost")
	}
	secret, err := totpService.GetPendingTOTPFor("admin", state.adminID)
	if err != nil {
		t.Fatalf("read pending TOTP secret: %v", err)
	}
	code, err := setupTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate verification code: %v", err)
	}
	recovery := post(url.Values{"step": {"security"}, "stage": {"verify_totp"}, "code": {code}}, session)
	if recovery.Code != http.StatusOK || !strings.Contains(recovery.Body.String(), `/setup/totp/recovery-keys/ack`) || len(state.totpRecoveryKeys) == 0 {
		t.Fatalf("TOTP verification did not show recovery keys: status=%d body=%s", recovery.Code, recovery.Body.String())
	}
	unacknowledged := post(url.Values{"step": {"security"}, "stage": {"confirm_recovery"}}, session)
	if unacknowledged.Code != http.StatusOK || !strings.Contains(unacknowledged.Body.String(), "recovery") {
		t.Fatalf("missing recovery-key acknowledgment did not keep the recovery step: status=%d body=%s", unacknowledged.Code, unacknowledged.Body.String())
	}
	if state.totpAcknowledgementID == "" {
		t.Fatal("TOTP verification did not create an acknowledgement ID")
	}
	confirmed := post(url.Values{"step": {"security"}, "stage": {"confirm_recovery"}, "recovery_keys_saved": {"true"}, "acknowledgement_id": {state.totpAcknowledgementID}}, session)
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), `id="setup-nojs-services-title"`) {
		t.Fatalf("recovery confirmation = %d: %s", confirmed.Code, confirmed.Body.String())
	}
	if w := post(url.Values{"step": {"services"}}, session); w.Code != http.StatusOK {
		t.Fatalf("services = %d: %s", w.Code, w.Body.String())
	}
	if w := post(url.Values{"step": {"complete"}}, session); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("complete = %d location=%q: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	admin, err := auth.GetAdminByID(t.Context(), state.adminID)
	if err != nil || !admin.TOTPEnabled {
		t.Fatalf("primary admin TOTP state = %#v, err=%v; want enabled", admin, err)
	}
}

func setupTOTPCode(secret string, timestamp time.Time) (string, error) {
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(timestamp.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	code := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000), nil
}

// ---- Setup (POST) ----

func TestSetupInvalidFormData(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	// An invalid %-escape in the query string makes r.ParseForm() itself
	// return an error, exercising the "Invalid form data" branch.
	r := httptest.NewRequest(http.MethodPost, "/setup?a=%zz", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (form re-rendered with error), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid form data") {
		t.Error("expected the 'Invalid form data' error to be shown")
	}
}

func TestSetupMissingFields(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	form := url.Values{"username": {"steward"}, "setup_token": {setupFormToken(t, h)}}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if !strings.Contains(w.Body.String(), "All fields are required") {
		t.Error("expected the 'All fields are required' error")
	}
}

func TestSetupUsernameTooShort(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	form := url.Values{
		"username":         {"ab"},
		"email":            {"admin@caslink.test"},
		"password":         {"longenoughpw"},
		"confirm_password": {"longenoughpw"},
		"setup_token":      {setupFormToken(t, h)},
	}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if !strings.Contains(w.Body.String(), "Username must be at least 3 characters") {
		t.Error("expected the username-too-short error")
	}
}

func TestSetupPasswordFailsPolicy(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	form := url.Values{
		"username":         {"steward"},
		"email":            {"admin@caslink.test"},
		"password":         {"short"},
		"confirm_password": {"short"},
		"setup_token":      {setupFormToken(t, h)},
	}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if !strings.Contains(w.Body.String(), "Password must be at least 8 characters") {
		t.Error("expected the password policy error to be surfaced")
	}
}

func TestSetupPasswordMismatch(t *testing.T) {
	h, _ := newSetupTestHandler(t)

	form := url.Values{
		"username":         {"steward"},
		"email":            {"admin@caslink.test"},
		"password":         {"longenoughpw"},
		"confirm_password": {"different-password"},
		"setup_token":      {setupFormToken(t, h)},
	}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if !strings.Contains(w.Body.String(), "Passwords do not match") {
		t.Error("expected the password-mismatch error")
	}
}

func TestSetupSuccessCreatesAdminAndRedirectsToLogin(t *testing.T) {
	h, authService := newSetupTestHandler(t)

	form := url.Values{
		"username":         {"steward"},
		"email":            {"admin@caslink.test"},
		"password":         {"longenoughpw"},
		"confirm_password": {"longenoughpw"},
		"setup_token":      {setupFormToken(t, h)},
	}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if got := w.Header().Get("Location"); got != "/server/auth/login" {
		t.Errorf("expected redirect to admin login, got %q", got)
	}

	// Verify a real admin account was created and can authenticate.
	admin, err := authService.AuthenticateAdmin(context.Background(), "steward", "longenoughpw")
	if err != nil {
		t.Fatalf("expected the created admin to authenticate, got error: %v", err)
	}
	if admin.Username != "steward" {
		t.Errorf("expected username %q, got %q", "steward", admin.Username)
	}
}

func TestSetupDuplicateUsernameFails(t *testing.T) {
	h, authService := newSetupTestHandler(t)

	if err := authService.CreatePrimaryAdmin(context.Background(), "steward", "longenoughpw", "admin@caslink.test"); err != nil {
		t.Fatalf("seed CreatePrimaryAdmin failed: %v", err)
	}

	form := url.Values{
		"username":         {"steward"},
		"email":            {"admin2@caslink.test"},
		"password":         {"longenoughpw"},
		"confirm_password": {"longenoughpw"},
		"setup_token":      {setupFormToken(t, h)},
	}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Setup(w, r)

	if !strings.Contains(w.Body.String(), "Failed to create admin account") {
		t.Error("expected a duplicate-admin failure to be surfaced")
	}
}
