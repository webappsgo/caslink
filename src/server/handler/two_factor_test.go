package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// computeTOTPCode reimplements RFC 6238/4226 independently of
// TOTPService.generateTOTPCode so tests exercise real crypto against an
// independently derived expected value, not a copy of the production
// algorithm.
func computeTOTPCode(t *testing.T, secretB32 string, timeStep int64) string {
	t.Helper()
	secretBytes, err := base32.StdEncoding.DecodeString(strings.ToUpper(secretB32))
	if err != nil {
		t.Fatalf("failed to decode secret: %v", err)
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(timeStep))
	h := hmac.New(sha1.New, secretBytes)
	h.Write(buf)
	hash := h.Sum(nil)
	offset := hash[len(hash)-1] & 0x0F
	truncated := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF
	return fmt.Sprintf("%06d", truncated%1000000)
}

// twoFactorTestFixture bundles everything needed to drive TwoFactorHandler
// against a real store/service stack, with 2FA already enabled for the user.
type twoFactorTestFixture struct {
	handler       *TwoFactorHandler
	authService   *service.AuthService
	totpService   *service.TOTPService
	tokenService  *service.TokenService
	user          *service.User
	secret        string
	recoveryKeys  []string
	notifications *service.NotificationService
	store         *store.Store
}

func newTwoFactorTestFixture(t *testing.T) *twoFactorTestFixture {
	t.Helper()

	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	// Use a fixed test-only key so the fixture exercises encrypted TOTP storage.
	totpService := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)

	user, err := authService.RegisterUser(context.Background(), "bob", "bob@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	secret, err := totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	recoveryKeys, err := totpService.EnableTOTP(user.ID, secret)
	if err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	tokenService := service.NewTokenService(st)
	notifications := service.NewNotificationService(st)
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}
	twoFactorHandler := NewTwoFactorHandler(authService, totpService, tokenService, renderer, config.DefaultConfig())
	twoFactorHandler.SetNotificationService(notifications)
	cfg := config.DefaultConfig()
	twoFactorHandler.SetAdminHandler(&AdminHandler{authService: authService, auditService: service.NewAuditService(st), adminPath: cfg.Server.AdminPath, cfg: cfg})
	return &twoFactorTestFixture{
		handler:       twoFactorHandler,
		authService:   authService,
		totpService:   totpService,
		tokenService:  tokenService,
		user:          user,
		secret:        secret,
		recoveryKeys:  recoveryKeys,
		notifications: notifications,
		store:         st,
	}
}

// pendingSession creates a hashed five-minute partial-session continuation.
func (f *twoFactorTestFixture) pendingSession(t *testing.T) string {
	t.Helper()
	token, err := f.authService.IssuePartialSession(context.Background(), "user", f.user.ID)
	if err != nil {
		t.Fatalf("IssuePartialSession failed: %v", err)
	}
	return token
}

func withPendingCookie(r *http.Request, value string) *http.Request {
	r.AddCookie(&http.Cookie{Name: "partial_session", Value: value})
	return r
}

func twoFactorForm(values map[string]string) string {
	form := url.Values{}
	for key, value := range values {
		form.Set(key, value)
	}
	return form.Encode()
}

// TestVerifyPageNoPendingSession verifies the verify page requires a pending
// session cookie.
func TestVerifyPageNoPendingSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	w := httptest.NewRecorder()
	f.handler.VerifyPage(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestVerifyPageWithPendingSession verifies the 2FA page renders once a
// pending session cookie is present.
func TestVerifyPageWithPendingSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	partial := f.pendingSession(t)
	r := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	r = withPendingCookie(r, partial)
	w := httptest.NewRecorder()
	f.handler.VerifyPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Two-Factor") {
		t.Errorf("expected verify form in body, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `name="partial_token" value="`+partial+`"`) || !strings.Contains(w.Body.String(), `action="/server/auth/recovery/use"`) {
		t.Errorf("2FA page omitted the hidden partial token or recovery form: %s", w.Body.String())
	}
}

// TestVerifyMethodNotAllowed verifies GET is rejected on the verify submit
// endpoint.
func TestVerifyMethodNotAllowed(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

// TestVerifyInvalidCodeFormat verifies a non-6-digit code is rejected with
// 400 before any session/secret lookup occurs.
func TestVerifyInvalidCodeFormat(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	form := strings.NewReader(twoFactorForm(map[string]string{"code": "12", "partial_token": "pending-token"}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestVerifyAPIInvalidCodeUsesLocalizedError(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/2fa?lang=fr", strings.NewReader(`{"code":"12"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(f.handler.Verify)).ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("localized API error status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestVerifyNoPendingSession verifies a well-formed code is still rejected
// with 401 when the submitted partial token is missing.
func TestVerifyNoPendingSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	form := strings.NewReader(twoFactorForm(map[string]string{"code": "123456"}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestVerifyInvalidPendingSession verifies a garbage/unknown pending session
// cookie is rejected with 401.
func TestVerifyInvalidPendingSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	form := strings.NewReader(twoFactorForm(map[string]string{"code": "123456", "partial_token": "not-a-real-session"}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestVerifyWrongCode verifies a syntactically valid but wrong 6-digit code
// is rejected with 401 against a real TOTP secret.
func TestVerifyWrongCode(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	partial := f.pendingSession(t)
	form := strings.NewReader(twoFactorForm(map[string]string{"code": "000000", "partial_token": partial}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	// A random 6-digit guess against a real secret should not collide.
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong code, got %d: %s", w.Code, w.Body.String())
	}
	actorType, actorID, _, details := readAuditEventForTest(t, f.store, "user.login_failed")
	if actorType != "anonymous" || actorID != "" || strings.Contains(details, "bob") || !strings.Contains(details, "invalid_2fa_code") {
		t.Errorf("MFA failure audit record exposes identity or omits reason: %q %q %s", actorType, actorID, details)
	}
}

// TestVerifySuccess drives the full happy path with a real TOTP code
// computed independently from the enrolled secret: pending session accepted,
// full user_session cookie issued, partial_session cookie cleared, redirect to
// the dashboard, and — critically — the consumed pending session token must
// no longer validate (single-use enforcement across the promotion).
func TestVerifySuccess(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	pending := f.pendingSession(t)

	code := computeTOTPCode(t, f.secret, time.Now().Unix()/30)

	form := strings.NewReader(twoFactorForm(map[string]string{"code": code, "partial_token": pending}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/users/dashboard" {
		t.Errorf("expected redirect to /users/dashboard, got %q", loc)
	}
	var sawFullSession, sawClearedPending bool
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case "user_session":
			if c.Value == "" {
				t.Error("expected non-empty user_session cookie value")
			}
			sawFullSession = true
		case "partial_session":
			if c.MaxAge >= 0 {
				t.Errorf("expected partial_session cookie to be cleared (negative MaxAge), got %d", c.MaxAge)
			}
			sawClearedPending = true
		}
	}
	if !sawFullSession {
		t.Error("expected a user_session cookie to be set")
	}
	if !sawClearedPending {
		t.Error("expected the partial_session cookie to be cleared")
	}
	if _, _, _, err := f.authService.LookupPartialSession(context.Background(), pending); err == nil {
		t.Error("expected consumed partial session to be invalidated")
	}
	actorType, actorID, _, details := readAuditEventForTest(t, f.store, "user.login")
	if actorType != "user" || actorID == "" || !strings.Contains(details, "mfa_used=true") || !strings.Contains(details, "mfa_method=totp") {
		t.Errorf("2FA login audit record lacks user identity or MFA method: %q %q %s", actorType, actorID, details)
	}
}

func TestVerifyAdminLoginAuditsMFAOnce(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	ctx := context.Background()
	if err := f.authService.CreatePrimaryAdmin(ctx, "steward", "correct-horse-battery-staple", "operator@caslink.test"); err != nil {
		t.Fatalf("CreatePrimaryAdmin: %v", err)
	}
	var adminID int64
	if err := f.store.UsersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE username=?`, "steward").Scan(&adminID); err != nil {
		t.Fatalf("load admin ID: %v", err)
	}
	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if _, err := f.totpService.EnableTOTPFor("admin", adminID, secret); err != nil {
		t.Fatalf("EnableTOTPFor: %v", err)
	}
	partial, err := f.authService.IssuePartialSession(ctx, "admin", adminID)
	if err != nil {
		t.Fatalf("IssuePartialSession: %v", err)
	}
	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	r := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader(twoFactorForm(map[string]string{"code": code, "partial_token": partial})))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", w.Code, w.Body.String())
	}
	actorType, actorID, _, details := readAuditEventForTest(t, f.store, "admin.login")
	if actorType != "admin" || actorID == "" || !strings.Contains(details, "admin_username=steward") ||
		!strings.Contains(details, "mfa_used=true") || !strings.Contains(details, "mfa_method=totp") {
		t.Fatalf("admin MFA login audit record is incomplete: %q %q %s", actorType, actorID, details)
	}
	var count int
	if err := f.store.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action=?`, "admin.login").Scan(&count); err != nil {
		t.Fatalf("count admin login audit rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("admin MFA login wrote %d audit events, want exactly 1", count)
	}
}

func TestVerifyAPIPartialSessionReturnsBearerTokenWithoutCookie(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	partial, err := f.authService.IssuePartialSession(context.Background(), "user", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	code := computeTOTPCode(t, f.secret, time.Now().Unix()/30)
	body := fmt.Sprintf(`{"partial_token":%q,"code":%q}`, partial, code)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.handler.Verify(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	for _, cookie := range w.Result().Cookies() {
		t.Errorf("API 2FA set cookie %q", cookie.Name)
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	token, ok := envelope.Data["token"].(string)
	if !ok || token == "" {
		t.Fatal("API 2FA response omitted data.token")
	}
	record, err := f.tokenService.ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("issued API token invalid: %v", err)
	}
	if record.OwnerType != "user" || record.OwnerID != f.user.ID || record.Name != "login" || record.ExpiresAt == nil {
		t.Errorf("unexpected login token: %+v", record)
	}
	if _, _, _, err := f.authService.LookupPartialSession(context.Background(), partial); err == nil {
		t.Error("partial session was not consumed")
	}
}

func TestRecoveryAPIPromotesPartialSessionAndConsumesKeyOnce(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	partial, err := f.authService.IssuePartialSession(context.Background(), "user", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	requestRecovery := func(partialToken, key string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"partial_token": partialToken, "recovery_key": key})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/recovery/use", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.handler.Recovery(w, r)
		return w
	}

	w := requestRecovery(partial, strings.ToUpper(f.recoveryKeys[0]))
	if w.Code != http.StatusOK {
		t.Fatalf("API recovery status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Token         string `json:"token"`
			RemainingKeys int    `json:"remaining_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Token == "" || response.Data.RemainingKeys != 9 {
		t.Fatalf("API recovery response data=%+v", response.Data)
	}
	events, _, err := f.handler.adminHandler.auditService.ListEvents(context.Background(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	foundRecoveryEvent := false
	for _, event := range events {
		if event.Action == "user.recovery_key_used" && event.UserID != nil && *event.UserID == f.user.ID && event.Details == "keys_remaining=9" {
			foundRecoveryEvent = true
			break
		}
	}
	if !foundRecoveryEvent {
		t.Fatal("successful recovery-key use audit event missing or incomplete")
	}
	record, err := f.tokenService.ValidateToken(context.Background(), response.Data.Token)
	if err != nil {
		t.Fatalf("recovery login token is invalid: %v", err)
	}
	if record.OwnerType != "user" || record.OwnerID != f.user.ID || record.Name != "login" {
		t.Fatalf("unexpected recovery login token: %+v", record)
	}
	if _, _, _, err := f.authService.LookupPartialSession(context.Background(), partial); err == nil {
		t.Fatal("recovery login did not consume the partial session")
	}

	// A fresh partial session cannot make a recovery key reusable.
	retryPartial := f.pendingSession(t)
	retry := requestRecovery(retryPartial, f.recoveryKeys[0])
	if retry.Code != http.StatusUnauthorized || strings.Contains(strings.ToLower(retry.Body.String()), "user") {
		t.Fatalf("reused recovery key status=%d body=%s", retry.Code, retry.Body.String())
	}
}

// TestRecoveryFormRendersOnTwoFactorPage verifies the recovery key form is
// available on the shared 2FA page with its hidden partial token.
func TestRecoveryFormRendersOnTwoFactorPage(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	partial := f.pendingSession(t)
	r := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	r = withPendingCookie(r, partial)
	w := httptest.NewRecorder()
	f.handler.VerifyPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `action="/server/auth/recovery/use"`) || !strings.Contains(w.Body.String(), `name="partial_token" value="`+partial+`"`) || !strings.Contains(w.Body.String(), `name="recovery_key"`) {
		t.Errorf("expected recovery form with partial token on 2FA page, got: %s", w.Body.String())
	}
}

// TestRecoveryMethodNotAllowed verifies GET is rejected on the recovery
// submit endpoint.
func TestRecoveryMethodNotAllowed(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/server/auth/recovery/use", nil)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

// TestRecoveryMissingKey verifies an empty recovery_key is rejected with
// 400.
func TestRecoveryMissingKey(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	form := strings.NewReader(twoFactorForm(map[string]string{"recovery_key": ""}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

// TestRecoveryNoPendingSession verifies a well-formed key is still rejected
// with 401 when the submitted partial token is missing.
func TestRecoveryNoPendingSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	form := strings.NewReader(twoFactorForm(map[string]string{"partial_token": "", "recovery_key": f.recoveryKeys[0]}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TestRecoveryInvalidKey verifies a bogus recovery key is rejected with 401
// against a real enrolled key set.
func TestRecoveryInvalidKey(t *testing.T) {
	f := newTwoFactorTestFixture(t)

	partial := f.pendingSession(t)
	form := strings.NewReader(twoFactorForm(map[string]string{"partial_token": partial, "recovery_key": "00000000-0000"}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

// TestRecoverySuccessSingleUse verifies a real, valid recovery key is
// accepted exactly once: first use succeeds and shows the decremented
// remaining count, second use of the SAME key is rejected.
func TestRecoverySuccessSingleUse(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	for _, key := range f.recoveryKeys[:7] {
		if err := f.totpService.UseRecoveryKey(f.user.ID, key); err != nil {
			t.Fatalf("prepare low-key state: %v", err)
		}
	}
	key := f.recoveryKeys[7]

	partial := f.pendingSession(t)
	form := strings.NewReader(twoFactorForm(map[string]string{"partial_token": partial, "recovery_key": key}))
	r := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", form)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Location"); got != "/users/security?recovery=1" {
		t.Errorf("redirect = %q, want user security re-enrollment", got)
	}
	items, err := f.notifications.ListUserNotifications(context.Background(), f.user.ID, 10)
	if err != nil || len(items) != 2 || (items[0].Title != "Only 2 recovery keys remain" && items[1].Title != "Only 2 recovery keys remain") || (items[0].Title != "A recovery key was used to sign in (2 remaining)" && items[1].Title != "A recovery key was used to sign in (2 remaining)") {
		t.Fatalf("recovery-use notifications = %+v, err=%v", items, err)
	}

	// Reusing the same key must fail (single-use per PART 23).
	partial2 := f.pendingSession(t)
	form2 := strings.NewReader(twoFactorForm(map[string]string{"partial_token": partial2, "recovery_key": key}))
	r2 := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", form2)
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w2 := httptest.NewRecorder()
	f.handler.Recovery(w2, r2)

	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected reused recovery key to be rejected with 401, got %d", w2.Code)
	}
}

func TestRecoveryKeyLowNotificationFiresAtThreeRemaining(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", nil)
	f.handler.notifyRecoveryKeyEvents(r, "user", f.user.ID, 3)

	items, err := f.notifications.ListUserNotifications(context.Background(), f.user.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("notifications = %+v, want recovery-used and low-key notices", items)
	}
	want := map[string]bool{
		"A recovery key was used to sign in (3 remaining)": false,
		"Only 3 recovery keys remain":                      false,
	}
	for _, item := range items {
		if _, ok := want[item.Title]; ok {
			want[item.Title] = true
		}
	}
	for title, found := range want {
		if !found {
			t.Errorf("missing notification %q: %+v", title, items)
		}
	}
}

func TestPasskeyPrimaryLoginStartsDiscoverableChallengeWithoutPartialSession(t *testing.T) {
	f := newTwoFactorTestFixture(t)
	webauthnService, err := service.NewWebAuthnService(f.store, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("NewWebAuthnService failed: %v", err)
	}
	f.handler.webauthnService = webauthnService
	r := httptest.NewRequest(http.MethodPost, "/server/auth/passkey/challenge", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.handler.PasskeyChallenge(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("discoverable passkey challenge returned %d: %s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode discoverable challenge response: %v", err)
	}
	if response.Data.ChallengeID == "" {
		t.Fatal("discoverable passkey challenge response omitted its opaque challenge ID")
	}
	var challengeOwner sql.NullString
	if err := f.store.UsersDB.QueryRow(`SELECT user_type FROM webauthn_challenges WHERE id=?`, response.Data.ChallengeID).Scan(&challengeOwner); err != nil {
		t.Fatalf("read discoverable challenge owner: %v", err)
	}
	if challengeOwner.Valid {
		t.Fatalf("discoverable challenge revealed an account owner: %q", challengeOwner.String)
	}
	var pending int
	if err := f.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM partial_sessions`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("primary passkey challenge created %d partial sessions", pending)
	}
}
