package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// userSecurityTestFixture bundles a UserSecurityHandler backed by real
// services (AuthService, TOTPService, QRService, EmailService,
// WebAuthnService) against a single in-memory schema store, mirroring
// two_factor_test.go and auth_user_test.go so these tests exercise real
// business logic rather than mocks.
type userSecurityTestFixture struct {
	handler     *UserSecurityHandler
	authService *service.AuthService
	totpService *service.TOTPService
	webauthnSvc *service.WebAuthnService
	store       *store.Store
}

func newUserSecurityTestFixture(t *testing.T) *userSecurityTestFixture {
	t.Helper()
	return buildUserSecurityFixture(t, true)
}

func TestAPITOTPStartRejectsMethodExcludedByMFASettings(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "totp-policy", "totp-policy@caslink.test", "correct-horse-battery-staple")
	f.handler.config.Security.MFA.Methods = []string{"passkey"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"correct-horse-battery-staple"}`))
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APITOTPStart(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "MFA_METHOD_NOT_ALLOWED") {
		t.Fatalf("TOTP start with disallowed method status/body = %d %s", response.Code, response.Body.String())
	}
}

// newUserSecurityTestFixtureNoWebAuthn builds a fixture with a nil
// WebAuthnService, mirroring a server that has not configured WebAuthn
// (rpid/origin unset) per NewUserSecurityHandler's optional dependency.
func newUserSecurityTestFixtureNoWebAuthn(t *testing.T) *userSecurityTestFixture {
	t.Helper()
	return buildUserSecurityFixture(t, false)
}

func buildUserSecurityFixture(t *testing.T, withWebAuthn bool) *userSecurityTestFixture {
	t.Helper()

	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	// The fixture uses a fixed test-only key so TOTP secrets follow the canonical encrypted storage path.
	totpService := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)
	qrService := service.NewQRService(st)
	cfg := config.DefaultConfig()
	emailService := service.NewEmailService(cfg)

	var webauthnSvc *service.WebAuthnService
	if withWebAuthn {
		var err error
		webauthnSvc, err = service.NewWebAuthnService(st, "localhost", "http://localhost")
		if err != nil {
			t.Fatalf("NewWebAuthnService failed: %v", err)
		}
	}

	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}

	h := NewUserSecurityHandler(authService, totpService, qrService, emailService, webauthnSvc, renderer, cfg)
	h.SetAuditService(service.NewAuditService(st))

	return &userSecurityTestFixture{
		handler:     h,
		authService: authService,
		totpService: totpService,
		webauthnSvc: webauthnSvc,
		store:       st,
	}
}

func withSecurityAPIOwner(r *http.Request, user *service.User) *http.Request {
	ctx := context.WithValue(r.Context(), BearerContextKey, &service.TokenRecord{OwnerType: "user", OwnerID: user.ID})
	ctx = context.WithValue(ctx, CredentialFingerprintContextKey, strings.Repeat("0", 64))
	return r.WithContext(ctx)
}

func (f *userSecurityTestFixture) registerUser(t *testing.T, username, email, password string) *service.User {
	t.Helper()
	u, err := f.authService.RegisterUser(context.Background(), username, email, password)
	if err != nil {
		t.Fatalf("RegisterUser(%s) failed: %v", username, err)
	}
	return u
}

func formRequest(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func passkeyBeginRequest(user *service.User, password string) *http.Request {
	body, _ := json.Marshal(map[string]string{"current_password": password})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/begin-register", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r = withUser(r, user)
	return r.WithContext(context.WithValue(r.Context(), CredentialFingerprintContextKey, strings.Repeat("0", 64)))
}

// ---------------------------------------------------------------------
// Password
// ---------------------------------------------------------------------

func TestPasswordGetUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security/password", nil)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestPasswordGetRenders(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/password", nil), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPasswordMethodNotAllowed(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodPut, "/users/security/password", nil), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestPasswordChangeMissingFields(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/password", "current_password=&new_password=&confirm_password="), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestPasswordChangeMismatch(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	body := "current_password=correct-horse-battery-staple&new_password=new-password-1&confirm_password=new-password-2"
	r := withUser(formRequest(http.MethodPost, "/users/security/password", body), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", w.Code)
	}
}

func TestPasswordChangeTooShort(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	body := "current_password=correct-horse-battery-staple&new_password=short&confirm_password=short"
	r := withUser(formRequest(http.MethodPost, "/users/security/password", body), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestPasswordChangeWrongCurrentPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	body := "current_password=totally-wrong-password&new_password=new-password-123&confirm_password=new-password-123"
	r := withUser(formRequest(http.MethodPost, "/users/security/password", body), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// The password must not have changed.
	if err := f.authService.VerifyPassword(user.ID, "correct-horse-battery-staple"); err != nil {
		t.Errorf("expected original password to still verify, got: %v", err)
	}
}

func TestPasswordChangeSuccess(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	f.handler.SetNotificationService(service.NewNotificationService(f.store))
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	body := "current_password=correct-horse-battery-staple&new_password=new-password-123&confirm_password=new-password-123"
	r := withUser(formRequest(http.MethodPost, "/users/security/password", body), user)
	w := httptest.NewRecorder()
	f.handler.Password(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("password change response = %d headers=%v, want 303 and Clear-Site-Data: %s", w.Code, w.Header(), w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/users/security?msg=password_changed" {
		t.Errorf("unexpected redirect location: %q", loc)
	}

	// The new password must verify and the old one must no longer work.
	if err := f.authService.VerifyPassword(user.ID, "new-password-123"); err != nil {
		t.Errorf("expected new password to verify, got: %v", err)
	}
	if err := f.authService.VerifyPassword(user.ID, "correct-horse-battery-staple"); err == nil {
		t.Error("expected old password to no longer verify")
	}
	items, err := f.handler.notificationService.ListUserNotifications(context.Background(), user.ID, 10)
	if err != nil || len(items) != 1 || items[0].Type != "security" || items[0].Title != "Password changed" {
		t.Fatalf("password-change notifications = %+v, err=%v", items, err)
	}
}

// ---------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------

func TestSessionsGetUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security/sessions", nil)
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestSessionsGetRenders(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	if _, err := f.authService.CreateUserSession(context.Background(), user.ID, false); err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/sessions", nil), user)
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestSessionsRevokeMissingID(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodPost, "/users/security/sessions//revoke", nil), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("session_id", "")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestSessionsRevokeOwnSession(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	sessionToken, err := f.authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}
	sessionID, err := f.authService.SessionIDFromCookie(context.Background(), "user", sessionToken)
	if err != nil {
		t.Fatalf("SessionIDFromCookie failed: %v", err)
	}

	r := withUser(httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+sessionID+"/revoke", nil), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("session_id", sessionID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("session revoke response = %d headers=%v, want 303 and Clear-Site-Data: %s", w.Code, w.Header(), w.Body.String())
	}

	sessions, err := f.authService.GetUserSessions(context.Background(), user.ID, "user")
	if err != nil {
		t.Fatalf("GetUserSessions failed: %v", err)
	}
	for _, s := range sessions {
		if s.ID == sessionID {
			t.Fatalf("expected session %s to be revoked, but it is still active", sessionID)
		}
	}
}

func TestSessionsRevokeCurrentSessionSignsOut(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	sessionToken, err := f.authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}
	sessionID, err := f.authService.SessionIDFromCookie(context.Background(), "user", sessionToken)
	if err != nil {
		t.Fatalf("SessionIDFromCookie failed: %v", err)
	}
	r := withUser(httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+sessionID+"/revoke", nil), user)
	r.AddCookie(&http.Cookie{Name: f.authService.SessionCookieName("user"), Value: sessionToken})
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("session_id", sessionID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)
	cookieExpired := false
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == f.authService.SessionCookieName("user") && cookie.Value == "" && cookie.MaxAge == -1 {
			cookieExpired = true
		}
	}
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/auth/login" || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` || !cookieExpired {
		t.Fatalf("current-session revoke response = %d headers=%v, want login redirect with logout cleanup", w.Code, w.Header())
	}
}

// TestSessionsRevokeAnotherUsersSessionForbidden is a regression test for an
// IDOR: AuthService.RevokeSession deletes a session by ID alone with no
// owner check, so the handler itself must verify the session belongs to the
// caller before revoking it. Without that check, any authenticated user
// could revoke any other user's session by supplying its ID.
func TestSessionsRevokeAnotherUsersSessionForbidden(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	victim := f.registerUser(t, "victim", "victim@caslink.test", "correct-horse-battery-staple")
	attacker := f.registerUser(t, "attacker", "attacker@caslink.test", "correct-horse-battery-staple")

	victimSessionToken, err := f.authService.CreateUserSession(context.Background(), victim.ID, false)
	if err != nil {
		t.Fatalf("CreateUserSession failed: %v", err)
	}
	victimSessionID, err := f.authService.SessionIDFromCookie(context.Background(), "user", victimSessionToken)
	if err != nil {
		t.Fatalf("SessionIDFromCookie failed: %v", err)
	}

	r := withUser(httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+victimSessionID+"/revoke", nil), attacker)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("session_id", victimSessionID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.Sessions(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when revoking another user's session, got %d: %s", w.Code, w.Body.String())
	}

	sessions, err := f.authService.GetUserSessions(context.Background(), victim.ID, "user")
	if err != nil {
		t.Fatalf("GetUserSessions failed: %v", err)
	}
	found := false
	for _, s := range sessions {
		if s.ID == victimSessionID {
			found = true
		}
	}
	if !found {
		t.Error("expected the victim's session to remain active after a forbidden cross-user revoke attempt")
	}
}

// ---------------------------------------------------------------------
// TwoFactor
// ---------------------------------------------------------------------

func TestTwoFactorGetUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security/2fa", nil)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestTwoFactorGetRendersDisabled(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/2fa", nil), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTwoFactorInvalidAction(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/unknown", ""), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestTwoFactorEnableRequiresCurrentPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/start", ""), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTwoFactorEnableWrongPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/start", "current_password=wrong-password"), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestTwoFactorEnableCorrectPasswordShowsQR(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/start", "current_password=correct-horse-battery-staple"), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	// renderTOTPSetup types QRDataURL as template.URL, marking it pre-vetted
	// safe, so html/template's URL sanitizer (isSafeUrl in
	// html/template/url.go) renders the "data:" URI verbatim instead of
	// replacing it with the "#ZgotmplZ" safety placeholder.
	if strings.Contains(w.Body.String(), "#ZgotmplZ") {
		t.Error("QR code data: URI was filtered to the html/template safety placeholder")
	}
	if !strings.Contains(w.Body.String(), "data:image/png;base64,") {
		t.Error("expected the QR code data: URI to render unfiltered")
	}
}

func TestTwoFactorVerifyMissingFields(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/verify", ""), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestTwoFactorVerifyInvalidCode(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if err = f.totpService.StorePendingTOTPFor("user", user.ID, secret); err != nil {
		t.Fatalf("StorePendingTOTPFor failed: %v", err)
	}

	body := "secret=" + secret + "&code=000000"
	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/verify", body), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong code, got %d: %s", w.Code, w.Body.String())
	}
	if f.totpService.HasTOTP(user.ID) {
		t.Error("2FA must not be enabled after a failed verification")
	}
}

func TestTwoFactorVerifyStagesRecoveryKeysUntilAcknowledged(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	f.handler.SetNotificationService(service.NewNotificationService(f.store))
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if err = f.totpService.StorePendingTOTPFor("user", user.ID, secret); err != nil {
		t.Fatalf("StorePendingTOTPFor failed: %v", err)
	}
	code := computeTOTPCode(t, secret, time.Now().Unix()/30)

	body := "code=" + code
	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/verify", body), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if f.totpService.HasTOTP(user.ID) {
		t.Fatal("TOTP must remain disabled until the recovery keys are acknowledged")
	}
	acknowledgementField := strings.Split(w.Body.String(), `name="acknowledgement_id" value="`)
	if len(acknowledgementField) != 2 {
		t.Fatal("recovery-key page omitted the one-time acknowledgement ID")
	}
	if !strings.Contains(w.Body.String(), "recovery-key-download.js") || !strings.Contains(w.Body.String(), "data-js-download-text") {
		t.Fatal("recovery-key page is missing its scoped TXT download enhancement")
	}
	acknowledgementID := strings.SplitN(acknowledgementField[1], `"`, 2)[0]
	if acknowledgementID == "" {
		t.Fatal("recovery-key page rendered an empty acknowledgement ID")
	}
	ack := withUser(formRequest(http.MethodPost, "/users/security/recovery-keys/ack", "acknowledged=true&acknowledgement_id="+acknowledgementID), user)
	ackResponse := httptest.NewRecorder()
	f.handler.RecoveryConfirm(ackResponse, ack)
	if ackResponse.Code != http.StatusSeeOther {
		t.Fatalf("recovery-key acknowledgment status=%d body=%s", ackResponse.Code, ackResponse.Body.String())
	}
	if !f.totpService.HasTOTP(user.ID) {
		t.Fatal("TOTP was not enabled after the recovery keys were acknowledged")
	}
	remaining, err := f.totpService.GetRemainingRecoveryKeyCount(user.ID)
	if err != nil {
		t.Fatalf("GetRemainingRecoveryKeyCount failed: %v", err)
	}
	if remaining != 10 {
		t.Errorf("expected 10 fresh recovery keys, got %d", remaining)
	}
	items, err := f.handler.notificationService.ListUserNotifications(context.Background(), user.ID, 10)
	if err != nil || len(items) != 1 || items[0].Title != "2FA enabled" {
		t.Fatalf("2FA-enabled notifications = %+v, err=%v", items, err)
	}
}

func TestUserTOTPAIFlowStagesAndAcknowledges(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "api-mfa", "api-mfa@caslink.test", "correct-horse-battery-staple")
	withAPIOwner := func(r *http.Request) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), BearerContextKey, &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}))
	}
	start := httptest.NewRecorder()
	f.handler.APITOTPStart(start, withAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"correct-horse-battery-staple"}`))))
	if start.Code != http.StatusOK {
		t.Fatalf("TOTP API start status=%d body=%s", start.Code, start.Body.String())
	}
	secret, err := f.totpService.GetPendingTOTPFor("user", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	verify := httptest.NewRecorder()
	f.handler.APITOTPVerify(verify, withAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/verify", strings.NewReader(`{"code":"`+code+`"}`))))
	if verify.Code != http.StatusOK {
		t.Fatalf("TOTP API verify status=%d body=%s", verify.Code, verify.Body.String())
	}
	if f.totpService.HasTOTP(user.ID) {
		t.Fatal("TOTP API activated the credential before acknowledgment")
	}
	var response struct {
		Data struct {
			RecoveryKeys      []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verify.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.RecoveryKeys) != 10 || response.Data.AcknowledgementID == "" {
		t.Fatalf("recovery key count=%d acknowledgement_id=%t", len(response.Data.RecoveryKeys), response.Data.AcknowledgementID != "")
	}
	ack := httptest.NewRecorder()
	ackBody, err := json.Marshal(map[string]any{"acknowledgement_id": response.Data.AcknowledgementID, "acknowledged": true})
	if err != nil {
		t.Fatal(err)
	}
	f.handler.APIAcknowledgeRecoveryKeys(ack, withAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery-keys/ack", strings.NewReader(string(ackBody)))))
	if ack.Code != http.StatusOK || !f.totpService.HasTOTP(user.ID) {
		t.Fatalf("TOTP API acknowledgment status=%d body=%s enabled=%t", ack.Code, ack.Body.String(), f.totpService.HasTOTP(user.ID))
	}
}

func TestTwoFactorDisableNoPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/disable", ""), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestTwoFactorDisableWrongPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	secret, _ := f.totpService.GenerateTOTPSecret()
	if _, err := f.totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/disable", "current_password=wrong-password"), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	if !f.totpService.HasTOTP(user.ID) {
		t.Error("2FA must remain enabled after a failed disable attempt")
	}
}

func TestTwoFactorDisableSuccess(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	f.handler.SetNotificationService(service.NewNotificationService(f.store))
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	secret, _ := f.totpService.GenerateTOTPSecret()
	if _, err := f.totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	code := computeTOTPCode(t, secret, time.Now().Unix()/30)
	r := withUser(formRequest(http.MethodPost, "/users/security/2fa/disable", "current_password=correct-horse-battery-staple&totp_code="+code), user)
	w := httptest.NewRecorder()
	f.handler.TwoFactor(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/users/security?msg=2fa_disabled" {
		t.Errorf("unexpected redirect location: %q", loc)
	}
	if f.totpService.HasTOTP(user.ID) {
		t.Error("expected 2FA to be disabled")
	}
	items, err := f.handler.notificationService.ListUserNotifications(context.Background(), user.ID, 10)
	if err != nil || len(items) != 1 || items[0].Title != "2FA disabled" {
		t.Fatalf("2FA-disabled notifications = %+v, err=%v", items, err)
	}
}

// ---------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------

func TestPasskeysGetUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestPasskeysGetRendersWithNoCredentials(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `action="/users/security/recovery-keys/ack"`) {
		t.Fatalf("passkeys page did not render the server-side recovery acknowledgement form: %s", w.Body.String())
	}
}

func TestPasskeysPageRendersPasswordConfirmedRevokeForm(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	if _, err := f.store.UsersDB.Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES (?,?,?,?,?,?,?,'{}','active')`, "passkey-record", "laptop-key", "user", user.ID, "Laptop", "a2V5", "localhost"); err != nil {
		t.Fatal(err)
	}
	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("passkeys page status = %d: %s", w.Code, w.Body.String())
	}
	for _, fragment := range []string{`/users/security/passkeys/passkey-record/revoke`, `name="current_password"`, `autocomplete="current-password"`, `method="POST"`} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("passkeys page missing revoke form fragment %q", fragment)
		}
	}
}

func TestPasskeysGetRendersWhenWebAuthnNotConfigured(t *testing.T) {
	f := newUserSecurityTestFixtureNoWebAuthn(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPasskeyActionWebAuthnNotConfigured(t *testing.T) {
	f := newUserSecurityTestFixtureNoWebAuthn(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys", "action=delete&credential_id=1"), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", w.Code, w.Body.String())
	}
	// Canonical single-wrap error shape: {"ok":false,"error":"CODE","message":"..."}.
	var env struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.OK || env.Error != "MAINTENANCE" || env.Message != "WebAuthn is not configured on this server." {
		t.Errorf("unexpected envelope: %+v", env)
	}
}

func TestPasskeyActionInvalidAction(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys", "action=bogus"), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestPasskeyActionDeleteMissingCredentialID(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys", "action=delete&credential_id="), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPasskeyActionDeleteNoSuchCredentialFails(t *testing.T) {
	// DeleteCredential's SQL scopes the DELETE by "WHERE user_id = ? AND id
	// = ?" and treats zero rows affected as an error ("not found or not
	// owned by user"), so a bogus/foreign credential ID must surface as a
	// DELETE_FAILED error, never a silent success redirect. This also means
	// the delete path itself is NOT vulnerable to IDOR: it can never delete
	// another user's credential even given their credential ID.
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys", "action=delete&credential_id=does-not-exist&current_password=correct-horse-battery-staple"), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	// Canonical single-wrap error shape: {"ok":false,"error":"CODE","message":"..."}.
	// handlePasskeyAction passes DeleteCredential's error text as the message,
	// and the code is derived from the 400 status.
	var env struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.OK || env.Error != "BAD_REQUEST" || env.Message == "" {
		t.Errorf("unexpected envelope: %+v", env)
	}
}

func TestPasskeyRevocationRequiresCurrentPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys/missing/revoke", ""), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing current password status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAPIRevokePasskeyRequiresCurrentPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/missing", strings.NewReader(`{}`)), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("passkey_id", "missing")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.APIRevokePasskey(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing current password status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAPIRevokePasskeyUsesPasswordAndReturnsNoContent(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	if _, err := f.store.UsersDB.Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES (?,?,?,?,?,?,?,'{}','active')`, "passkey-record", "laptop-key", "user", user.ID, "Laptop", "a2V5", "localhost"); err != nil {
		t.Fatal(err)
	}
	credentials, err := f.webauthnSvc.GetCredentials(strconv.FormatInt(user.ID, 10))
	if err != nil || len(credentials) != 1 {
		t.Fatalf("GetCredentials() = %d, %v", len(credentials), err)
	}
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/"+credentials[0].ID, strings.NewReader(`{"current_password":"correct-horse-battery-staple"}`)), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("passkey_id", credentials[0].ID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.APIRevokePasskey(w, r)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("API revoke response = %d %q, want empty 204", w.Code, w.Body.String())
	}
}

func TestPasskeyBeginRegisterUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/begin-register", nil)
	w := httptest.NewRecorder()
	f.handler.PasskeyBeginRegister(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestPasskeyBeginRegisterWebAuthnNotConfigured(t *testing.T) {
	f := newUserSecurityTestFixtureNoWebAuthn(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := passkeyBeginRequest(user, "correct-horse-battery-staple")
	w := httptest.NewRecorder()
	f.handler.PasskeyBeginRegister(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
}

func TestPasskeyBeginRegisterRequiresCurrentPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	for _, password := range []string{"", "incorrect-password"} {
		r := passkeyBeginRequest(user, password)
		w := httptest.NewRecorder()
		f.handler.PasskeyBeginRegister(w, r)
		if password == "" && w.Code != http.StatusBadRequest {
			t.Errorf("missing password status=%d, want %d", w.Code, http.StatusBadRequest)
		}
		if password != "" && w.Code != http.StatusUnauthorized {
			t.Errorf("incorrect password status=%d, want %d", w.Code, http.StatusUnauthorized)
		}
	}
}

func TestPasskeyBeginRegisterSuccessSetsCeremonyCookie(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := passkeyBeginRequest(user, "correct-horse-battery-staple")
	w := httptest.NewRecorder()
	f.handler.PasskeyBeginRegister(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var sawCookie bool
	for _, c := range w.Result().Cookies() {
		if c.Name == "wa_reg_session" {
			sawCookie = true
			if c.Value == "" {
				t.Error("expected a non-empty ceremony session cookie value")
			}
		}
	}
	if !sawCookie {
		t.Error("expected a wa_reg_session cookie to be set")
	}
}

func TestPasskeyFinishRegisterMissingCookie(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/finish-register", nil), user)
	w := httptest.NewRecorder()
	f.handler.PasskeyFinishRegister(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPasskeyFinishRegisterSessionUserMismatch(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	owner := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	intruder := f.registerUser(t, "mallory", "mallory@caslink.test", "correct-horse-battery-staple")

	// Begin a registration ceremony as the owner to obtain a real, stored
	// session, then attempt to finish it while authenticated as a different
	// user with the same cookie value.
	beginReq := passkeyBeginRequest(owner, "correct-horse-battery-staple")
	beginW := httptest.NewRecorder()
	f.handler.PasskeyBeginRegister(beginW, beginReq)
	if beginW.Code != http.StatusOK {
		t.Fatalf("begin-register setup failed: %d: %s", beginW.Code, beginW.Body.String())
	}
	var cookieValue string
	for _, c := range beginW.Result().Cookies() {
		if c.Name == "wa_reg_session" {
			cookieValue = c.Value
		}
	}
	if cookieValue == "" {
		t.Fatal("expected a wa_reg_session cookie from begin-register")
	}

	finishReq := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/finish-register", nil), intruder)
	finishReq = finishReq.WithContext(context.WithValue(finishReq.Context(), CredentialFingerprintContextKey, strings.Repeat("0", 64)))
	finishReq.AddCookie(&http.Cookie{Name: "wa_reg_session", Value: cookieValue})
	finishW := httptest.NewRecorder()
	f.handler.PasskeyFinishRegister(finishW, finishReq)

	if finishW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on session/user mismatch, got %d: %s", finishW.Code, finishW.Body.String())
	}
}

func TestPasskeyRecoveryAcknowledgmentActivatesPendingCredential(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-owner", "passkey-owner@caslink.test", "correct-horse-battery-staple")
	userID := strconv.FormatInt(user.ID, 10)
	if _, err := f.store.UsersDB.Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state,pending_expires_at) VALUES (?,?,?,?,?,?,?,'{}','pending_ack',?)`, "pending-passkey", "pending-credential", "user", user.ID, "New passkey", "e30=", "localhost", time.Now().UTC().Add(15*time.Minute).Unix()); err != nil {
		t.Fatalf("insert pending credential: %v", err)
	}
	if _, err := f.webauthnSvc.GenerateRecoveryKeys(userID); err != nil {
		t.Fatalf("generate pending recovery keys: %v", err)
	}
	acknowledgementID, err := f.webauthnSvc.CreatePendingAcknowledgement(userID, "pending-credential")
	if err != nil {
		t.Fatalf("create pending acknowledgement: %v", err)
	}

	request := withUser(formRequest(http.MethodPost, "/users/security/recovery-keys/ack", "acknowledged=false&acknowledgement_id="+acknowledgementID), user)
	response := httptest.NewRecorder()
	f.handler.RecoveryConfirm(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unacknowledged confirmation status=%d, want %d", response.Code, http.StatusBadRequest)
	}
	pending, err := f.webauthnSvc.HasPendingCredentials(userID)
	if err != nil || !pending {
		t.Fatalf("pending status after rejected confirmation=%v, err=%v", pending, err)
	}

	request = withUser(formRequest(http.MethodPost, "/users/security/recovery-keys/ack", "acknowledgement_id="+acknowledgementID+"&acknowledged=true"), user)
	response = httptest.NewRecorder()
	f.handler.RecoveryConfirm(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("confirmed activation status=%d body=%s", response.Code, response.Body.String())
	}
	credentials, err := f.webauthnSvc.GetCredentials(userID)
	if err != nil || len(credentials) != 1 {
		t.Fatalf("active credentials=%d err=%v, want one", len(credentials), err)
	}
}

func TestPasskeyBeginLoginUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/begin-login", nil)
	w := httptest.NewRecorder()
	f.handler.PasskeyBeginLogin(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestPasskeyBeginLoginNoCredentialsRegistered(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/begin-login", nil), user)
	w := httptest.NewRecorder()
	f.handler.PasskeyBeginLogin(w, r)

	// BeginLogin errors when the user has no registered passkey credentials.
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPasskeyFinishLoginMissingCookie(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/finish-login", nil), user)
	w := httptest.NewRecorder()
	f.handler.PasskeyFinishLogin(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------

func TestRecoveryGetUnauthenticated(t *testing.T) {
	f := newUserSecurityTestFixture(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security/recovery/regenerate", nil)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRecoveryGetRendersWithoutMFA(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security/recovery/regenerate", nil), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRecoveryInvalidAction(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/recovery/regenerate", "action=bogus"), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestRecoveryRegenerateNoPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/recovery/regenerate", "action=regenerate"), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestRecoveryRegenerateWrongPassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	secret, _ := f.totpService.GenerateTOTPSecret()
	if _, err := f.totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	r := withUser(formRequest(http.MethodPost, "/users/security/recovery/regenerate", "action=regenerate&password=wrong-password"), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRecoveryRegenerateWithoutMFAEnabled(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")

	r := withUser(formRequest(http.MethodPost, "/users/security/recovery/regenerate", "action=regenerate&password=correct-horse-battery-staple"), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when 2FA isn't enabled, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRecoveryRegenerateSuccess(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "alice", "alice@caslink.test", "correct-horse-battery-staple")
	secret, _ := f.totpService.GenerateTOTPSecret()
	oldKeys, err := f.totpService.EnableTOTP(user.ID, secret)
	if err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	code := currentTOTPCode(t, secret)
	r := withUser(formRequest(http.MethodPost, "/users/security/recovery/regenerate", "action=regenerate&password=correct-horse-battery-staple&totp_code="+code), user)
	w := httptest.NewRecorder()
	f.handler.Recovery(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	remaining, err := f.totpService.GetRemainingRecoveryKeyCount(user.ID)
	if err != nil {
		t.Fatalf("GetRemainingRecoveryKeyCount failed: %v", err)
	}
	if remaining != 10 {
		t.Errorf("expected 10 fresh recovery keys after regeneration, got %d", remaining)
	}

	// The response body must contain the new keys, not the old ones.
	body := w.Body.String()
	if strings.Contains(body, oldKeys[0]) {
		t.Error("expected the old recovery key to no longer be shown")
	}
}

func currentTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", int(math.Mod(float64(value), 1_000_000)))
}

func TestUserSecurityAPIChangePassword(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "api-password", "api-password@caslink.test", "correct-horse-battery-staple")
	mismatchBody := `{"current_password":"correct-horse-battery-staple","new_password":"new-password-123","confirm_password":"different-password"}`
	mismatchRequest := withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/password", strings.NewReader(mismatchBody)), user)
	mismatchResponse := httptest.NewRecorder()
	f.handler.APIChangePassword(mismatchResponse, mismatchRequest)
	if mismatchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("password mismatch status=%d, want 422: %s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	nullConfirmation := withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/password", strings.NewReader(`{"current_password":"correct-horse-battery-staple","new_password":"new-password-123","confirm_password":null}`)), user)
	nullResponse := httptest.NewRecorder()
	f.handler.APIChangePassword(nullResponse, nullConfirmation)
	if nullResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("explicit null password confirmation status=%d, want 422: %s", nullResponse.Code, nullResponse.Body.String())
	}
	body := `{"current_password":"correct-horse-battery-staple","new_password":"new-password-123"}`
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/password", strings.NewReader(body)), user)
	w := httptest.NewRecorder()
	f.handler.APIChangePassword(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("password API status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if err := f.authService.VerifyPassword(user.ID, "new-password-123"); err != nil {
		t.Fatal("password API did not persist the new password")
	}
	events, _, err := f.handler.auditService.ListEvents(context.Background(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action == "user.password_changed" && event.UserID != nil && *event.UserID == user.ID && event.Details == "method=direct" {
			return
		}
	}
	t.Fatal("password change audit event missing or incomplete")
}

func TestUserSecurityAPISessionsAndOwnerScopedRevocation(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "api-sessions", "api-sessions@caslink.test", "correct-horse-battery-staple")
	sessionToken, err := f.authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := f.authService.SessionIDFromCookie(context.Background(), "user", sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	newestBrowserSessionToken, err := f.authService.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	newestBrowserSessionID, err := f.authService.SessionIDFromCookie(context.Background(), "user", newestBrowserSessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UsersDB.Exec(`UPDATE user_sessions SET source='oidc:example', last_active=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), sessionID); err != nil {
		t.Fatal(err)
	}
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions?limit=1", nil), user)
	w := httptest.NewRecorder()
	f.handler.APISessions(w, r)
	var firstPage struct {
		OK         bool             `json:"ok"`
		Data       []map[string]any `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &firstPage); err != nil {
		t.Fatalf("decode sessions API response: %v; body=%s", err, w.Body.String())
	}
	if w.Code != http.StatusOK || !firstPage.OK || len(firstPage.Data) != 1 || firstPage.Pagination.Page != 1 || firstPage.Pagination.Limit != 1 || firstPage.Pagination.Total != 2 || firstPage.Pagination.Pages != 2 {
		t.Fatalf("sessions API status=%d body=%s", w.Code, w.Body.String())
	}
	first := firstPage.Data[0]
	wantKeys := []string{"session_id", "created_at", "last_seen_at", "ip", "user_agent", "source", "current"}
	if len(first) != len(wantKeys) || first["session_id"] != newestBrowserSessionID || first["source"] != "local" || first["current"] != false {
		t.Fatalf("unexpected session item: %#v", first)
	}
	for _, key := range wantKeys {
		if _, exists := first[key]; !exists {
			t.Errorf("session item missing %q: %#v", key, first)
		}
	}
	secondRequest := withSecurityAPIOwner(httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions?page=2&limit=1", nil), user)
	secondResponse := httptest.NewRecorder()
	f.handler.APISessions(secondResponse, secondRequest)
	var secondPage struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(secondResponse.Body.Bytes(), &secondPage); err != nil || secondResponse.Code != http.StatusOK || len(secondPage.Data) != 1 || secondPage.Data[0]["session_id"] != sessionID || secondPage.Data[0]["source"] != "oidc:example" {
		t.Fatalf("second sessions page status=%d body=%s err=%v", secondResponse.Code, secondResponse.Body.String(), err)
	}

	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("session_id", sessionID)
	r = httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/sessions/"+sessionID, nil)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	r = withSecurityAPIOwner(r, user)
	w = httptest.NewRecorder()
	f.handler.APIRevokeSession(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("session revoke API status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	remaining, err := f.authService.GetUserSessions(context.Background(), user.ID, "user")
	if err != nil || len(remaining) != 1 || remaining[0].ID != newestBrowserSessionID {
		t.Fatalf("revoked session remains: sessions=%v err=%v", remaining, err)
	}
}

func TestUserSecurityAPI2FAAndRecovery(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "api-recovery", "api-recovery@caslink.test", "correct-horse-battery-staple")

	status := httptest.NewRecorder()
	f.handler.API2FAStatus(status, withSecurityAPIOwner(httptest.NewRequest(http.MethodGet, "/api/v1/users/security/2fa", nil), user))
	if status.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, status.Body.String()), `"enabled":false`) {
		t.Fatalf("initial 2FA status=%d body=%s", status.Code, status.Body.String())
	}
	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatal(err)
	}

	regen := withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery/regenerate", strings.NewReader(`{"password":"correct-horse-battery-staple"}`)), user)
	regenResponse := httptest.NewRecorder()
	f.handler.APIRecoveryRegenerate(regenResponse, regen)
	if regenResponse.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, regenResponse.Body.String()), `"remaining":10`) {
		t.Fatalf("recovery regeneration status=%d body=%s", regenResponse.Code, regenResponse.Body.String())
	}

	secret, err = f.totpService.GetTOTPSecretFor("user", user.ID)
	if err != nil {
		t.Fatalf("get active TOTP secret: %v", err)
	}
	currentCode := computeTOTPCode(t, secret, time.Now().Unix()/30)
	disable := withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/disable", strings.NewReader(`{"current_password":"correct-horse-battery-staple","totp_code":"`+currentCode+`"}`)), user)
	disableResponse := httptest.NewRecorder()
	f.handler.APITOTPDisable(disableResponse, disable)
	if disableResponse.Code != http.StatusOK || f.totpService.HasTOTP(user.ID) {
		t.Fatalf("2FA disable status=%d body=%s enabled=%t", disableResponse.Code, disableResponse.Body.String(), f.totpService.HasTOTP(user.ID))
	}
}

func TestUserSecurityAPIPasskeysListAndRegistration(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "api-passkeys", "api-passkeys@caslink.test", "correct-horse-battery-staple")
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodGet, "/api/v1/users/security/passkeys", nil), user)
	w := httptest.NewRecorder()
	f.handler.APIPasskeys(w, r)
	if w.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, w.Body.String()), `"passkeys":[]`) {
		t.Fatalf("passkey list status=%d body=%s", w.Code, w.Body.String())
	}

	body := `{"current_password":"correct-horse-battery-staple"}`
	r = withSecurityAPIOwner(httptest.NewRequest(http.MethodPost, "/api/v1/users/security/passkeys/registration/start", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	f.handler.APIStartPasskeyRegistration(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("passkey registration start status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"challenge_id"`) {
		t.Fatalf("passkey registration start omitted its one-time challenge ID: %s", w.Body.String())
	}
}

func TestUserCannotDisableRequiredLastTOTPFactor(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "mfauser", "mfauser@example.test", "StrongPassword123!")
	f.handler.SetMFARequirement(func() bool { return true })
	secret, err := f.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	if _, err := f.totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("enable TOTP: %v", err)
	}
	secret, err = f.totpService.GetTOTPSecretFor("user", user.ID)
	if err != nil {
		t.Fatalf("get active TOTP secret: %v", err)
	}
	currentCode := computeTOTPCode(t, secret, time.Now().Unix()/30)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/disable", strings.NewReader(`{"current_password":"StrongPassword123!","totp_code":"`+currentCode+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APITOTPDisable(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "MFA_REQUIRED") {
		t.Fatalf("disable last required TOTP status/body = %d %s", response.Code, response.Body.String())
	}
	if !f.totpService.HasTOTP(user.ID) {
		t.Fatal("TOTP was removed despite MFA_REQUIRED")
	}
}

func TestUserAPIRevokePasskeyRejectsLastRequiredFactor(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-mfa", "passkey-mfa@example.test", "StrongPassword123!")
	f.handler.SetMFARequirement(func() bool { return true })
	f.handler.config.Security.MFA.Methods = []string{"passkey"}
	if _, err := f.store.UsersDB.Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES (?,?,?,?,?,?,?,'{}','active')`, "passkey-record", "laptop-key", "user", user.ID, "Laptop", "a2V5", "localhost"); err != nil {
		t.Fatal(err)
	}
	credentials, err := f.webauthnSvc.GetCredentials(strconv.FormatInt(user.ID, 10))
	if err != nil || len(credentials) != 1 {
		t.Fatalf("GetCredentials() = %d, %v", len(credentials), err)
	}
	r := withSecurityAPIOwner(httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/"+credentials[0].ID, strings.NewReader(`{"current_password":"StrongPassword123!"}`)), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("passkey_id", credentials[0].ID)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	f.handler.APIRevokePasskey(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "MFA_REQUIRED") {
		t.Fatalf("revoke last required passkey status/body = %d %s", w.Code, w.Body.String())
	}
	credentials, err = f.webauthnSvc.GetCredentials(strconv.FormatInt(user.ID, 10))
	if err != nil || len(credentials) != 1 {
		t.Fatalf("credential changed after MFA_REQUIRED: count=%d err=%v", len(credentials), err)
	}
}

func TestUserPageRevokePasskeyRejectsLastRequiredFactor(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "passkey-page-mfa", "passkey-page-mfa@example.test", "StrongPassword123!")
	f.handler.SetMFARequirement(func() bool { return true })
	f.handler.config.Security.MFA.Methods = []string{"passkey"}
	if _, err := f.store.UsersDB.Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES (?,?,?,?,?,?,?,'{}','active')`, "passkey-record", "laptop-key", "user", user.ID, "Laptop", "a2V5", "localhost"); err != nil {
		t.Fatal(err)
	}
	credentials, err := f.webauthnSvc.GetCredentials(strconv.FormatInt(user.ID, 10))
	if err != nil || len(credentials) != 1 {
		t.Fatalf("GetCredentials() = %d, %v", len(credentials), err)
	}
	body := "action=delete&credential_id=" + credentials[0].ID + "&current_password=StrongPassword123%21"
	r := withUser(formRequest(http.MethodPost, "/users/security/passkeys", body), user)
	w := httptest.NewRecorder()
	f.handler.Passkeys(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "You cannot remove the last MFA factor while MFA is required.") {
		t.Fatalf("page revoke last required passkey status/body = %d %s", w.Code, w.Body.String())
	}
	credentials, err = f.webauthnSvc.GetCredentials(strconv.FormatInt(user.ID, 10))
	if err != nil || len(credentials) != 1 {
		t.Fatalf("credential changed after MFA_REQUIRED: count=%d err=%v", len(credentials), err)
	}
}

func TestUserMFAEnrollmentHonorsAllowSetting(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "no2fa", "no2fa@example.test", "StrongPassword123!")
	f.handler.SetMFAAllowed(func() bool { return false })
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"StrongPassword123!"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withSecurityAPIOwner(request, user)
	response := httptest.NewRecorder()
	f.handler.APITOTPStart(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "MFA_METHOD_NOT_ALLOWED") {
		t.Fatalf("disabled user MFA enrollment status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestUserSecurityPagesHideEnrollmentWhenMFAIsDisallowed(t *testing.T) {
	f := newUserSecurityTestFixture(t)
	user := f.registerUser(t, "mfaoff", "mfaoff@example.test", "StrongPassword123!")
	f.handler.SetMFAAllowed(func() bool { return false })

	twoFactorRequest := httptest.NewRequest(http.MethodGet, "/users/security/2fa", nil)
	twoFactorRequest = withUser(twoFactorRequest, user)
	twoFactorResponse := httptest.NewRecorder()
	f.handler.TwoFactor(twoFactorResponse, twoFactorRequest)
	if twoFactorResponse.Code != http.StatusOK || !strings.Contains(twoFactorResponse.Body.String(), i18n.T("en", "admin.security.mfa_method_not_allowed")) || strings.Contains(twoFactorResponse.Body.String(), `name="action" value="enable"`) {
		t.Fatalf("2FA page did not hide disallowed enrollment: status=%d body=%s", twoFactorResponse.Code, twoFactorResponse.Body.String())
	}

	passkeysRequest := httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil)
	passkeysRequest = withUser(passkeysRequest, user)
	passkeysResponse := httptest.NewRecorder()
	f.handler.Passkeys(passkeysResponse, passkeysRequest)
	if passkeysResponse.Code != http.StatusOK || strings.Contains(passkeysResponse.Body.String(), `id="register-section"`) || !strings.Contains(passkeysResponse.Body.String(), i18n.T("en", "admin.security.mfa_method_not_allowed")) {
		t.Fatalf("passkeys page did not hide disallowed enrollment: status=%d body=%s", passkeysResponse.Code, passkeysResponse.Body.String())
	}
}
