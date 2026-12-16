package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
)

func securityFeatureRequest(method, path string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func TestAdminPasskeyMethodErrorIsLocalized(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/steward/passkeys/setup?lang=fr", nil), "admin_username", "steward")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminPasskeySetup)).ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.method_not_allowed")) {
		t.Fatalf("admin passkey method error status=%d body=%s", response.Code, response.Body.String())
	}
}

func securityFeatureMultipartRequest(t *testing.T, path string, cookie *http.Cookie, fields map[string]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatalf("write multipart field %q: %v", key, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart form: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func securityFeatureAdminRouteRequest(method, path, username string, cookie *http.Cookie) *http.Request {
	r := securityFeatureRequest(method, path, cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("admin_username", username)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
}

func securityFeatureTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestAdminSecurityKeypairAuthorizationAndGeneration(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	unauthorized := httptest.NewRecorder()
	h.AdminSecurityKeypair(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/security/keypair", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated page status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	cookie := seedAdminSession(t, h, auth)
	manager, err := securitykey.NewManager(securityFeatureTempDir(t), []byte("security-keypair-handler-test-secret-32-bytes"), nil)
	if err != nil {
		t.Fatalf("create key manager: %v", err)
	}
	h.SetPGPManager(manager)

	page := httptest.NewRecorder()
	h.AdminSecurityKeypair(page, securityFeatureRequest(http.MethodGet, "/server/admin/security/keypair", cookie))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `class="page-lead"`) || !strings.Contains(page.Body.String(), `aria-labelledby="keypair-management-title"`) {
		t.Fatalf("empty keypair page status = %d: %s", page.Code, page.Body.String())
	}

	request := securityFeatureMultipartRequest(t, "/server/admin/security/keypair", cookie, map[string]string{"action": "generate"})
	response := httptest.NewRecorder()
	h.AdminSecurityKeypairAction(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("generate status = %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	meta, found, err := st.GetSecurityPGPMetadata(context.Background())
	if err != nil || !found || meta.Fingerprint == "" {
		t.Fatalf("stored generated-key metadata = %+v, found=%v, err=%v", meta, found, err)
	}
	publicKey, err := manager.PublicKey()
	if err != nil || !strings.Contains(string(publicKey), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("generated public key unavailable: err=%v", err)
	}

	page = httptest.NewRecorder()
	h.AdminSecurityKeypair(page, securityFeatureRequest(http.MethodGet, "/server/admin/security/keypair", cookie))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), meta.Fingerprint) || !strings.Contains(page.Body.String(), `aria-labelledby="keypair-management-title"`) {
		t.Fatalf("active keypair page did not show stored fingerprint: status=%d body=%q", page.Code, page.Body.String())
	}
}

func TestAdminSecurityKeypairDuplicateGeneratePreservesExistingKey(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	manager, err := securitykey.NewManager(securityFeatureTempDir(t), []byte("security-keypair-duplicate-test-secret-32"), nil)
	if err != nil {
		t.Fatalf("create key manager: %v", err)
	}
	h.SetPGPManager(manager)

	for attempt := 1; attempt <= 2; attempt++ {
		request := securityFeatureMultipartRequest(t, "/server/admin/security/keypair", cookie, map[string]string{"action": "generate"})
		response := httptest.NewRecorder()
		h.AdminSecurityKeypairAction(response, request)
		if attempt == 1 {
			if response.Code != http.StatusSeeOther {
				t.Fatalf("first generate status = %d, want redirect", response.Code)
			}
			continue
		}
		if response.Code != http.StatusOK {
			t.Fatalf("duplicate generate status = %d, want rendered action error", response.Code)
		}
		if _, err := manager.PublicKey(); err != nil {
			t.Fatalf("duplicate generate removed the existing keypair: %v", err)
		}
	}
}

func TestAdminLockedAccountsAPIListsAndUnlocks(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(context.Background(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate seeded administrator: %v", err)
	}
	auth.SetAccountLockoutPolicy(service.AccountLockoutPolicy{
		SoftAttempts: 1, SoftWindow: time.Hour, SoftDuration: time.Hour,
		HardAttempts: 2, HardWindow: time.Hour, HardDuration: 2 * time.Hour,
		PermanentAttempts: 3, PermanentWindow: time.Hour,
	})
	lockout, err := auth.RecordAuthenticationFailure(context.Background(), "admin", admin.ID, "192.0.2.10", "test-agent", "invalid_password")
	if err != nil {
		t.Fatalf("record lockout: %v", err)
	}
	if !lockout.Locked {
		t.Fatalf("recorded failure did not lock account: %+v", lockout)
	}

	list := httptest.NewRecorder()
	h.ConfigLockedAccounts(list, securityFeatureRequest(http.MethodGet, "/api/v1/server/admin/security/locked-accounts", cookie))
	if list.Code != http.StatusOK {
		t.Fatalf("locked account list status = %d: %s", list.Code, list.Body.String())
	}
	var response struct {
		OK   bool                    `json:"ok"`
		Data []service.LockedAccount `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode lockout response: %v", err)
	}
	if !response.OK || len(response.Data) != 1 || response.Data[0].Username != "steward" || response.Data[0].LockedUntilRFC3339 == "" {
		t.Fatalf("unexpected locked account response: %+v", response)
	}
	if response.Data[0].AccountType != "admin" || response.Data[0].AccountID != admin.ID {
		t.Fatalf("locked account API identity = kind:%s id:%d, want kind:admin id:%d", response.Data[0].AccountType, response.Data[0].AccountID, admin.ID)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/admin/security/locked-accounts", nil)
	pageRequest.AddCookie(cookie)
	lockedAccounts, err := auth.ListLockedAccounts(context.Background())
	if err != nil || len(lockedAccounts) != 1 {
		t.Fatalf("list lockout display fixture: accounts=%+v err=%v", lockedAccounts, err)
	}
	page := httptest.NewRecorder()
	h.ConfigLockedAccounts(page, pageRequest)
	wantDisplay := requestTimestamp(pageRequest, time.Unix(lockedAccounts[0].LockedUntil, 0))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/security/locked-accounts/admin/"+strconv.FormatInt(admin.ID, 10)+"/unlock") || !strings.Contains(page.Body.String(), wantDisplay) || !strings.Contains(page.Body.String(), `aria-labelledby="locked-accounts-list-title"`) {
		t.Fatalf("locked account page action route status=%d body=%s", page.Code, page.Body.String())
	}
	request := securityFeatureRequest(http.MethodDelete, "/api/v1/server/admin/security/locked-accounts/admin/"+strconv.FormatInt(admin.ID, 10), cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("kind", "admin")
	ctx.URLParams.Add("id", strconv.FormatInt(admin.ID, 10))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	unlock := httptest.NewRecorder()
	h.UnlockLockedAccount(unlock, request)
	if unlock.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, unlock.Body.String()), `"unlocked":true`) {
		t.Fatalf("unlock response = %d %q", unlock.Code, unlock.Body.String())
	}

	list = httptest.NewRecorder()
	h.ConfigLockedAccounts(list, securityFeatureRequest(http.MethodGet, "/api/v1/server/admin/security/locked-accounts", cookie))
	if err := json.Unmarshal(list.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode post-unlock response: %v", err)
	}
	if len(response.Data) != 0 {
		t.Fatalf("locked accounts after unlock = %+v, want none", response.Data)
	}
	lockout, err = auth.RecordAuthenticationFailure(context.Background(), "admin", admin.ID, "192.0.2.10", "test-agent", "invalid_password")
	if err != nil || !lockout.Locked {
		t.Fatalf("record second lockout for browser action: state=%+v err=%v", lockout, err)
	}
	webUnlock := securityFeatureRequest(http.MethodPost, "/server/admin/security/locked-accounts/admin/"+strconv.FormatInt(admin.ID, 10)+"/unlock", cookie)
	ctx = chi.NewRouteContext()
	ctx.URLParams.Add("kind", "admin")
	ctx.URLParams.Add("id", strconv.FormatInt(admin.ID, 10))
	webUnlock = webUnlock.WithContext(context.WithValue(webUnlock.Context(), chi.RouteCtxKey, ctx))
	webResponse := httptest.NewRecorder()
	h.UnlockLockedAccount(webResponse, webUnlock)
	if webResponse.Code != http.StatusSeeOther {
		t.Fatalf("browser unlock status=%d body=%s, want 303", webResponse.Code, webResponse.Body.String())
	}
	feedbackRequest := httptest.NewRequest(http.MethodGet, "/server/admin/security/locked-accounts?unlocked=1", nil)
	feedbackRequest.AddCookie(cookie)
	feedbackPage := httptest.NewRecorder()
	h.ConfigLockedAccounts(feedbackPage, feedbackRequest)
	if feedbackPage.Code != http.StatusOK || !strings.Contains(feedbackPage.Body.String(), `aria-labelledby="locked-accounts-flash-title"`) || !strings.Contains(feedbackPage.Body.String(), `role="status"`) {
		t.Fatalf("unlock feedback missing or unstructured: status=%d body=%s", feedbackPage.Code, feedbackPage.Body.String())
	}
	var remaining int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM account_auth_lockouts WHERE user_id = ? AND user_type = 'admin'`, admin.ID).Scan(&remaining); err != nil {
		t.Fatalf("query persisted lockouts after unlock: %v", err)
	} else if remaining != 0 {
		t.Fatalf("persisted lockout rows after unlock = %d, want 0", remaining)
	}
}

func TestAdminLockedAccountsRejectsInvalidUnlockRequests(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	method := httptest.NewRecorder()
	h.UnlockLockedAccount(method, securityFeatureRequest(http.MethodGet, "/api/v1/server/admin/security/locked-accounts/1", cookie))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported unlock method status = %d, want %d", method.Code, http.StatusMethodNotAllowed)
	}

	request := securityFeatureRequest(http.MethodDelete, "/api/v1/server/admin/security/locked-accounts/user/not-an-id", cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("kind", "user")
	ctx.URLParams.Add("id", "not-an-id")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	invalid := httptest.NewRecorder()
	h.UnlockLockedAccount(invalid, request)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid lockout ID status = %d, want %d", invalid.Code, http.StatusBadRequest)
	}
	request = securityFeatureRequest(http.MethodDelete, "/api/v1/server/admin/security/locked-accounts/unknown/1", cookie)
	ctx = chi.NewRouteContext()
	ctx.URLParams.Add("kind", "unknown")
	ctx.URLParams.Add("id", "1")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	invalid = httptest.NewRecorder()
	h.UnlockLockedAccount(invalid, request)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid account kind status = %d, want %d", invalid.Code, http.StatusBadRequest)
	}
}

func TestLockedAccountsMethodErrorIsLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/locked-accounts?lang=fr", nil)
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigLockedAccounts))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.method_not_allowed")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French locked-account error %q missing: %s", want, response.Body.String())
	}
}

func TestAdminSelfCredentialMethodErrorIsLocalized(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	router := chi.NewRouter()
	router.Get("/server/admin/{admin_username}/profile/password", h.AdminSelfPassword)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/steward/profile/password?lang=fr", nil)
	request.AddCookie(cookie)
	handler := i18n.LanguageMiddleware(router)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.method_not_allowed")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French credential method error %q missing: %s", want, response.Body.String())
	}
}

func TestAdminPasskeyHandlersEnforceSessionAndConfigurationGuards(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	unauthorized := httptest.NewRecorder()
	h.AdminPasskeySetup(unauthorized, securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/passkey/setup", "steward", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated passkey setup status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	setup := httptest.NewRecorder()
	h.AdminPasskeySetup(setup, securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/passkey/setup", "steward", cookie))
	if setup.Code != http.StatusServiceUnavailable {
		t.Fatalf("passkey setup without WebAuthn service status = %d, want %d", setup.Code, http.StatusServiceUnavailable)
	}

	register := httptest.NewRecorder()
	h.AdminPasskeyRegister(register, securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/passkey/register", "steward", cookie))
	if register.Code != http.StatusServiceUnavailable {
		t.Fatalf("passkey registration without WebAuthn service status = %d, want %d", register.Code, http.StatusServiceUnavailable)
	}

	remove := httptest.NewRecorder()
	h.AdminPasskeyRemove(remove, securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/passkey/remove", "steward", cookie))
	if remove.Code != http.StatusServiceUnavailable {
		t.Fatalf("passkey removal without WebAuthn service status = %d, want %d", remove.Code, http.StatusServiceUnavailable)
	}
}

func TestAdminPasskeyRegisterAcceptsCSRFFormAndBindsChallengeCookie(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	adminCookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	page := httptest.NewRecorder()
	h.AdminSelfSecurity(page, securityFeatureAdminRouteRequest(http.MethodGet, "/server/admin/steward/profile/security", "steward", adminCookie))
	body := page.Body.String()
	totpCard := strings.Index(body, `aria-labelledby="admin-totp-title"`)
	totpSummary := -1
	if totpCard >= 0 {
		totpContent := body[totpCard:]
		totpSummary = strings.Index(totpContent, `<dl class="info-list">`)
		if totpSummary >= 0 && !strings.Contains(totpContent[totpSummary:], `</dl>`) {
			totpSummary = -1
		}
	}
	if page.Code != http.StatusOK || !strings.Contains(body, `data-setup-url="/server/admin/steward/profile/security/passkey/setup"`) || !strings.Contains(body, `data-register-url="/server/admin/steward/profile/security/passkey/register"`) || totpCard < 0 || totpSummary < 0 {
		t.Fatalf("admin security page does not use the CSRF-protected passkey web routes: status=%d body=%s", page.Code, page.Body.String())
	}
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	h.webauthnService, err = service.NewWebAuthnService(st, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("create WebAuthn service: %v", err)
	}
	_, sessionData, err := h.webauthnService.BeginRegistration(adminPasskeyUserID(admin.ID), admin.Username, admin.Username)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	challengeID, err := h.webauthnService.StoreSession(adminPasskeyUserID(admin.ID), sessionData)
	if err != nil {
		t.Fatalf("store registration challenge: %v", err)
	}

	post := func(challenge string) *httptest.ResponseRecorder {
		request := securityFeatureAdminRouteRequest(http.MethodPost, "/server/admin/steward/profile/security/passkey/register", "steward", adminCookie)
		request.AddCookie(&http.Cookie{Name: "admin_wa_register", Value: challenge})
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Body = io.NopCloser(strings.NewReader(url.Values{
			"csrf_token":   {"csrf-test"},
			"challenge_id": {challenge},
			"credential":   {`{}`},
			"name":         {"Work laptop"},
		}.Encode()))
		response := httptest.NewRecorder()
		h.AdminPasskeyRegister(response, request)
		return response
	}
	if response := post("different-challenge"); response.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched challenge status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	if response := post(challengeID); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), i18n.T("en", "pages.passkey_register_failed")) {
		t.Fatalf("form registration status = %d, body = %s; expected the credential validator to reject the test payload", response.Code, response.Body.String())
	}
}

func TestAdminPasskeyRecoveryAcknowledgmentActivatesPendingCredential(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	h.webauthnService, err = service.NewWebAuthnService(st, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("create WebAuthn service: %v", err)
	}
	userID := adminPasskeyUserID(admin.ID)
	if _, err := st.UsersDB.Exec(`INSERT INTO admin_passkey_credentials (id,user_id,credential_id,public_key,name,active) VALUES (?,?,?,?,?,0)`, "pending-passkey", userID, "pending-credential", []byte("{}"), "New passkey"); err != nil {
		t.Fatalf("insert pending credential: %v", err)
	}
	acknowledgementID, err := h.webauthnService.CreatePendingAcknowledgement(userID, "pending-credential")
	if err != nil {
		t.Fatalf("create pending acknowledgement: %v", err)
	}

	request := securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/recovery-keys/ack", "steward", cookie)
	request.Header.Set("Content-Type", "application/json")
	rejected := httptest.NewRecorder()
	h.AdminAcknowledgeRecoveryKeys(rejected, request)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("unacknowledged confirmation status=%d, want %d", rejected.Code, http.StatusBadRequest)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/recovery-keys/ack", strings.NewReader(`{"acknowledgement_id":"`+acknowledgementID+`","acknowledged":true}`))
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("admin_username", "steward")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	request.AddCookie(cookie)
	request.Header.Set("Content-Type", "application/json")
	confirmed := httptest.NewRecorder()
	h.AdminAcknowledgeRecoveryKeys(confirmed, request)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("confirmed activation status=%d body=%s", confirmed.Code, confirmed.Body.String())
	}
	credentials, err := h.webauthnService.GetCredentials(userID)
	if err != nil || len(credentials) != 1 {
		t.Fatalf("active credentials=%d err=%v, want one", len(credentials), err)
	}
}

func TestAdminPasskeyHandlersRejectMethodAndNonOwner(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	wrongMethod := httptest.NewRecorder()
	h.AdminPasskeySetup(wrongMethod, securityFeatureAdminRouteRequest(http.MethodGet, "/api/v1/server/admin/steward/profile/security/passkey/setup", "steward", cookie))
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong passkey setup method status = %d, want %d", wrongMethod.Code, http.StatusMethodNotAllowed)
	}

	nonOwner := httptest.NewRecorder()
	h.AdminPasskeyRemove(nonOwner, securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/other/profile/security/passkey/remove", "other", cookie))
	if nonOwner.Code != http.StatusNotFound {
		t.Fatalf("non-owner passkey removal status = %d, want %d", nonOwner.Code, http.StatusNotFound)
	}
}

func TestAdminPasskeyRenameUpdatesOnlyOwnedCredential(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	h.webauthnService, err = service.NewWebAuthnService(st, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("create WebAuthn service: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO admin_passkey_credentials (id,user_id,credential_id,public_key,name,active) VALUES (?,?,?,?,?,1)`, "passkey-rename", adminPasskeyUserID(admin.ID), "credential-rename", []byte("{}"), "Old name"); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/steward/profile/security/passkey/passkey-rename", strings.NewReader(`{"name":"Laptop"}`))
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("admin_username", "steward")
	ctx.URLParams.Add("passkey_id", "passkey-rename")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminPasskeyRename(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("rename status=%d body=%s", response.Code, response.Body.String())
	}
	var name string
	if err := st.UsersDB.QueryRow(`SELECT name FROM admin_passkey_credentials WHERE id=?`, "passkey-rename").Scan(&name); err != nil || name != "Laptop" {
		t.Fatalf("stored passkey name=%q err=%v", name, err)
	}
}

func TestAdminPasskeyRenameBrowserActionUsesProfileSecurityRoute(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	h.webauthnService, err = service.NewWebAuthnService(st, "localhost", "http://localhost")
	if err != nil {
		t.Fatalf("create WebAuthn service: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO admin_passkey_credentials (id,user_id,credential_id,public_key,name,active) VALUES (?,?,?,?,?,1)`, "passkey-browser", adminPasskeyUserID(admin.ID), "credential-browser", []byte("{}"), "Old name"); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/steward/profile/security/passkey/passkey-browser/rename", strings.NewReader("name=Work+laptop"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("admin_username", "steward")
	ctx.URLParams.Add("passkey_id", "passkey-browser")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	response := httptest.NewRecorder()
	h.AdminPasskeyRename(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/steward/profile/security?saved=1" {
		t.Fatalf("browser rename response=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var name string
	if err := st.UsersDB.QueryRow(`SELECT name FROM admin_passkey_credentials WHERE id=?`, "passkey-browser").Scan(&name); err != nil || name != "Work laptop" {
		t.Fatalf("stored passkey name=%q err=%v", name, err)
	}
}
