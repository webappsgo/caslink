package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func ldapRequest(method, target, provider string, body *strings.Reader) *http.Request {
	var request *http.Request
	if body == nil {
		request = httptest.NewRequest(method, target, nil)
	} else {
		request = httptest.NewRequest(method, target, body)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	ctx := chi.NewRouteContext()
	if provider != "" {
		ctx.URLParams.Add("provider", provider)
	}
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
}

func TestLDAPMethodErrorsAreLocalized(t *testing.T) {
	handler := i18n.LanguageMiddleware(http.HandlerFunc((&OIDCHandler{}).LDAPChooser))
	request := httptest.NewRequest(http.MethodPost, "/server/auth/ldap?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("LDAP chooser method status=%d body=%s", response.Code, response.Body.String())
	}
	if want := i18n.T("fr", "errors.method_not_allowed"); !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French LDAP method error missing %q: %s", want, response.Body.String())
	}
}

func TestSharedLoginOmitsLDAPWhenConfiguredBindSecretCannotBeResolved(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Auth.LDAP.Enabled = true
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProvider{{
		Name: "corp", Server: "ldap.example.test:636", BaseDN: "dc=example,dc=test", BindPassword: "enc:v1:invalid",
	}}
	if _, ok := resolveLDAPProvider(cfg, cfg.Server.Auth.LDAP.Providers[0]); ok {
		t.Fatal("LDAP provider with an unavailable bind secret was treated as enabled")
	}
	for _, link := range sharedLoginProviderLinks(cfg) {
		if link.URL == "/server/auth/ldap" {
			t.Fatal("shared login linked to an LDAP chooser with no usable provider")
		}
	}
}

func TestAPILDAPFirstLoginUsesBoundBrowserHandoffAndSingleUseExchange(t *testing.T) {
	h, _ := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	identity := extauth.LDAPIdentity{
		DN: "uid=native,ou=people,dc=example,dc=test", ExternalID: "entry-native", Username: "native", Email: "native@example.test",
		Name: "Native User", Groups: []string{"cn=members,dc=example,dc=test"},
	}
	h.ldapAuthenticate = func(_ context.Context, _ config.LDAPProvider, username, password string) (extauth.LDAPIdentity, error) {
		if username != "native" || password != "directory-password" {
			return extauth.LDAPIdentity{}, errors.New("invalid bind")
		}
		return identity, nil
	}
	loginResponse := httptest.NewRecorder()
	h.APILDAPLogin(loginResponse, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", "corp", `{"username":"native","password":"directory-password"}`))
	if loginResponse.Code != http.StatusAccepted {
		t.Fatalf("first native LDAP login status=%d body=%s", loginResponse.Code, loginResponse.Body.String())
	}
	var handoff struct {
		OK   bool `json:"ok"`
		Data struct {
			Status      string `json:"status"`
			RequestID   string `json:"request_id"`
			RedirectURL string `json:"redirect_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(loginResponse.Body.Bytes(), &handoff); err != nil || !handoff.OK || handoff.Data.Status != "username_required" || len(handoff.Data.RequestID) != 43 {
		t.Fatalf("first native LDAP handoff=%+v err=%v body=%s", handoff, err, loginResponse.Body.String())
	}
	redirect, err := url.Parse(handoff.Data.RedirectURL)
	if err != nil || redirect.Path != "/server/auth/external/username" || redirect.Query().Get("request_id") != handoff.Data.RequestID {
		t.Fatalf("invalid browser redirect URL %q: %v", handoff.Data.RedirectURL, err)
	}
	pending := httptest.NewRecorder()
	h.APILDAPExchange(pending, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp/exchange", "corp", `{"request_id":"`+handoff.Data.RequestID+`"}`))
	if pending.Code != http.StatusAccepted || !strings.Contains(pending.Body.String(), `"pending"`) {
		t.Fatalf("LDAP exchange before browser confirmation status=%d body=%s", pending.Code, pending.Body.String())
	}
	account, err := h.authService.FindExternalAccount(context.Background(), "ldap:corp", identity.ExternalID)
	if err != nil || account.User != nil || account.Admin != nil {
		t.Fatalf("account was created before confirmation: account=%+v err=%v", account, err)
	}

	landing := httptest.NewRecorder()
	h.ExternalUsername(landing, httptest.NewRequest(http.MethodGet, handoff.Data.RedirectURL, nil))
	if landing.Code != http.StatusSeeOther || landing.Header().Get("Location") != "/server/auth/external/username" || landing.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("handoff landing status=%d location=%q referrer=%q", landing.Code, landing.Header().Get("Location"), landing.Header().Get("Referrer-Policy"))
	}
	confirm := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader("username=native&email=native%40example.test"))
	confirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range landing.Result().Cookies() {
		confirm.AddCookie(cookie)
	}
	confirmed := httptest.NewRecorder()
	h.ExternalUsername(confirmed, confirm)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("native username confirmation status=%d body=%s", confirmed.Code, confirmed.Body.String())
	}
	account, err = h.authService.FindExternalAccount(context.Background(), "ldap:corp", identity.ExternalID)
	if err != nil || account.User == nil || account.User.Username != "native" {
		t.Fatalf("confirmed LDAP account=%+v err=%v", account, err)
	}

	exchange := httptest.NewRecorder()
	h.APILDAPExchange(exchange, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp/exchange", "corp", `{"request_id":"`+handoff.Data.RequestID+`"}`))
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(exchange.Body.Bytes(), &result); err != nil || exchange.Code != http.StatusOK || !result.OK || result.Data.Token == "" {
		t.Fatalf("LDAP exchange status=%d result=%+v err=%v body=%s", exchange.Code, result, err, exchange.Body.String())
	}
	replay := httptest.NewRecorder()
	h.APILDAPExchange(replay, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp/exchange", "corp", `{"request_id":"`+handoff.Data.RequestID+`"}`))
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("LDAP exchange replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func enabledLDAPConfig(h *OIDCHandler) {
	h.config.Server.Auth.LDAP.Enabled = true
	h.config.Server.Auth.LDAP.Providers = []config.LDAPProvider{{
		Name: "corp", DisplayName: "Corporate directory", Server: "ldaps://ldap.example.test",
		BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", AutoRegister: true,
		Attributes:  config.LDAPAttributes{Username: "uid", Email: "mail", Name: "cn", Groups: "memberOf"},
		AdminGroups: []string{"cn=admins,dc=example,dc=test"},
		RoleMapping: map[string][]string{"user": {"cn=members,dc=example,dc=test"}},
	}}
}

func newLDAPAPIHandler(t *testing.T) (*OIDCHandler, *store.Store) {
	t.Helper()
	_, auth, st := newAuthUserTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = "ldap-api-test-encryption-key"
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("create template renderer: %v", err)
	}
	h, err := NewOIDCHandler(auth, cfg, renderer)
	if err != nil {
		t.Fatalf("create external auth handler: %v", err)
	}
	h.SetAuditService(service.NewAuditService(st))
	h.SetTokenService(service.NewTokenService(st))
	return h, st
}

func TestLDAPChooserOnlyListsEnabledProviders(t *testing.T) {
	h, _ := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	disabled := false
	h.config.Server.Auth.LDAP.Providers = append(h.config.Server.Auth.LDAP.Providers, config.LDAPProvider{
		Name: "disabled", DisplayName: "Disabled directory", Server: "ldaps://disabled.example.test", BaseDN: "dc=example,test", Enabled: &disabled,
	})
	response := httptest.NewRecorder()
	h.LDAPChooser(response, httptest.NewRequest(http.MethodGet, "/server/auth/ldap", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Corporate directory") || strings.Contains(response.Body.String(), "Disabled directory") {
		t.Fatalf("LDAP chooser status=%d body=%s", response.Code, response.Body.String())
	}

	h.config.Server.Auth.LDAP.Enabled = false
	response = httptest.NewRecorder()
	h.LDAPChooser(response, httptest.NewRequest(http.MethodGet, "/server/auth/ldap", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled LDAP family status=%d, want 404", response.Code)
	}
}

func ldapAPIRequest(method, target, provider, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	ctx := chi.NewRouteContext()
	if provider != "" {
		ctx.URLParams.Add("provider", provider)
	}
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
}

func TestAPILDAPProvidersListsOnlyEnabledProviders(t *testing.T) {
	h, _ := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	disabled := false
	h.config.Server.Auth.LDAP.Providers = append(h.config.Server.Auth.LDAP.Providers, config.LDAPProvider{
		Name: "disabled", DisplayName: "Disabled directory", Server: "ldaps://disabled.example.test", BaseDN: "dc=example,test", Enabled: &disabled,
	})
	response := httptest.NewRecorder()
	h.APILDAPProviders(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/ldap", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("provider list status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Providers []struct {
				ID          string `json:"id"`
				DisplayName string `json:"display_name"`
			} `json:"providers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || !envelope.OK || len(envelope.Data.Providers) != 1 || envelope.Data.Providers[0].ID != "corp" || envelope.Data.Providers[0].DisplayName != "Corporate directory" {
		t.Fatalf("provider list envelope=%+v err=%v body=%s", envelope, err, response.Body.String())
	}
}

func TestAPILDAPLoginReturnsBearerOrMFAForMappedAccounts(t *testing.T) {
	h, st := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	identity := extauth.LDAPIdentity{
		DN: "uid=jane,ou=people,dc=example,dc=test", ExternalID: "entry-jane", Username: "jane", Email: "jane@example.test",
		Name: "Jane Example", Groups: []string{"cn=members,dc=example,dc=test"},
	}
	h.ldapAuthenticate = func(_ context.Context, _ config.LDAPProvider, username, password string) (extauth.LDAPIdentity, error) {
		if username != "jane" || password != "directory-password" {
			return extauth.LDAPIdentity{}, errors.New("invalid bind")
		}
		return identity, nil
	}
	user, err := h.authService.CreateExternalUser(context.Background(), "ldap:corp", identity.ExternalID, "jane", identity.Email, identity.Name, "user", true, identity.Groups)
	if err != nil {
		t.Fatalf("create mapped LDAP user: %v", err)
	}

	response := httptest.NewRecorder()
	h.APILDAPLogin(response, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", "corp", `{"username":"jane","password":"directory-password"}`))
	if response.Code != http.StatusOK {
		t.Fatalf("mapped LDAP login status=%d body=%s", response.Code, response.Body.String())
	}
	var success struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &success); err != nil || !success.OK || success.Data.Token == "" {
		t.Fatalf("normal LDAP login response=%+v err=%v body=%s", success, err, response.Body.String())
	}

	if _, err := st.UsersDB.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('user',?,'test-secret','active',1)`, user.ID); err != nil {
		t.Fatalf("enable user MFA: %v", err)
	}
	mfaResponse := httptest.NewRecorder()
	h.APILDAPLogin(mfaResponse, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", "corp", `{"username":"jane","password":"directory-password"}`))
	if mfaResponse.Code != http.StatusAccepted {
		t.Fatalf("MFA LDAP login status=%d body=%s", mfaResponse.Code, mfaResponse.Body.String())
	}
	var mfa struct {
		OK   bool `json:"ok"`
		Data struct {
			Requires2FA bool   `json:"requires_2fa"`
			Partial     string `json:"partial_token"`
			ExpiresIn   int    `json:"expires_in"`
		} `json:"data"`
	}
	if err := json.Unmarshal(mfaResponse.Body.Bytes(), &mfa); err != nil || !mfa.OK || !mfa.Data.Requires2FA || mfa.Data.Partial == "" || mfa.Data.ExpiresIn != 300 {
		t.Fatalf("MFA LDAP login response=%+v err=%v body=%s", mfa, err, mfaResponse.Body.String())
	}
}

func TestAPILDAPLoginUsesGenericFailureForInvalidProviderOrCredentials(t *testing.T) {
	h, _ := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	h.ldapAuthenticate = func(context.Context, config.LDAPProvider, string, string) (extauth.LDAPIdentity, error) {
		return extauth.LDAPIdentity{}, errors.New("directory internals")
	}
	for _, provider := range []string{"missing", "corp"} {
		response := httptest.NewRecorder()
		h.APILDAPLogin(response, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/"+provider, provider, `{"username":"jane","password":"secret"}`))
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"INVALID_CREDENTIALS"`) || strings.Contains(response.Body.String(), "directory internals") || strings.Contains(response.Body.String(), "secret") {
			t.Fatalf("provider %q failure status=%d body=%s", provider, response.Code, response.Body.String())
		}
	}
}

func TestAPILDAPLoginReportsProviderConfigurationFailure(t *testing.T) {
	h, _ := newLDAPAPIHandler(t)
	enabledLDAPConfig(h)
	h.ldapAuthenticate = func(context.Context, config.LDAPProvider, string, string) (extauth.LDAPIdentity, error) {
		return extauth.LDAPIdentity{}, &extauth.LDAPProviderConfigurationError{Attribute: "entryUUID", Reason: "directory did not return the configured unique ID"}
	}
	response := httptest.NewRecorder()
	h.APILDAPLogin(response, ldapAPIRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", "corp", `{"username":"jane","password":"directory-password"}`))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("provider configuration failure status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"PROVIDER_CONFIGURATION_ERROR"`) {
		t.Fatalf("provider configuration error code missing: %s", response.Body.String())
	}
}

func TestLDAPLoginUsesGenericCredentialFailure(t *testing.T) {
	h := newOIDCTestHandler(t)
	enabledLDAPConfig(h)
	h.ldapAuthenticate = func(_ context.Context, _ config.LDAPProvider, _, _ string) (extauth.LDAPIdentity, error) {
		return extauth.LDAPIdentity{}, errors.New("directory bind details")
	}
	request := ldapRequest(http.MethodPost, "/server/auth/ldap/corp", "corp", strings.NewReader("username=person&password=secret-value"))
	response := httptest.NewRecorder()
	h.LDAPLogin(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "Invalid credentials") || strings.Contains(response.Body.String(), "secret-value") || strings.Contains(response.Body.String(), "directory bind details") {
		t.Fatalf("LDAP login failure status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestLDAPLoginReportsProviderConfigurationFailure(t *testing.T) {
	h := newOIDCTestHandler(t)
	enabledLDAPConfig(h)
	h.ldapAuthenticate = func(context.Context, config.LDAPProvider, string, string) (extauth.LDAPIdentity, error) {
		return extauth.LDAPIdentity{}, &extauth.LDAPProviderConfigurationError{Attribute: "entryUUID", Reason: "directory did not return the configured unique ID"}
	}
	request := ldapRequest(http.MethodPost, "/server/auth/ldap/corp", "corp", strings.NewReader("username=person&password=directory-password"))
	response := httptest.NewRecorder()
	h.LDAPLogin(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("provider configuration failure status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestLDAPFirstLoginRequiresUsernameConfirmationAndLinksStableExternalID(t *testing.T) {
	h := newOIDCTestHandler(t)
	enabledLDAPConfig(h)
	h.ldapAuthenticate = func(_ context.Context, _ config.LDAPProvider, username, password string) (extauth.LDAPIdentity, error) {
		if username != "jane" || password != "directory-password" {
			return extauth.LDAPIdentity{}, errors.New("invalid bind")
		}
		return extauth.LDAPIdentity{
			DN: "uid=jane,ou=people,dc=example,dc=test", ExternalID: "immutable-jane", Username: "@jane@example.test",
			Email: "jane@example.test", Name: "Jane Example", Groups: []string{"cn=members,dc=example,dc=test"},
		}, nil
	}
	request := ldapRequest(http.MethodPost, "/server/auth/ldap/corp", "corp", strings.NewReader("username=jane&password=directory-password"))
	response := httptest.NewRecorder()
	h.LDAPLogin(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/external/username" {
		t.Fatalf("LDAP first-login status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var preAuth oidcPreAuthState
	if err := h.readEncryptedCookie(requestWithCookies(request, response.Result().Cookies()), oidcPreAuthCookie, &preAuth); err != nil {
		t.Fatalf("read LDAP pre-auth cookie: %v", err)
	}
	if preAuth.Kind != "ldap" || preAuth.Provider != "corp" || preAuth.Subject != "immutable-jane" || preAuth.Username != "jane" {
		t.Fatalf("unexpected LDAP pre-auth state: %+v", preAuth)
	}

	confirmRequest := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader("username=jane&email=jane%40example.test"))
	confirmRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range response.Result().Cookies() {
		confirmRequest.AddCookie(cookie)
	}
	confirmResponse := httptest.NewRecorder()
	h.ExternalUsername(confirmResponse, confirmRequest)
	if confirmResponse.Code != http.StatusSeeOther || confirmResponse.Header().Get("Location") != "/" {
		t.Fatalf("LDAP account confirmation status=%d location=%q body=%s", confirmResponse.Code, confirmResponse.Header().Get("Location"), confirmResponse.Body.String())
	}
	account, err := h.authService.FindExternalAccount(context.Background(), "ldap:corp", "immutable-jane")
	if err != nil || account.User == nil || account.User.Username != "jane" {
		t.Fatalf("LDAP account mapping = %+v, error=%v", account, err)
	}
}

func requestWithCookies(request *http.Request, cookies []*http.Cookie) *http.Request {
	copyRequest := request.Clone(request.Context())
	for _, cookie := range cookies {
		copyRequest.AddCookie(cookie)
	}
	return copyRequest
}
