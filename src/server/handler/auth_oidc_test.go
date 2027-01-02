package handler

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type mockOIDCFlow struct {
	identity      extauth.OIDCIdentity
	logoutClaims  extauth.OIDCBackchannelLogoutClaims
	logoutErr     error
	endSessionURL string
	endSessionErr error
	tx            extauth.OIDCTransaction
}

func TestDecryptConfiguredSecretAllowsEmptyValueWithoutEncryptionKey(t *testing.T) {
	handler := &OIDCHandler{config: config.DefaultConfig()}
	if value, err := handler.decryptConfiguredSecret(""); err != nil || value != "" {
		t.Fatalf("decryptConfiguredSecret(empty) = (%q, %v), want empty value and no error", value, err)
	}
}

func TestValidateSAMLProvidersGeneratesAndPersistsDefaultKeypair(t *testing.T) {
	h := newOIDCTestHandler(t)
	key := make([]byte, 32)
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	h.SetConfigDir(t.TempDir())
	h.config.Server.Auth.SAML.Enabled = true
	h.config.Server.Auth.SAML.Providers = []config.SAMLProvider{{
		Name: "default-provider", AutoGenerateCert: boolPointer(true),
		SPEntityID: "https://caslink.example.test/saml/metadata",
	}}

	h.ValidateSAMLProviders()
	provider := h.config.Server.Auth.SAML.Providers[0]
	if !provider.IsEnabled() || provider.SPCertificate == "" || !strings.HasPrefix(provider.SPPrivateKey, "enc:") {
		t.Fatal("default SAML provider was not generated with an encrypted private key")
	}
	if _, _, err := decodeSAMLSPMaterial(provider, key, h.configDir); err != nil {
		t.Fatalf("decode persisted generated SAML material: %v", err)
	}
}

func (m *mockOIDCFlow) AuthorizationURL(_ context.Context, _, _, _ string, _ []string, tx extauth.OIDCTransaction) (string, error) {
	m.tx = tx
	return "https://idp.example.test/authorize?state=" + url.QueryEscape(tx.State), nil
}

func (m *mockOIDCFlow) EndSessionURL(_ context.Context, _, _, idToken, redirectURI, state string) (string, error) {
	if m.endSessionErr != nil {
		return "", m.endSessionErr
	}
	if m.endSessionURL != "" {
		return m.endSessionURL, nil
	}
	if redirectURI == "" || state == "" {
		return "", context.Canceled
	}
	query := "post_logout_redirect_uri=" + url.QueryEscape(redirectURI) + "&state=" + url.QueryEscape(state)
	if idToken != "" {
		query = "id_token_hint=" + url.QueryEscape(idToken) + "&" + query
	}
	return "https://idp.example.test/logout?" + query, nil
}

func (m *mockOIDCFlow) Exchange(_ context.Context, _, _, _, _, _, state string, tx extauth.OIDCTransaction) (extauth.OIDCIdentity, error) {
	if state != tx.State || state != m.tx.State {
		return extauth.OIDCIdentity{}, context.Canceled
	}
	return m.identity, nil
}

func (m *mockOIDCFlow) VerifyBackchannelLogout(context.Context, string, string, string) (extauth.OIDCBackchannelLogoutClaims, error) {
	return m.logoutClaims, m.logoutErr
}

func newOIDCTestHandler(t *testing.T) *OIDCHandler {
	t.Helper()
	_, auth, st := newAuthUserTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New() error = %v", err)
	}
	h, err := NewOIDCHandler(auth, cfg, renderer)
	if err != nil {
		t.Fatalf("NewOIDCHandler() error = %v", err)
	}
	h.SetAuditService(service.NewAuditService(st))
	h.SetTokenService(service.NewTokenService(st))
	return h
}

func TestOIDCBackchannelLogoutRevokesMatchingAdminAndUserSessions(t *testing.T) {
	_, auth, st := newAuthUserTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Security.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{{
		Name: "corp", Issuer: "https://idp.example.test", ClientID: "caslink", BackchannelLogout: true,
	}}
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewOIDCHandler(auth, cfg, renderer)
	if err != nil {
		t.Fatal(err)
	}
	h.SetAuditService(service.NewAuditService(st))
	h.clients["corp"] = &mockOIDCFlow{logoutClaims: extauth.OIDCBackchannelLogoutClaims{JTI: "logout-1", SID: "idp-session-1", Sub: "subject-12345"}}
	h.consumeBackchannelJTI = func(context.Context, string, string) (bool, error) { return true, nil }

	ctx := context.Background()
	if err := auth.CreatePrimaryAdmin(ctx, "steward", "correct-horse-battery-staple", "operator@example.test"); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE username=?`, "steward").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	adminSession, err := auth.CreateSessionWithMetadata(ctx, adminID, "192.0.2.10", "admin browser")
	if err != nil {
		t.Fatal(err)
	}
	adminSessionID, err := auth.SessionIDFromCookie(ctx, "admin", adminSession)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetOIDCSessionIdentity(ctx, "admin", adminSession, "corp", "idp-session-1", "subject-12345"); err != nil {
		t.Fatal(err)
	}
	user, err := auth.RegisterUser(ctx, "oidc-user", "oidc-user@example.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	userSession, _, err := auth.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.11", "user browser")
	if err != nil {
		t.Fatal(err)
	}
	userSessionID, err := auth.SessionIDFromCookie(ctx, "user", userSession)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetOIDCSessionIdentity(ctx, "user", userSession, "corp", "idp-session-1", "subject-12345"); err != nil {
		t.Fatal(err)
	}
	localUserSession, _, err := auth.CreateUserSessionWithMetadata(ctx, user.ID, false, "192.0.2.12", "local browser")
	if err != nil {
		t.Fatal(err)
	}
	localUserSessionID, err := auth.SessionIDFromCookie(ctx, "user", localUserSession)
	if err != nil {
		t.Fatal(err)
	}

	req := oidcRequest(http.MethodPost, "/server/auth/oidc/corp/backchannel-logout", "corp")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Body = io.NopCloser(strings.NewReader("logout_token=header.payload.signature"))
	response := httptest.NewRecorder()
	h.BackchannelLogout(response, req)
	if response.Code != http.StatusOK || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	var count int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE id=?`, adminSessionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("matching admin session count = %d, err=%v", count, err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions WHERE id=?`, userSessionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("matching user session count = %d, err=%v", count, err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions WHERE id=?`, localUserSessionID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("local user session count = %d, err=%v", count, err)
	}
	var details string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1`, "oidc.backchannel_logout").Scan(&details); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(details, "subject-12345") || !strings.Contains(details, "sessions_revoked=2") {
		t.Fatalf("logout audit details exposed subject or omitted count: %q", details)
	}
}

func TestOIDCBackchannelLogoutRejectsDisabledProviderAndBadContentType(t *testing.T) {
	h := newOIDCTestHandler(t)
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "corp", Issuer: "https://idp.example.test", ClientID: "caslink"}}
	request := oidcRequest(http.MethodPost, "/server/auth/oidc/corp/backchannel-logout", "corp")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.BackchannelLogout(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("disabled provider response = %d headers=%v", response.Code, response.Header())
	}
	h.config.Server.Auth.OIDC.Providers[0].BackchannelLogout = true
	request = oidcRequest(http.MethodPost, "/server/auth/oidc/corp/backchannel-logout", "corp")
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.BackchannelLogout(response, request)
	if response.Code != http.StatusUnsupportedMediaType || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"error":"invalid_request"`) {
		t.Fatalf("bad content type response = %d %s", response.Code, response.Body.String())
	}
}

func TestOIDCRPLogoutRedirectDoesNotRequireStoredIDToken(t *testing.T) {
	_, auth, st := newAuthUserTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewOIDCHandler(auth, cfg, renderer)
	if err != nil {
		t.Fatal(err)
	}
	h.SetAuditService(service.NewAuditService(st))
	h.config.Server.BaseURL = "/app"
	h.config.Server.PublicOrigin = "https://caslink.example.com"
	h.config.Server.Domains = []string{"caslink.example.com"}
	h.config.Server.HTTPSPort = 443
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "corp", Issuer: "https://idp.example.test", ClientID: "caslink"}}
	mock := &mockOIDCFlow{}
	h.clients["corp"] = mock
	ctx := context.Background()
	if err := auth.CreatePrimaryAdmin(ctx, "oidc-logout-admin", "correct-horse-battery-staple", "oidc-logout@example.test"); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE username=?`, "oidc-logout-admin").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.CreateSessionWithMetadata(ctx, adminID, "192.0.2.20", "browser")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetOIDCSessionIdentity(ctx, "admin", sessionID, "corp", "idp-session", "subject"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://caslink.example.com/server/auth/logout", nil)
	request.TLS = &tls.ConnectionState{}
	if baseURL := requestBaseURL(request, h.config); baseURL != "https://caslink.example.com/app" {
		scheme := config.RequestProto(request)
		port := h.config.Server.EffectivePortForProto(scheme)
		t.Fatalf("logout request base URL = %q; scheme=%q authority=%q fqdn=%q port=%d", baseURL, scheme, config.RequestAuthorityConfigured(request, h.config, port), config.RequestFQDNConfigured(request, h.config), port)
	}
	if _, ok := h.provider("corp"); !ok {
		t.Fatal("OIDC provider was unavailable for logout")
	}
	if _, _, err := auth.OIDCLogoutSession(ctx, "admin", sessionID); err != nil {
		t.Fatalf("OIDC logout session lookup failed: %v", err)
	}
	logoutURL := h.RPLogoutRedirect(ctx, request, "admin", sessionID)
	u, err := url.Parse(logoutURL)
	if err != nil {
		t.Fatalf("RP logout URL %q is invalid: %v", logoutURL, err)
	}
	if u.Query().Get("id_token_hint") != "" || u.Query().Get("post_logout_redirect_uri") != "https://caslink.example.com/app/server/auth/login" || u.Query().Get("state") == "" {
		t.Fatalf("RP logout URL omitted required values: %q", logoutURL)
	}
	var details string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action='oidc.logout' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, "rp_initiated=true") {
		t.Fatalf("OIDC logout audit details = %q", details)
	}
}

func TestExternalAuthProvidersDecryptStoredCredentialsBeforeUse(t *testing.T) {
	h := newOIDCTestHandler(t)
	key := make([]byte, 32)
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	clientSecret, err := config.EncryptSecretValue(key, "oidc-client-secret")
	if err != nil {
		t.Fatal(err)
	}
	bindPassword, err := config.EncryptSecretValue(key, "ldap-bind-password")
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{
		Name: "corporate", Issuer: "https://idp.example.test", ClientID: "caslink", ClientSecret: clientSecret,
	}}
	h.config.Server.Auth.LDAP.Enabled = true
	h.config.Server.Auth.LDAP.Providers = []config.LDAPProvider{{
		Name: "directory", Server: "ldaps://ldap.example.test", BaseDN: "dc=example,dc=test", BindPassword: bindPassword,
	}}

	oidc, ok := h.provider("corporate")
	if !ok || oidc.ClientSecret != "oidc-client-secret" {
		t.Fatalf("OIDC provider secret = %q, available=%t", oidc.ClientSecret, ok)
	}
	ldap, ok := h.ldapProvider("directory")
	if !ok || ldap.BindPassword != "ldap-bind-password" {
		t.Fatalf("LDAP provider password = %q, available=%t", ldap.BindPassword, ok)
	}
	if h.config.Server.Auth.OIDC.Providers[0].ClientSecret != clientSecret || h.config.Server.Auth.LDAP.Providers[0].BindPassword != bindPassword {
		t.Fatal("provider lookup modified the stored encrypted credentials")
	}
}

func oidcRequest(method, target, provider string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("provider", provider)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
}

func TestOIDCHandlerDependenciesAndProviderSelection(t *testing.T) {
	_, auth, _ := newAuthUserTestHandler(t)
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewOIDCHandler(nil, config.DefaultConfig(), renderer); err == nil {
		t.Fatal("NewOIDCHandler accepted a nil auth service")
	}
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if _, err := NewOIDCHandler(auth, cfg, nil); err == nil {
		t.Fatal("NewOIDCHandler accepted a nil renderer")
	}
	if _, err := NewOIDCHandler(auth, config.DefaultConfig(), renderer); err == nil {
		t.Fatal("NewOIDCHandler accepted an empty encryption key")
	}
	h := newOIDCTestHandler(t)
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "Work", Issuer: "https://idp.caslink.test", ClientID: "client"}}
	if _, ok := h.provider("work"); ok {
		t.Fatal("provider was available while OIDC was disabled")
	}
	h.config.Server.Auth.OIDC.Enabled = true
	if provider, ok := h.provider("work"); !ok || provider.Name != "Work" {
		t.Fatalf("case-insensitive provider lookup = %+v, %v", provider, ok)
	}
	if _, ok := h.provider("missing"); ok {
		t.Fatal("unknown provider was accepted")
	}
	h.config.Server.Auth.OIDC.Providers[0].ClientID = ""
	if _, ok := h.provider("work"); ok {
		t.Fatal("provider without a client ID was accepted")
	}
}

func TestOIDCExternalUserRegistrationIsAudited(t *testing.T) {
	h := newOIDCTestHandler(t)
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client"}}
	state := oidcPreAuthState{
		Provider: "work", Subject: "subject-123", Username: "oidc-user", Email: "oidc@example.test",
		EmailVerified: true, IDPSID: "idp-session-123", IDPSub: "subject-123", IDToken: "signed.id.token",
		Expires: time.Now().Add(time.Minute).Unix(),
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader("username=oidc-user&email=oidc%40example.test"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cookieWriter := httptest.NewRecorder()
	if err := h.setEncryptedCookie(cookieWriter, request, oidcPreAuthCookie, "/", state, oidcPreAuthTTL); err != nil {
		t.Fatal(err)
	}
	request.AddCookie(cookieWriter.Result().Cookies()[0])
	response := httptest.NewRecorder()
	h.ExternalUsername(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("external username status=%d body=%s", response.Code, response.Body.String())
	}
	events, _, err := h.auditService.ListEvents(context.Background(), 1, 250)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action == "user.registered" && event.Details == "registration_method=oidc" {
			return
		}
	}
	t.Fatal("OIDC registration audit event missing")
}

func TestExternalAdminFirstLoginRequiresValidLocalFallbackPassword(t *testing.T) {
	h := newOIDCTestHandler(t)
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client"}}
	state := oidcPreAuthState{
		Kind: "oidc", Provider: "work", Subject: "external-admin-subject", Username: "external-admin",
		Email: "admin@example.test", Admin: true, IDPSID: "admin-session-123", IDPSub: "external-admin-subject",
		IDToken: "signed.admin.id.token", Expires: time.Now().Add(time.Minute).Unix(),
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", nil)
	cookieWriter := httptest.NewRecorder()
	if err := h.setEncryptedCookie(cookieWriter, request, oidcPreAuthCookie, "/", state, oidcPreAuthTTL); err != nil {
		t.Fatal(err)
	}
	preAuthCookie := cookieWriter.Result().Cookies()[0]
	get := httptest.NewRequest(http.MethodGet, "/server/auth/external/username", nil)
	get.AddCookie(preAuthCookie)
	page := httptest.NewRecorder()
	h.ExternalUsername(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="password"`) || !strings.Contains(page.Body.String(), `name="confirm_password"`) {
		t.Fatalf("external admin first-login page omitted local password fields: status=%d body=%s", page.Code, page.Body.String())
	}

	const validPassword = "LocalFallback-Password123!"
	for _, test := range []struct {
		name     string
		password string
		confirm  string
	}{
		{name: "missing", password: "", confirm: ""},
		{name: "mismatch", password: validPassword, confirm: "Different-Password123!"},
		{name: "leading whitespace", password: " " + validPassword, confirm: " " + validPassword},
		{name: "trailing whitespace", password: validPassword + " ", confirm: validPassword + " "},
		{name: "policy", password: "short", confirm: "short"},
	} {
		t.Run(test.name, func(t *testing.T) {
			form := url.Values{
				"username":         {state.Username},
				"email":            {state.Email},
				"password":         {test.password},
				"confirm_password": {test.confirm},
			}
			post := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader(form.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.AddCookie(preAuthCookie)
			response := httptest.NewRecorder()
			h.ExternalUsername(response, post)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("invalid fallback password status=%d body=%s", response.Code, response.Body.String())
			}
			account, err := h.authService.FindExternalAccount(context.Background(), "oidc:work", state.Subject)
			if err == nil && account.Admin != nil {
				t.Fatal("invalid fallback password created an external administrator")
			}
		})
	}

	form := url.Values{
		"username":         {state.Username},
		"email":            {state.Email},
		"password":         {validPassword},
		"confirm_password": {validPassword},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(preAuthCookie)
	response := httptest.NewRecorder()
	h.ExternalUsername(response, post)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("valid external admin confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	account, err := h.authService.FindExternalAccount(context.Background(), "oidc:work", state.Subject)
	if err != nil || account.Admin == nil {
		t.Fatalf("external admin was not created: account=%+v error=%v", account, err)
	}
	if err := h.authService.VerifyAdminPassword(context.Background(), account.Admin.ID, validPassword); err != nil {
		t.Fatalf("local fallback password was not stored as a usable credential: %v", err)
	}
}

func TestOIDCClientSettingsAreCachedPerProvider(t *testing.T) {
	h := newOIDCTestHandler(t)
	provider := config.OIDCProvider{Name: "work", DiscoveryCacheTTL: "2m", ClockSkew: "45s"}
	first, second := h.client(provider), h.client(provider)
	if first != second {
		t.Fatal("OIDC client was not cached")
	}
	client, ok := first.(*extauth.OIDCClient)
	if !ok {
		t.Fatalf("client type = %T", first)
	}
	if client.CacheTTL != 2*time.Minute || client.ClockSkew != 45*time.Second {
		t.Fatalf("OIDC client settings = cache %s, skew %s", client.CacheTTL, client.ClockSkew)
	}
	invalid := h.client(config.OIDCProvider{Name: "invalid", DiscoveryCacheTTL: "bad", ClockSkew: "-1s"}).(*extauth.OIDCClient)
	if invalid.CacheTTL <= 0 || invalid.ClockSkew < 0 {
		t.Fatalf("invalid provider settings replaced safe defaults: cache=%s skew=%s", invalid.CacheTTL, invalid.ClockSkew)
	}
}

func TestOIDCClaimMappingAndUsernameNormalization(t *testing.T) {
	provider := config.OIDCProvider{
		Name:          "work",
		ClaimsMapping: config.OIDCClaimsMapping{Email: "profile.email", Name: "profile.name", Username: "preferred_username", Groups: "groups"},
		RoleMapping:   map[string][]string{"moderator": {"reviewers"}, "admin": {"operators"}},
	}
	identity := extauth.OIDCIdentity{Subject: "subject-1", Claims: map[string]any{
		"profile":            map[string]any{"email": "user@caslink.test", "name": "Sample User"},
		"preferred_username": "Sample_User", "email_verified": true,
		"groups": []any{"reviewers", "operators", "", 42},
	}}
	principal := mappedOIDCIdentity(provider, identity)
	if principal.Email != "user@caslink.test" || principal.DisplayName != "Sample User" || principal.Username != "Sample_User" || !principal.EmailVerified {
		t.Fatalf("mapped identity = %+v", principal)
	}
	if principal.Role != "admin" || len(principal.Groups) != 2 {
		t.Fatalf("mapped groups and role = %+v", principal)
	}
	if got := candidateFromPrincipal(principal); got != "Sample_User" {
		t.Fatalf("candidate = %q", got)
	}
	if got := normalizeOIDCUsername(" @Long.User+Name@caslink.test "); got != "longusername" {
		t.Fatalf("normalized username = %q", got)
	}
	if got := normalizeOIDCUsername("---"); got != "" {
		t.Fatalf("empty normalized username = %q", got)
	}
	if got := candidateFromPrincipal(oidcPreAuthState{Email: "user@caslink.test"}); got != "user@caslink.test" {
		t.Fatalf("email fallback candidate = %q", got)
	}
	if got := candidateFromPrincipal(oidcPreAuthState{DisplayName: "Display"}); got != "Display" {
		t.Fatalf("display-name fallback candidate = %q", got)
	}
	if got := candidateFromPrincipal(oidcPreAuthState{Subject: "sub"}); got != "sub" {
		t.Fatalf("subject fallback candidate = %q", got)
	}
	if mappedOIDCRole([]string{"reviewers"}, provider.RoleMapping) != "moderator" || mappedOIDCRole(nil, provider.RoleMapping) != "user" {
		t.Fatal("OIDC role mapping did not honor the configured role priority or default")
	}
	if !matchesConfiguredGroup([]string{"member", "operators"}, []string{"operators"}) || matchesConfiguredGroup([]string{"member"}, nil) {
		t.Fatal("configured group matching returned an incorrect result")
	}
}

func TestOIDCCookieRoundTripsAndRejectsTampering(t *testing.T) {
	h := newOIDCTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "https://caslink.test/", nil)
	state := oidcTransactionState{Provider: "work", State: "state", Expires: time.Now().Add(time.Minute).Unix()}
	w := httptest.NewRecorder()
	if err := h.setSignedCookie(w, r, oidcTransactionCookie, "/", state, oidcTransactionTTL); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("signed cookie security attributes = %+v", cookie)
	}
	request := httptest.NewRequest(http.MethodGet, "https://caslink.test/", nil)
	request.AddCookie(cookie)
	var decoded oidcTransactionState
	if err := h.readSignedCookie(request, oidcTransactionCookie, &decoded); err != nil || decoded != state {
		t.Fatalf("signed cookie round trip = %+v, %v", decoded, err)
	}
	tampered := *cookie
	if tampered.Value[0] == 'A' {
		tampered.Value = "B" + tampered.Value[1:]
	} else {
		tampered.Value = "A" + tampered.Value[1:]
	}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&tampered)
	if err := h.readSignedCookie(request, oidcTransactionCookie, &decoded); err == nil {
		t.Fatal("tampered signed cookie was accepted")
	}

	w = httptest.NewRecorder()
	principal := oidcPreAuthState{Provider: "work", Subject: "sub", Username: "user", Email: "user@caslink.test"}
	if err := h.setEncryptedCookie(w, r, oidcPreAuthCookie, "/", principal, oidcPreAuthTTL); err != nil {
		t.Fatal(err)
	}
	encryptedCookie := w.Result().Cookies()[0]
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(encryptedCookie)
	var decrypted oidcPreAuthState
	if err := h.readEncryptedCookie(request, oidcPreAuthCookie, &decrypted); err != nil || decrypted.Username != principal.Username {
		t.Fatalf("encrypted cookie round trip = %+v, %v", decrypted, err)
	}
	if encryptedCookie.Value[0] == 'A' {
		encryptedCookie.Value = "B" + encryptedCookie.Value[1:]
	} else {
		encryptedCookie.Value = "A" + encryptedCookie.Value[1:]
	}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(encryptedCookie)
	if err := h.readEncryptedCookie(request, oidcPreAuthCookie, &decrypted); err == nil {
		t.Fatal("tampered encrypted cookie was accepted")
	}
	if err := h.setEncryptedCookie(httptest.NewRecorder(), r, oidcPreAuthCookie, "/", strings.Repeat("x", 4000), oidcPreAuthTTL); err == nil {
		t.Fatal("oversized pre-auth cookie was accepted")
	}
}

func TestOIDCProviderLinksAndFailureResponses(t *testing.T) {
	if links := oidcProviderLinks(nil); links != nil {
		t.Fatalf("nil config produced OIDC links: %+v", links)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{
		{Name: "", Issuer: "https://idp.invalid", ClientID: "client"},
		{Name: "missing", Issuer: "", ClientID: "client"},
		{Name: "Work/SSO", Issuer: "https://idp.invalid", ClientID: "client", DisplayName: "  Work SSO  "},
	}
	links := oidcProviderLinks(cfg)
	if len(links) != 1 || links[0].DisplayName != "Work SSO" || links[0].URL != "/server/auth/oidc/Work%2FSSO" {
		t.Fatalf("provider links = %+v", links)
	}
	h := newOIDCTestHandler(t)
	for _, tc := range []struct {
		name, target string
		status       int
	}{
		{"unknown provider", "/server/auth/oidc/missing", http.StatusNotFound},
		{"unavailable provider", "/server/auth/oidc/work", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.Begin(w, oidcRequest(http.MethodGet, tc.target, "missing"))
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
		})
	}
	apiRecorder := httptest.NewRecorder()
	h.oidcError(apiRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc", nil), http.StatusBadRequest, "invalid request")
	if apiRecorder.Code != http.StatusBadRequest || !strings.Contains(compactJSONForTest(t, apiRecorder.Body.String()), `"ok":false`) {
		t.Fatalf("API error response = %d %s", apiRecorder.Code, apiRecorder.Body.String())
	}
	pageRecorder := httptest.NewRecorder()
	h.oidcError(pageRecorder, httptest.NewRequest(http.MethodGet, "/server/auth/oidc", nil), http.StatusBadRequest, "invalid request")
	if pageRecorder.Code != http.StatusBadRequest || !strings.Contains(pageRecorder.Body.String(), "<main") {
		t.Fatalf("browser error response = %d %s", pageRecorder.Code, pageRecorder.Body.String())
	}
}

func TestOIDCNativeBeginStoresServerTransactionAndReturnsOpaqueRequestID(t *testing.T) {
	h := newOIDCTestHandler(t)
	if err := h.authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client"}}
	client := &mockOIDCFlow{}
	h.clients["work"] = client
	request := oidcRequest(http.MethodGet, "https://caslink.test/api/v1/server/auth/oidc/work", "work")
	response := httptest.NewRecorder()
	h.Begin(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("begin status=%d body=%s", response.Code, response.Body.String())
	}
	if cookies := response.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("native OIDC begin set browser cookies: %+v", cookies)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			RedirectURL string `json:"redirect_url"`
			RequestID   string `json:"request_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.RequestID == "" || result.Data.RequestID == client.tx.State {
		t.Fatalf("native begin response=%+v state=%q", result, client.tx.State)
	}
	redirect, err := url.Parse(result.Data.RedirectURL)
	if err != nil || redirect.Query().Get("state") != client.tx.State {
		t.Fatalf("redirect URL=%q state=%q err=%v", result.Data.RedirectURL, client.tx.State, err)
	}
	request = oidcRequest(http.MethodPost, "https://caslink.test/api/v1/server/auth/oidc/work/callback", "work")
	request.Body = io.NopCloser(strings.NewReader(`{"request_id":"` + result.Data.RequestID + `"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.Callback(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status": "pending"`) {
		t.Fatalf("pending exchange status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOIDCNativeBrowserCallbackAndExchangeAreOneTime(t *testing.T) {
	h := newOIDCTestHandler(t)
	if err := h.authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client", AutoRegister: true}}
	user, err := h.authService.CreateExternalUser(t.Context(), "oidc:work", "subject-123", "external-user", "user@example.test", "External User", "user", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &mockOIDCFlow{identity: extauth.OIDCIdentity{Subject: "subject-123"}}
	h.clients["work"] = client
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	client.tx = tx
	requestID, err := h.storeNativeOIDCTransaction("work", tx)
	if err != nil {
		t.Fatal(err)
	}
	callback := oidcRequest(http.MethodGet, "https://caslink.test/server/auth/oidc/work/callback?code=authorization-code&state="+url.QueryEscape(tx.State), "work")
	response := httptest.NewRecorder()
	h.Callback(response, callback)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Sign-in complete") {
		t.Fatalf("browser callback status=%d body=%s", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == h.authService.SessionCookieName("user") || cookie.Name == h.authService.SessionCookieName("admin") {
			t.Fatalf("native callback issued a browser account session cookie %q", cookie.Name)
		}
	}
	exchange := oidcRequest(http.MethodPost, "https://caslink.test/api/v1/server/auth/oidc/work/callback", "work")
	exchange.Body = io.NopCloser(strings.NewReader(`{"request_id":"` + requestID + `"}`))
	exchange.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.Callback(response, exchange)
	if response.Code != http.StatusOK {
		t.Fatalf("exchange status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Token == "" {
		t.Fatalf("native exchange response=%+v", result)
	}
	record, err := h.tokenService.ValidateToken(t.Context(), result.Data.Token)
	if err != nil || record.OwnerType != "user" || record.OwnerID != user.ID || record.Scope != "global" {
		t.Fatalf("native OIDC bearer token record=%+v err=%v", record, err)
	}
	response = httptest.NewRecorder()
	h.Callback(response, exchange)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("replayed exchange status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOIDCNativeLoginReturnsMFAChallengeWhenAccountRequiresIt(t *testing.T) {
	authHandler, authService, st := newAuthUserTestHandler(t)
	if err := authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client", AutoRegister: true}}
	h, err := NewOIDCHandler(authService, cfg, authHandler.renderer)
	if err != nil {
		t.Fatal(err)
	}
	h.SetTokenService(service.NewTokenService(st))
	h.SetAuditService(service.NewAuditService(st))
	user, err := authService.CreateExternalUser(t.Context(), "oidc:work", "subject-456", "mfa-user", "mfa@example.test", "MFA User", "user", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('user',?,'test-secret','active',1)`, user.ID); err != nil {
		t.Fatal(err)
	}
	client := &mockOIDCFlow{identity: extauth.OIDCIdentity{Subject: "subject-456", IDToken: "verified-id-token"}}
	h.clients["work"] = client
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	client.tx = tx
	requestID, err := h.storeNativeOIDCTransaction("work", tx)
	if err != nil {
		t.Fatal(err)
	}
	callback := oidcRequest(http.MethodGet, "https://caslink.test/server/auth/oidc/work/callback?code=authorization-code&state="+url.QueryEscape(tx.State), "work")
	callbackResponse := httptest.NewRecorder()
	h.Callback(callbackResponse, callback)
	if callbackResponse.Code != http.StatusOK {
		t.Fatalf("browser callback status=%d body=%s", callbackResponse.Code, callbackResponse.Body.String())
	}
	exchange := oidcRequest(http.MethodPost, "https://caslink.test/api/v1/server/auth/oidc/work/callback", "work")
	exchange.Body = io.NopCloser(strings.NewReader(`{"request_id":"` + requestID + `"}`))
	exchange.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.Callback(response, exchange)
	if response.Code != http.StatusOK {
		t.Fatalf("MFA exchange status=%d, want 200 after callback completion: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Requires2FA bool   `json:"requires_2fa"`
			Partial     string `json:"partial_token"`
			ExpiresIn   int    `json:"expires_in"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !result.Data.Requires2FA || result.Data.Partial == "" || result.Data.ExpiresIn != 300 {
		t.Fatalf("MFA challenge response=%+v", result)
	}
	userType, userID, _, err := authService.LookupPartialSession(t.Context(), result.Data.Partial)
	if err != nil || userType != "user" || userID != user.ID {
		t.Fatalf("partial session type=%q id=%d err=%v", userType, userID, err)
	}
}

func TestOIDCNativeFirstLoginWaitsForBrowserUsernameConfirmation(t *testing.T) {
	h := newOIDCTestHandler(t)
	if err := h.authService.CreatePrimaryAdmin(t.Context(), "steward", "SuperSecret123!", "admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.OIDC.Enabled = true
	h.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{
		Name: "work", Issuer: "https://idp.example.test", ClientID: "client", AutoRegister: true,
		ClaimsMapping: config.OIDCClaimsMapping{Email: "email", Username: "preferred_username"},
	}}
	client := &mockOIDCFlow{identity: extauth.OIDCIdentity{Subject: "new-subject", Claims: map[string]any{
		"email": "new-user@example.test", "preferred_username": "new-user", "email_verified": true,
	}}}
	h.clients["work"] = client
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	client.tx = tx
	requestID, err := h.storeNativeOIDCTransaction("work", tx)
	if err != nil {
		t.Fatal(err)
	}
	callback := oidcRequest(http.MethodGet, "https://caslink.test/server/auth/oidc/work/callback?code=authorization-code&state="+url.QueryEscape(tx.State), "work")
	response := httptest.NewRecorder()
	h.Callback(response, callback)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/external/username" {
		t.Fatalf("first-login callback status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var preAuthCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == oidcPreAuthCookie {
			preAuthCookie = cookie
		}
	}
	if preAuthCookie == nil {
		t.Fatal("first-login callback did not issue the short-lived browser pre-auth cookie")
	}
	confirmation := httptest.NewRequest(http.MethodPost, "https://caslink.test/server/auth/external/username", strings.NewReader("username=new-user&email=new-user%40example.test"))
	confirmation.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmation.AddCookie(preAuthCookie)
	response = httptest.NewRecorder()
	h.ExternalUsername(response, confirmation)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Sign-in complete") {
		t.Fatalf("username confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == h.authService.SessionCookieName("user") {
			t.Fatal("native first login unexpectedly issued a browser user session cookie")
		}
	}
	exchange := oidcRequest(http.MethodPost, "https://caslink.test/api/v1/server/auth/oidc/work/callback", "work")
	exchange.Body = io.NopCloser(strings.NewReader(`{"request_id":"` + requestID + `"}`))
	exchange.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.Callback(response, exchange)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"token"`) {
		t.Fatalf("first-login token exchange status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOIDCNativeExchangeRejectsExpiredAndMismatchedRequests(t *testing.T) {
	h := newOIDCTestHandler(t)
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	expiredID, err := h.storeNativeOIDCTransaction("work", tx)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.nativeLogins[expiredID].Expires = time.Now().Add(-time.Second)
	h.mu.Unlock()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/work/callback", strings.NewReader(`{"request_id":"`+expiredID+`"}`))
	response := httptest.NewRecorder()
	h.exchangeNativeOIDCLogin(response, request, "work")
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("expired request status=%d body=%s, want 400 INVALID_REQUEST", response.Code, response.Body.String())
	}

	tx, err = extauth.NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	requestID, err := h.storeNativeOIDCTransaction("work", tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h.claimNativeOIDCTransaction("work", tx.State); !ok {
		t.Fatal("native callback transaction could not be claimed")
	}
	if err := h.completeNativeOIDCLogin(requestID, map[string]any{"token": "secret"}); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/work/callback", strings.NewReader(`{"request_id":"`+requestID+`","code":"wrong"}`))
	response = httptest.NewRecorder()
	h.exchangeNativeOIDCLogin(response, request, "work")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("mismatched code status=%d body=%s", response.Code, response.Body.String())
	}
	h.mu.Lock()
	_, remains := h.nativeLogins[requestID]
	h.mu.Unlock()
	if remains {
		t.Fatal("mismatched one-time code did not consume the native transaction")
	}
}
