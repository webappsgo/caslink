package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

// configGETCase describes one Config*/AdminHelp GET handler under test.
type configGETCase struct {
	name    string
	path    string
	handler func(h *AdminHandler) http.HandlerFunc
}

func adminConfigGETCases() []configGETCase {
	return []configGETCase{
		{"ConfigSettings", "/server/admin/settings", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSettings }},
		{"ConfigBranding", "/server/admin/branding", func(h *AdminHandler) http.HandlerFunc { return h.ConfigBranding }},
		{"ConfigWeb", "/server/admin/web", func(h *AdminHandler) http.HandlerFunc { return h.ConfigWeb }},
		{"ConfigWebRobots", "/server/admin/web/robots", func(h *AdminHandler) http.HandlerFunc { return h.ConfigWebRobots }},
		{"ConfigWebSecurity", "/server/admin/web/security", func(h *AdminHandler) http.HandlerFunc { return h.ConfigWebSecurity }},
		{"ConfigWebWellKnown", "/server/admin/web/well-known", func(h *AdminHandler) http.HandlerFunc { return h.ConfigWebWellKnown }},
		{"ConfigSSL", "/server/admin/ssl", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSSL }},
		{"ConfigScheduler", "/server/admin/scheduler", func(h *AdminHandler) http.HandlerFunc { return h.ConfigScheduler }},
		{"ConfigEmail", "/server/admin/email", func(h *AdminHandler) http.HandlerFunc { return h.ConfigEmail }},
		{"ConfigLogs", "/server/admin/logs", func(h *AdminHandler) http.HandlerFunc { return h.ConfigLogs }},
		{"ConfigLogsAudit", "/server/admin/logs/audit", func(h *AdminHandler) http.HandlerFunc { return h.ConfigLogsAudit }},
		{"ConfigBackup", "/server/admin/backup", func(h *AdminHandler) http.HandlerFunc { return h.ConfigBackup }},
		{"ConfigMaintenance", "/server/admin/maintenance", func(h *AdminHandler) http.HandlerFunc { return h.ConfigMaintenance }},
		{"ConfigUpdates", "/server/admin/updates", func(h *AdminHandler) http.HandlerFunc { return h.ConfigUpdates }},
		{"ConfigInfo", "/server/admin/info", func(h *AdminHandler) http.HandlerFunc { return h.ConfigInfo }},
		{"ConfigMetrics", "/server/admin/metrics", func(h *AdminHandler) http.HandlerFunc { return h.ConfigMetrics }},
		{"ConfigSecurityAuth", "/server/admin/security/auth", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityAuth }},
		{"ConfigSecurityTokens", "/server/admin/security/tokens", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityTokens }},
		{"ConfigSecurityRateLimit", "/server/admin/security/rate-limit", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityRateLimit }},
		{"ConfigSecurityFirewall", "/server/admin/security/firewall", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityFirewall }},
		{"ConfigSecurityAllowlist", "/server/admin/security/allowlist", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityAllowlist }},
		{"ConfigSecurityAllowlistCheck", "/server/admin/security/allowlist/check", func(h *AdminHandler) http.HandlerFunc { return h.ConfigSecurityAllowlistCheck }},
		{"ConfigNetworkTor", "/server/admin/network/tor", func(h *AdminHandler) http.HandlerFunc { return h.ConfigNetworkTor }},
		{"ConfigNetworkGeoIP", "/server/admin/network/geoip", func(h *AdminHandler) http.HandlerFunc { return h.ConfigNetworkGeoIP }},
		{"ConfigNetworkBlocklists", "/server/admin/network/blocklists", func(h *AdminHandler) http.HandlerFunc { return h.ConfigNetworkBlocklists }},
		{"ConfigUsersInvites", "/server/admin/users/invites", func(h *AdminHandler) http.HandlerFunc { return h.ConfigUsersInvites }},
		{"ConfigOrgsInvites", "/server/admin/orgs/invites", func(h *AdminHandler) http.HandlerFunc { return h.ConfigOrgsInvites }},
		{"ConfigOrgsCreate", "/server/admin/orgs/create", func(h *AdminHandler) http.HandlerFunc { return h.ConfigOrgsCreate }},
		{"ConfigModerationUsers", "/server/admin/moderation/users", func(h *AdminHandler) http.HandlerFunc { return h.ConfigModerationUsers }},
		{"ConfigClusterNodes", "/server/admin/nodes", func(h *AdminHandler) http.HandlerFunc { return h.ConfigClusterNodes }},
		{"ConfigClusterAdd", "/server/admin/nodes/add", func(h *AdminHandler) http.HandlerFunc { return h.ConfigClusterAdd }},
		{"AdminHelp", "/server/admin/help", func(h *AdminHandler) http.HandlerFunc { return h.AdminHelp }},
	}
}

func TestAdminNavigationLinksOnlyToAvailableOrganizationInvitePage(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Orgs.Enabled = true
	cfg.Server.Orgs.Creation.Mode = "open"
	h := &AdminHandler{cfg: cfg, adminPath: "administration"}
	items := h.adminNav("", "en")
	inviteURL := "/server/administration/moderation/orgs/invites"
	helpURLFound := false
	for _, item := range items {
		if item.URL == inviteURL {
			t.Fatal("organization invite navigation is visible outside invite mode")
		}
		if item.URL == "/server/help" {
			helpURLFound = true
		}
	}
	if !helpURLFound {
		t.Fatal("admin help navigation does not point to the public help page")
	}

	cfg.Server.Orgs.Creation.Mode = "invite"
	for _, item := range h.adminNav("", "en") {
		if item.URL == inviteURL {
			return
		}
	}
	t.Fatal("organization invite navigation is missing in invite mode")
}

func TestConfigSSLSaveValidationErrorIsLocalized(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/ssl?lang=fr", strings.NewReader("enabled=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigSSLSave)).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "admin_config.invalid_form")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French SSL validation error %q missing: %s", want, response.Body.String())
	}
}

func TestConfigMetricsLokiSettingsMaskSecretsAndSaveWithoutJavaScript(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if err := config.SetSecretValue(h.configDir, "metrics.loki.token.push", "existing-private-token"); err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Metrics.Loki.URL = "https://logs.example.test/loki/api/v1/push"
	get := httptest.NewRequest(http.MethodGet, "/server/admin/metrics", nil)
	get.AddCookie(cookie)
	getResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigMetrics)).ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || strings.Contains(getResponse.Body.String(), "existing-private-token") || !strings.Contains(getResponse.Body.String(), `name="loki_push_token" value="xxxxx"`) {
		t.Fatalf("metrics page did not mask Loki credentials: status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	form := url.Values{
		"enabled": {"1"}, "root_enabled": {"1"}, "include_system": {"1"}, "include_runtime": {"1"},
		"loki_enabled": {"1"}, "loki_url": {"https://logs.example.test/loki/api/v1/push"}, "loki_tenant": {"tenant-a"},
		"loki_environment": {"production"}, "loki_push_token": {"replacement-token"},
		"loki_username": {""}, "loki_password": {""},
		"prometheus_token": {"xxxxx"}, "grafana_token": {"xxxxx"}, "loki_token": {"xxxxx"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/admin/metrics", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(cookie)
	postResponse := httptest.NewRecorder()
	h.ConfigMetricsSave(postResponse, post)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("metrics settings save status=%d body=%s", postResponse.Code, postResponse.Body.String())
	}
	if !h.cfg.Server.Metrics.Loki.Enabled || h.cfg.Server.Metrics.Loki.Tenant != "tenant-a" || h.cfg.Server.Metrics.Loki.Environment != "production" {
		t.Fatalf("saved Loki settings = %+v", h.cfg.Server.Metrics.Loki)
	}
	secret, found, err := config.GetSecretValue(h.configDir, "metrics.loki.token.push")
	if err != nil || !found || secret != "replacement-token" {
		t.Fatalf("saved Loki push token = %q, found=%t, err=%v", secret, found, err)
	}
}

func TestAdminWebPagesRenderNoJavaScriptFormsAndPreviews(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	cases := []struct {
		path string
		want []string
	}{
		{"/server/admin/web", []string{"Enable the /healthz alias", `name="csrf_token"`, "/web/robots"}},
		{"/server/admin/web/robots", []string{"Allow paths", "Deny paths", `<textarea`, `name="csrf_token"`}},
		{"/server/admin/web/security", []string{"Security contact email", "Expiration date", `type="date"`, `name="csrf_token"`}},
		{"/server/admin/web/well-known", []string{"Well-Known Resources", "/.well-known/security.txt", "Unsupported well-known paths return 404"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			switch tc.path {
			case "/server/admin/web":
				h.ConfigWeb(w, r)
			case "/server/admin/web/robots":
				h.ConfigWebRobots(w, r)
			case "/server/admin/web/security":
				h.ConfigWebSecurity(w, r)
			case "/server/admin/web/well-known":
				h.ConfigWebWellKnown(w, r)
			}
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("page %s missing %q", tc.path, want)
				}
			}
		})
	}
}

func TestAdminWebSavedMessagesRenderInLabelledCards(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	for _, page := range []struct {
		path    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{path: "/server/admin/web", handler: h.ConfigWeb},
		{path: "/server/admin/web/robots", handler: h.ConfigWebRobots},
		{path: "/server/admin/web/security", handler: h.ConfigWebSecurity},
	} {
		t.Run(page.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, page.path+"?saved=1", nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			page.handler(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.Contains(body, `class="section-card"`) || !strings.Contains(body, `role="status"`) || !strings.Contains(body, "Web settings saved.") {
				t.Fatalf("saved web settings feedback missing or unstructured: status=%d body=%s", response.Code, body)
			}
			pageTitle := strings.Index(body, `<h1 class="page-title">`)
			feedbackTitle := strings.Index(body, `<h2`)
			if pageTitle < 0 || feedbackTitle <= pageTitle {
				t.Fatal("saved feedback heading appears before the page title")
			}
		})
	}
}

func TestAdminWebWellKnownErrorsRenderInLabelledCards(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/web/well-known", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.webPageError(response, request, "/web/well-known", "invalid_form")
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `aria-labelledby="well-known-error-title"`) || !strings.Contains(body, `role="alert"`) {
		t.Fatalf("well-known error feedback missing or unstructured: status=%d body=%s", response.Code, body)
	}
}

func TestConfigGETHandlersUnauthenticatedRedirect(t *testing.T) {
	for _, tc := range adminConfigGETCases() {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := newAdminTestHandler(t)
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			w := httptest.NewRecorder()
			tc.handler(h)(w, r)
			if w.Code != http.StatusFound {
				t.Fatalf("%s: expected 302 unauthenticated, got %d", tc.name, w.Code)
			}
		})
	}
}

func TestConfigGETHandlersAuthenticatedRender(t *testing.T) {
	for _, tc := range adminConfigGETCases() {
		t.Run(tc.name, func(t *testing.T) {
			var h *AdminHandler
			var authService *service.AuthService
			if tc.name == "ConfigScheduler" {
				h, authService, _ = newAdminTestHandlerWithScheduler(t, true)
			} else {
				h, authService, _ = newAdminTestHandler(t)
			}
			cookie := seedAdminSession(t, h, authService)
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			tc.handler(h)(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("%s: expected 200, got %d: %s", tc.name, w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), `id="admin-navigation"`) || !strings.Contains(w.Body.String(), `id="main-content"`) {
				t.Fatalf("%s: expected rendered admin layout, got: %s", tc.name, w.Body.String())
			}
		})
	}
}

func TestConfigSettingsSavePersistsAndRedirects(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	h.configDir = t.TempDir()
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"address": {"0.0.0.0"}, "port": {"8443"}, "admin_path": {"administration"}, "admin_email": {"ops@caslink.test"}, "honor_sec_gpc": {"1"}, "honor_dnt": {"1"}, "clear_site_data_on_logout": {"1"}, "clear_site_data_on_account_delete": {"1"}, "clear_site_data_on_consent_withdrawal": {"1"}, "clear_site_data_execution_contexts": {"1"}, "allow_anonymous_creation": {"false"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSettingsSave(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "saved=1") {
		t.Fatalf("expected redirect with saved=1, got %q", loc)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "port_changed=1") {
		t.Fatalf("expected restart-required warning after port change, got %q", loc)
	}
	val, ok, err := st.GetConfigValue("server.port")
	if err != nil {
		t.Fatalf("GetConfigValue failed: %v", err)
	}
	if !ok || val != "8443" {
		t.Fatalf("expected server.port=8443 persisted, got %q (ok=%v)", val, ok)
	}
	val, ok, err = st.GetConfigValue("server.contact.admin.email")
	if err != nil || !ok || val != "ops@caslink.test" {
		t.Fatalf("expected canonical admin email key, got %q (ok=%v, err=%v)", val, ok, err)
	}
	val, ok, err = st.GetConfigValue("web.headers.honor_dnt")
	if err != nil || !ok || val != "true" {
		t.Fatalf("expected configured DNT setting, got %q (ok=%v, err=%v)", val, ok, err)
	}
	for _, key := range []string{"web.headers.clear_site_data_on_logout", "web.headers.clear_site_data_on_account_delete", "web.headers.clear_site_data_on_consent_withdrawal", "web.headers.clear_site_data_execution_contexts"} {
		if value, found, err := st.GetConfigValue(key); err != nil || !found || value != "true" {
			t.Errorf("expected %s=true, got %q (found=%v, err=%v)", key, value, found, err)
		}
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload persisted settings: %v", err)
	}
	if reloaded.Server.Port != 8443 || reloaded.Server.Address != "0.0.0.0" {
		t.Fatalf("settings drop-in was not applied: port=%d address=%q", reloaded.Server.Port, reloaded.Server.Address)
	}
	if !reloaded.Web.Headers.HonorSecGPC || !reloaded.Web.Headers.HonorDNT {
		t.Fatalf("privacy signal settings were not applied: %+v", reloaded.Web.Headers)
	}
	if !reloaded.Web.Headers.ClearSiteDataOnLogout || !reloaded.Web.Headers.ClearSiteDataOnAccountDelete || !reloaded.Web.Headers.ClearSiteDataOnConsentWithdrawal || !reloaded.Web.Headers.ClearSiteDataExecutionContexts {
		t.Fatalf("Clear-Site-Data settings were not applied: %+v", reloaded.Web.Headers)
	}
	if reloaded.Caslink.URL.AllowAnonymousCreation {
		t.Fatal("disabled anonymous URL creation was not persisted")
	}
}

func TestConfigSettingsSaveAppliesClearSiteDataWithoutRestart(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.configDir = t.TempDir()
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{
		"address": {h.cfg.Server.Address}, "port": {adminPortValue(h.cfg.Server.Port, h.cfg.Server.HTTPSPort)},
		"mode": {h.cfg.Server.Mode}, "fqdn": {h.cfg.Server.FQDN}, "admin_path": {h.cfg.Server.AdminPath},
		"admin_email": {h.cfg.Server.Contact.Admin.Email}, "honor_sec_gpc": {"1"}, "honor_dnt": {"0"},
		"allow_anonymous_creation":  {strconv.FormatBool(h.cfg.Caslink.URL.AllowAnonymousCreation)},
		"clear_site_data_on_logout": {"0"}, "clear_site_data_on_account_delete": {"1"},
		"clear_site_data_on_consent_withdrawal": {"1"}, "clear_site_data_execution_contexts": {"0"},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSettingsSave(w, r)
	if w.Code != http.StatusFound || strings.Contains(w.Header().Get("Location"), "restart_required=1") {
		t.Fatalf("Clear-Site-Data setting save status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	if h.cfg.Web.Headers.ClearSiteDataOnLogout || !h.cfg.Web.Headers.ClearSiteDataOnAccountDelete || !h.cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal || h.cfg.Web.Headers.ClearSiteDataExecutionContexts {
		t.Fatalf("runtime Clear-Site-Data settings = %+v", h.cfg.Web.Headers)
	}
}

func TestConfigSettingsRendersAnonymousCreationControl(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Server.Mode = "debug"
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSettings(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("settings status = %d: %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`name="csrf_token"`, `name="allow_anonymous_creation"`, `name="clear_site_data_on_logout"`, `name="clear_site_data_on_account_delete"`, `name="clear_site_data_on_consent_withdrawal"`, `name="clear_site_data_execution_contexts"`, `checked`, `value="debug"`, `>Debug</option>`, i18n.T("en", "admin.settings.anonymous_url_creation"), i18n.T("en", "admin.settings.anonymous_url_creation_help")} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("settings page is missing %q", want)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/admin/settings?lang=fr", nil)
	frenchRequest.AddCookie(cookie)
	frenchResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigSettings)).ServeHTTP(frenchResponse, frenchRequest)
	frenchBody := frenchResponse.Body.String()
	for _, want := range []string{
		`<h1 class="page-title">Paramètres du serveur</h1>`,
		`Général`,
		`<label for="settings-port">Port</label>`,
		`<input id="settings-port" type="text"`,
		`<label for="settings-address">Adresse</label>`,
		`<label for="settings-mode">Mode</label>`,
		`>Développement</option>`,
		`<label for="settings-fqdn">FQDN de référence</label>`,
		`<label for="settings-admin-path">Chemin d’administration</label>`,
		`<label for="settings-admin-email">`,
		`Panneau d’administration`,
		`>Enregistrer</button>`,
		`>Annuler</a>`,
	} {
		if !strings.Contains(frenchBody, want) {
			t.Errorf("localized settings page is missing %q", want)
		}
	}
	for _, unexpected := range []string{"Server Settings", "Admin Panel", "Save Settings", "Development", "URL segment for the admin panel"} {
		if strings.Contains(frenchBody, unexpected) {
			t.Errorf("localized settings page contains untranslated text %q", unexpected)
		}
	}
}

func TestConfigSettingsSaveRejectsInvalidAdminPathBeforeSaving(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"address": {"0.0.0.0"}, "port": {"8443"}, "admin_path": {"preferences"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSettingsSave(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "reserved route path") {
		t.Fatalf("expected inline admin-path validation error, got %d: %s", w.Code, w.Body.String())
	}
	if _, found, err := st.GetConfigValue("server.port"); err != nil || found {
		t.Fatalf("settings were partially persisted before validation: found=%v err=%v", found, err)
	}
}

func TestConfigSettingsSavePersistsAdminPathAndRestarts(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	configDir := t.TempDir()
	h.configDir = configDir
	restarted := make(chan struct{}, 1)
	h.SetRestartCallback(func() { restarted <- struct{}{} })
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"address": {"0.0.0.0"}, "port": {"8080"}, "admin_path": {"new-admin"}, "admin_email": {"ops@caslink.test"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSettingsSave(w, r)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "/server/new-admin/settings?saved=1") || !strings.Contains(w.Header().Get("Location"), "port_changed=1") || !strings.Contains(w.Header().Get("Location"), "restart_required=1") {
		t.Fatalf("expected redirect to new admin path with restart notice, got %d %q", w.Code, w.Header().Get("Location"))
	}
	reloaded, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("reload persisted configuration: %v", err)
	}
	if reloaded.Server.AdminPath != "new-admin" {
		t.Fatalf("reloaded admin path = %q, want new-admin", reloaded.Server.AdminPath)
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("admin-path update did not request a graceful restart")
	}
}

func TestConfigBrandingSavePersists(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"title": {"MySite"}, "theme": {"dark"}, "accent": {"#bd93f9"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/branding", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigBrandingSave(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	loaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload branding drop-in: %v", err)
	}
	if loaded.Server.Branding.Title != "MySite" || loaded.Web.UI.Theme != "dark" || loaded.Web.UI.Accent != "#bd93f9" {
		t.Fatalf("branding config after save = %#v / %#v", loaded.Server.Branding, loaded.Web.UI)
	}
}

func TestConfigSecurityAuthSavePersists(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"pwd_min_length": {"12"}, "pwd_max_age_days": {"30"}, "pwd_history_count": {"5"}, "session_timeout": {"7d"}, "totp_issuer": {"Caslink"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityAuthSave(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	val, ok, _ := st.GetConfigValue("security.pwd_min_length")
	if !ok || val != "12" {
		t.Fatalf("expected security.pwd_min_length=12 persisted, got %q (ok=%v)", val, ok)
	}
	for key, want := range map[string]string{"security.pwd_max_age_days": "30", "security.pwd_history_count": "5"} {
		if got, found, err := st.GetConfigValue(key); err != nil || !found || got != want {
			t.Errorf("%s = %q (found=%v, err=%v), want %q", key, got, found, err, want)
		}
	}
	if got, found, err := st.GetConfigValue("session.timeout"); err != nil || !found || got != "7d" {
		t.Fatalf("session.timeout=%q found=%v err=%v; want 7d", got, found, err)
	}
	if h.cfg.Server.Session.Admin.IdleTimeout != 7*24*60*60 || h.cfg.Server.Session.User.IdleTimeout != 7*24*60*60 {
		t.Fatalf("session idle timeouts were not applied to both roles: admin=%d user=%d", h.cfg.Server.Session.Admin.IdleTimeout, h.cfg.Server.Session.User.IdleTimeout)
	}
	user, err := authService.RegisterUser(t.Context(), "auth-policy-user", "auth-policy@example.test", "policy-original")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	if err := authService.ChangePassword(user.ID, "policy-new"); err != nil {
		t.Fatalf("ChangePassword failed after policy update: %v", err)
	}
	if err := authService.ChangePassword(user.ID, "policy-original"); !errors.Is(err, service.ErrPasswordRecentlyUsed) {
		t.Fatalf("password history was not applied to the active auth service: %v", err)
	}
}

func TestConfigSecurityAuthSaveRejectsInvalidSessionTimeout(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"session_timeout": {"0s"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityAuthSave(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("invalid timeout status=%d, want 200 with validation error", w.Code)
	}
	if _, found, err := st.GetConfigValue("session.timeout"); err != nil || found {
		t.Fatalf("invalid session timeout persisted: found=%v err=%v", found, err)
	}
}

func TestConfigSecurityAuthSaveRejectsWeakerCompliancePolicy(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	h.cfg.Server.Compliance.HIPAA = true
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"pwd_min_length": {"8"}, "pwd_max_age_days": {"0"}, "pwd_history_count": {"0"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityAuthSave(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected weaker compliance policy to be rejected, got %d: %s", w.Code, w.Body.String())
	}
	if _, found, err := st.GetConfigValue("security.pwd_min_length"); err != nil || found {
		t.Fatalf("weaker policy was persisted: found=%v err=%v", found, err)
	}
}

func TestConfigSecurityAuthSavesEditableLockoutPolicy(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"soft_lock_attempts": {"4"}, "soft_lock_window": {"10m"}, "soft_lock_duration": {"12m"}, "hard_lock_attempts": {"8"}, "hard_lock_window": {"45m"}, "hard_lock_duration": {"90m"}, "permanent_lock_attempts": {"12"}, "permanent_lock_window": {"20h"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityAuthSave(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d: %s", w.Code, w.Body.String())
	}
	for key, want := range map[string]string{"security.account_lockout.soft_lock_attempts": "4", "security.account_lockout.soft_lock_duration": "12m", "security.account_lockout.hard_lock_attempts": "8", "security.account_lockout.permanent_lock_attempts": "12"} {
		got, ok, err := st.GetConfigValue(key)
		if err != nil || !ok || got != want {
			t.Fatalf("%s=%q, ok=%v, err=%v; want %q", key, got, ok, err, want)
		}
	}
}

func TestConfigNetworkGeoIPSavePersists(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{
		"deny_countries": {"CN\nRU"}, "allow_countries": {"US,CA"},
		"unknown_behavior": {"block"}, "tor_behavior": {"allow"},
		"content_restrictions": {"UNKNOWN: url:welcome"}, "presets": {"custom: CN,RU"},
		"preset_name": {"reviewed"}, "preset_source": {"deny"},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/network/geoip", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigNetworkGeoIPSave(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	val, ok, err := st.GetConfigValue("server.geoip.policy")
	if err != nil || !ok || !strings.Contains(val, `"unknown_behavior":"block"`) || !strings.Contains(val, `"reviewed":["CN","RU"]`) {
		t.Fatalf("unexpected persisted GeoIP policy %q (ok=%v, err=%v)", val, ok, err)
	}
}

func TestConfigNetworkBlocklistsSavePersistsCanonicalSettings(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"enabled": {"false"}, "auto_update": {"true"}, "policy_action": {"drop"}, "reject_message": {"Blocked by policy"}, "log_blocked": {"true"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/network/blocklists", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigNetworkBlocklistsSave(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	policy := h.cfg.Server.Security.Blocklists
	if policy.Enabled || !policy.AutoUpdate || policy.Action != "drop" || policy.RejectMessage != "Blocked by policy" || !policy.LogBlocked {
		t.Fatalf("unexpected saved blocklist settings: %+v", policy)
	}
	data, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"blocklists:", "enabled: false", "auto_update: true", "action: drop", "reject_message: Blocked by policy", "log_blocked: true"} {
		if !strings.Contains(string(data), key) {
			t.Errorf("persisted security configuration missing %q: %s", key, data)
		}
	}
}

func TestConfigNetworkBlocklistsPageUsesCanonicalSettingsAndNoJSForms(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/network/blocklists", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigNetworkBlocklists(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	for _, want := range []string{"Blocklists enabled", `action="/server/admin/network/blocklists/update"`, `action="/server/admin/network/blocklists/sources"`, `name="csrf_token"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("blocklist page missing %q", want)
		}
	}
	body := w.Body.String()
	if !strings.Contains(body, `class="section-card" aria-labelledby="blocklists-details"`) || !strings.Contains(body, `class="section-card" aria-labelledby="blocklists-settings"`) {
		t.Fatal("blocklist details and settings must be labelled section cards")
	}
	if strings.Contains(body, `<article class="section-card"`) {
		t.Fatal("blocklist source articles must not create cards nested inside the sources card")
	}
}

func TestBlocklistSizeUsesSharedHumanReadableFormatter(t *testing.T) {
	if got := blocklistSize("en", 1536); got != "1.5 kilobytes" {
		t.Fatalf("blocklistSize(en, 1536) = %q, want %q", got, "1.5 kilobytes")
	}
}

func TestConfigSecurityRateLimitSavePersists(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"limit.global_burst": {"400"}}
	for _, field := range rateLimitFormFields(config.DefaultConfig().RateLimit) {
		form.Set("limit."+field.path, strconv.Itoa(field.value))
	}
	form.Set("limit.read.requests", "200")
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/rate-limit", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityRateLimitSave(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	data, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "requests: 200") || h.cfg.RateLimit.Read.Requests != 200 {
		t.Fatalf("expected canonical limit config persisted and applied, err=%v, config=%s", err, data)
	}
	_ = st
}

func TestConfigSecurityFirewallAndAllowlistSaveRedirect(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"blocked_ips": {"1.2.3.4"}, "blocked_countries": {"KP"}, "ip_block_first_duration": {"1h"}, "ip_block_max_duration": {"24h"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/security/firewall", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigSecurityFirewallSave(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("firewall save: expected 302, got %d", w.Code)
	}

	form2 := url.Values{"cidr": {"127.0.0.1"}, "note": {"test host"}}
	r2 := httptest.NewRequest(http.MethodPost, "/server/admin/security/allowlist", strings.NewReader(form2.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.AddCookie(cookie)
	w2 := httptest.NewRecorder()
	h.ConfigSecurityAllowlistSave(w2, r2)
	if w2.Code != http.StatusSeeOther {
		t.Fatalf("allowlist save: expected 303, got %d", w2.Code)
	}
	entries, err := h.loadAllowlistEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("allowlist entries = %+v, err=%v", entries, err)
	}
	router := chi.NewRouter()
	router.Post("/server/admin/security/allowlist/{id}/delete", h.ConfigSecurityAllowlistDeletePageAction)
	deleteRequest := httptest.NewRequest(http.MethodPost, "/server/admin/security/allowlist/"+entries[0].ID+"/delete", nil)
	deleteRequest.AddCookie(cookie)
	deleteResponse := httptest.NewRecorder()
	router.ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusSeeOther {
		t.Fatalf("allowlist delete: expected 303, got %d: %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	entries, err = h.loadAllowlistEntries()
	if err != nil || len(entries) != 0 {
		t.Fatalf("allowlist entries after delete = %+v, err=%v", entries, err)
	}
}

func TestConfigSecurityAllowlistCheckRendersMatchWithoutRedirect(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	create := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7","description":"monitor"}`))
	create.AddCookie(cookie)
	created := httptest.NewRecorder()
	h.APIAllowlist(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create allowlist entry status = %d, body=%s", created.Code, created.Body.String())
	}

	form := url.Values{"ip": {"192.0.2.7"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/allowlist/check", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	router := chi.NewRouter()
	router.Post("/server/admin/security/allowlist/check", h.ConfigSecurityAllowlistCheck)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "192.0.2.7/32") || !strings.Contains(response.Body.String(), "monitor") || strings.Contains(response.Body.String(), `inputmode="numeric"`) {
		t.Fatalf("allowlist check response = %d, body=%s", response.Code, response.Body.String())
	}
}

func TestConfigMaintenanceSaveAndUpdatesActionRedirect(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"enabled": {"true"}, "message": {"down for maintenance"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/maintenance", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigMaintenanceSave(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("maintenance save: expected 302, got %d", w.Code)
	}

	form2 := url.Values{"action": {"channel"}, "update.branch": {"beta"}, "update.defer_days": {"30"}, "update.auto_install": {"on"}, "update.cli_min_version": {"1.2.0"}, "update.agent_min_version": {"2.0.0"}}
	r2 := httptest.NewRequest(http.MethodPost, "/server/admin/updates", strings.NewReader(form2.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.AddCookie(cookie)
	w2 := httptest.NewRecorder()
	h.ConfigUpdatesAction(w2, r2)
	if w2.Code != http.StatusFound {
		t.Fatalf("updates action: expected 302, got %d", w2.Code)
	}
	if h.cfg.Server.Update.Branch != "beta" || !h.cfg.Server.Update.AutoInstall || h.cfg.Server.Update.DeferDays != 30 {
		t.Fatalf("update settings not applied in memory: %+v", h.cfg.Server.Update)
	}
	area, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read persisted update settings: %v", err)
	}
	for _, want := range []string{"branch: beta", "auto_install: true", "defer_days: 30", "cli_min_version: 1.2.0", "agent_min_version: 2.0.0"} {
		if !strings.Contains(string(area), want) {
			t.Errorf("persisted update settings %q missing %q", area, want)
		}
	}
	loaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload persisted update settings: %v", err)
	}
	if got := loaded.Server.Update; got.Branch != "beta" || !got.AutoInstall || got.DeferDays != 30 || got.CLIMinVersion != "1.2.0" || got.AgentMinVersion != "2.0.0" {
		t.Fatalf("reloaded update settings = %+v", got)
	}
}

func TestConfigUpdatesPageUsesLocaleAndEscapesCheckResult(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/updates?result=update_available:%3Cscript%3E", nil)
	r.Header.Set("Accept-Language", "fr")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigUpdates)).ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("localized updates page: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{"Mises à jour", "Rechercher des mises à jour", "Mise à jour disponible : &lt;script&gt;", "Saisissez UPDATE pour appliquer", "Appliquer la mise à jour", "Ignorer cette version", `name="csrf_token"`, `<form method="post"`} {
		if !strings.Contains(body, want) {
			t.Errorf("localized updates page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>") {
		t.Fatal("untrusted update result rendered as HTML")
	}
}

func TestConfigUpdatesPageLocalizesActionMessages(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	localized := i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			h.ConfigUpdatesAction(w, r)
			return
		}
		h.ConfigUpdates(w, r)
	}))

	for _, test := range []struct {
		name string
		path string
		want string
	}{
		{name: "applying", path: "/server/admin/updates?result=applied", want: "La version préparée est en cours d’application."},
		{name: "dismissed", path: "/server/admin/updates?result=dismissed", want: "La mise à jour a été ignorée pour ce compte."},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, test.path, nil)
			r.Header.Set("Accept-Language", "fr")
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			localized.ServeHTTP(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), test.want) {
				t.Fatalf("localized update %s response = %d %q", test.name, w.Code, w.Body.String())
			}
		})
	}

	form := url.Values{"action": {"apply"}, "confirm": {"wrong"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/updates", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "fr")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	localized.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Saisissez UPDATE pour confirmer l’application de la version préparée.") {
		t.Fatalf("localized apply confirmation response = %d %q", w.Code, w.Body.String())
	}
}

func TestConfigBackupActionStartsConfirmedOnlineRestore(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	called := false
	ctx := WithBackupRestoreCallback(context.Background(), func(_ context.Context, name, password, scheduledPassword string) error {
		called = true
		if name != "backup.tar.gz" || password != "secret" || scheduledPassword != "" {
			t.Fatalf("restore callback args = %q, %q, %q", name, password, scheduledPassword)
		}
		return nil
	})
	r := httptest.NewRequest(http.MethodPost, "/server/admin/backup/restore?lang=fr", strings.NewReader("backup_file=backup.tar.gz&password=secret&confirm=RESTORE"))
	r = r.WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigBackupRestore)).ServeHTTP(w, r)
	if w.Code != http.StatusAccepted || !called || !strings.Contains(w.Body.String(), `lang="fr"`) || !strings.Contains(w.Body.String(), i18n.T("fr", "admin.backup.restore_started_title")) || !strings.Contains(w.Body.String(), i18n.T("fr", "admin.backup.restore_started_message")) || strings.Contains(w.Body.String(), "Restore started") {
		t.Fatalf("restore response = %d, callback=%t, body=%s", w.Code, called, w.Body.String())
	}
}

func TestConfigBackupActionRequiresScheduledPasswordForEncryptedRestore(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	called := false
	ctx := WithBackupRestoreCallback(context.Background(), func(context.Context, string, string, string) error {
		called = true
		return nil
	})
	r := httptest.NewRequest(http.MethodPost, "/server/admin/backup/restore", strings.NewReader("backup_file=backup.tar.gz.enc&password=archive&confirm=RESTORE"))
	r = r.WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigBackupRestore(w, r)
	if w.Code != http.StatusOK || called || !strings.Contains(w.Body.String(), "scheduled-backup password") {
		t.Fatalf("encrypted restore without scheduled password status=%d callback=%t body=%s", w.Code, called, w.Body.String())
	}
}

func TestConfigBackupPageProvidesNoJavaScriptRestoreAndPasswordForms(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Backup = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Backup, "caslink_backup_2026-12-02.tar.gz"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/backup", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigBackup(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("backup page status = %d, body=%s", w.Code, w.Body.String())
	}
	for _, want := range []string{`name="action" value="set_password"`, `action="/server/admin/backup/restore"`, `name="csrf_token"`, `name="confirm"`, `name="scheduled_backup_password"`, `Type RESTORE`, `7 bytes`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("backup page missing %q", want)
		}
	}
}

func TestConfigBackupActionAuditsVerifiedMetadata(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	dataDir, backupDir := t.TempDir(), t.TempDir()
	h.cfg.Paths.Data = dataDir
	h.cfg.Paths.Backup = backupDir
	h.cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	if err := os.WriteFile(filepath.Join(h.configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "manual_backup_secret", "sensitive-value", 4, "2026-12-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"backup"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/backup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigBackupAction(w, r)
	if w.Code != http.StatusFound {
		var failure string
		_ = st.ServerDB.QueryRow(`SELECT details FROM audit_log WHERE action IN ('backup.failed','backup.skipped_disk_full') ORDER BY id DESC LIMIT 1`).Scan(&failure)
		t.Fatalf("backup action status=%d body=%s failure=%s", w.Code, w.Body.String(), failure)
	}
	archives, err := os.ReadDir(backupDir)
	if err != nil || len(archives) != 1 {
		t.Fatalf("backup archives=%d err=%v", len(archives), err)
	}
	secrets, err := backup.ReadAppSecrets(filepath.Join(backupDir, archives[0].Name()), "")
	if err != nil || secrets["manual_backup_secret"].Value != "sensitive-value" {
		t.Fatalf("manual backup application secret=%+v err=%v", secrets["manual_backup_secret"], err)
	}
	var action, resource, details string
	if err := st.ServerDB.QueryRow(`SELECT action, target_type || ':' || target_id, details FROM audit_log WHERE action='backup.created' ORDER BY id DESC LIMIT 1`).Scan(&action, &resource, &details); err != nil {
		t.Fatalf("read backup creation audit event: %v", err)
	}
	for _, want := range []string{"filename=caslink_backup_", "size=", "encrypted=false", "verification=passed", "created_by=steward"} {
		if !strings.Contains(details, want) {
			t.Errorf("backup creation audit details %q missing %q", details, want)
		}
	}
	if action != "backup.created" || !strings.HasPrefix(resource, "backup:caslink_backup_") {
		t.Errorf("unexpected backup creation audit event: action=%q resource=%q", action, resource)
	}
}

func TestConfigBackupActionStoresEncryptionPasswordInSecrets(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"action": {"set_password"}, "password": {"secret-value"}, "password_confirm": {"secret-value"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/backup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigBackupAction(w, r)
	if w.Code != http.StatusSeeOther || !h.cfg.Server.Backup.Encryption.Enabled {
		t.Fatalf("password save response = %d, enabled=%t, body=%s", w.Code, h.cfg.Server.Backup.Encryption.Enabled, w.Body.String())
	}
	secret, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
	if err != nil || !found || !strings.HasPrefix(secret, "enc:v1:") {
		t.Fatalf("stored backup password = %q, found=%t, error=%v", secret, found, err)
	}
	key, err := h.authKey()
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := config.DecryptSecretValue(key, secret)
	if err != nil || plaintext != "secret-value" {
		t.Fatalf("decrypted backup password = %q, error=%v", plaintext, err)
	}
}

func TestConfigClusterJoinTokenLifecycle(t *testing.T) {
	// Generate → the plaintext node_ join token is shown exactly once in the
	// reveal box (never in a redirect/URL) and appears in the list; Revoke → the
	// pending token is removed. Exercises the real ClusterService wiring behind
	// the direct /cluster admin pages (PART 34).
	h, authService, _ := clusterLifecycleHandler(t)
	cookie := seedAdminSession(t, h, authService)

	// Generate a join token (empty action defaults to generate).
	form := url.Values{"action": {"generate"}, "hostname": {"node-b.example.com"}, "label": {"eu-west-1"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/add", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigClusterAddAction(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/admin/nodes/add?status=token" {
		t.Fatalf("generate: status/location = %d/%q, want one-time reveal redirect", w.Code, w.Header().Get("Location"))
	}
	var tokenCookie *http.Cookie
	for _, setCookie := range w.Result().Cookies() {
		if setCookie.Name == clusterJoinTokenDeliveryCookie {
			tokenCookie = setCookie
		}
	}
	if tokenCookie == nil || tokenCookie.Value == "" {
		t.Fatal("generate: one-time token delivery cookie is missing")
	}
	revealRequest := httptest.NewRequest(http.MethodGet, "/server/admin/nodes/add?status=token", nil)
	revealRequest.AddCookie(cookie)
	revealRequest.AddCookie(tokenCookie)
	reveal := httptest.NewRecorder()
	h.ConfigClusterAdd(reveal, revealRequest)
	if reveal.Code != http.StatusOK {
		t.Fatalf("reveal: expected 200, got %d", reveal.Code)
	}
	body := reveal.Body.String()
	if !strings.Contains(body, `action="/server/admin/nodes/add/join"`) || !strings.Contains(body, `name="primary_url"`) {
		t.Fatalf("join form does not follow the declared no-JavaScript route: %s", body)
	}
	if !strings.Contains(body, tokenCookie.Value) {
		t.Fatalf("generate: reveal box should contain the node_ join token")
	}
	if !strings.Contains(body, "eu-west-1") {
		t.Fatalf("generate: token list should show the label")
	}

	// The list must show exactly one pending token.
	toks, err := h.clusterService.ListJoinTokens(r.Context(), 50)
	if err != nil {
		t.Fatalf("ListJoinTokens failed: %v", err)
	}
	if len(toks) != 1 || toks[0].Status() != "pending" {
		t.Fatalf("expected 1 pending token, got %+v", toks)
	}

	// Revoke the pending token.
	revForm := url.Values{"action": {"revoke"}, "token_id": {toks[0].ID}}
	r2 := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/add", strings.NewReader(revForm.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.AddCookie(cookie)
	w2 := httptest.NewRecorder()
	h.ConfigClusterAddAction(w2, r2)
	if w2.Code != http.StatusSeeOther {
		t.Fatalf("revoke: expected 303, got %d", w2.Code)
	}
	after, _ := h.clusterService.ListJoinTokens(r2.Context(), 50)
	if len(after) != 0 {
		t.Fatalf("expected 0 tokens after revoke, got %d", len(after))
	}
}

func TestConfigSecurityTokensLifecycle(t *testing.T) {
	// Revoke uses the declared per-token no-JavaScript action; creation stays on
	// the profile token flow rather than an unlisted security-page action.
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	adminRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	adminRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(adminRequest)
	if admin == nil {
		t.Fatal("expected admin from session")
	}
	if _, err := h.tokenService.CreateToken(t.Context(), admin.ID, "admin", "ci-cd", []string{"read-write"}, nil); err != nil {
		t.Fatalf("create token fixture: %v", err)
	}

	// The listing page should show the token but never the plaintext again.
	rl := httptest.NewRequest(http.MethodGet, "/server/admin/security/tokens", nil)
	rl.AddCookie(cookie)
	wl := httptest.NewRecorder()
	h.ConfigSecurityTokens(wl, rl)
	if wl.Code != http.StatusOK {
		t.Fatalf("list: expected 200, got %d", wl.Code)
	}
	if strings.Contains(wl.Body.String(), "shown only once") {
		t.Fatalf("list: plaintext reveal box must not appear on a plain GET")
	}
	if strings.Contains(wl.Body.String(), `action="/server/admin/security/tokens"`) {
		t.Fatalf("list: page must not mount an undeclared token creation action")
	}
	confirmation := i18n.T("en", "admin_config.ui.revoke_token_confirm")
	if !strings.Contains(wl.Body.String(), `data-confirm="`+confirmation+`"`) {
		t.Fatal("list: revoke confirmation is missing or not localized")
	}
	if strings.Contains(wl.Body.String(), `name="csrf_token" value="`+confirmation+`"`) {
		t.Fatal("list: revoke confirmation was rendered as the CSRF token")
	}

	// Look up the created token ID via the service to drive a revoke.
	toks, err := h.tokenService.ListTokens(t.Context(), "admin", admin.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("expected 1 token, got %d (err=%v)", len(toks), err)
	}

	// Revoke it.
	rr := httptest.NewRequest(http.MethodPost, "/server/admin/security/tokens/"+strconv.FormatInt(toks[0].ID, 10)+"/revoke", nil)
	rr.AddCookie(cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("id", strconv.FormatInt(toks[0].ID, 10))
	rr = rr.WithContext(context.WithValue(rr.Context(), chi.RouteCtxKey, ctx))
	wr := httptest.NewRecorder()
	h.ConfigSecurityTokensAction(wr, rr)
	if wr.Code != http.StatusSeeOther {
		t.Fatalf("revoke: expected 303, got %d", wr.Code)
	}
	after, _ := h.tokenService.ListTokens(t.Context(), "admin", admin.ID)
	if len(after) != 0 {
		t.Fatalf("revoke: expected 0 tokens, got %d", len(after))
	}
}

func TestConfigSecurityTokensRotationReminderAndAction(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	h.tokenService.SetExpiryPolicy(30*24*time.Hour, 60*24*time.Hour, 30*24*time.Hour)
	adminRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	adminRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(adminRequest)
	if admin == nil {
		t.Fatal("expected admin from session")
	}
	if _, err := h.tokenService.CreateAPIToken(t.Context(), admin.ID, "admin", "default-token", []string{"read"}, nil); err != nil {
		t.Fatalf("create token fixture: %v", err)
	}
	tokens, err := h.tokenService.ListTokens(t.Context(), "admin", admin.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ExpiresAt == nil {
		t.Fatalf("created tokens = %+v, err = %v; want default expiry", tokens, err)
	}

	old := time.Now().UTC().Add(-31 * 24 * time.Hour)
	if _, err := h.store.UsersDB.ExecContext(t.Context(), "UPDATE tokens SET created_at=? WHERE id=?", old, tokens[0].ID); err != nil {
		t.Fatal(err)
	}
	listRequest := httptest.NewRequest(http.MethodGet, "/server/admin/security/tokens", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	h.ConfigSecurityTokens(listResponse, listRequest)
	if !strings.Contains(listResponse.Body.String(), "Rotate API token") {
		t.Fatal("token older than rotation_reminder did not show a rotation notice")
	}
	if !strings.Contains(listResponse.Body.String(), "/security/tokens/"+strconv.FormatInt(tokens[0].ID, 10)+"/rotate") {
		t.Fatal("token row did not expose its declared rotation action")
	}
	rotateRequest := httptest.NewRequest(http.MethodPost, "/server/admin/security/tokens/"+strconv.FormatInt(tokens[0].ID, 10)+"/rotate", nil)
	rotateRequest.AddCookie(cookie)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("id", strconv.FormatInt(tokens[0].ID, 10))
	rotateRequest = rotateRequest.WithContext(context.WithValue(rotateRequest.Context(), chi.RouteCtxKey, ctx))
	rotateResponse := httptest.NewRecorder()
	h.ConfigSecurityTokensAction(rotateResponse, rotateRequest)
	if rotateResponse.Code != http.StatusOK || !strings.Contains(rotateResponse.Body.String(), "shown only once") || !strings.Contains(rotateResponse.Body.String(), "adm_") {
		t.Fatalf("rotate response = %d: %s", rotateResponse.Code, rotateResponse.Body.String())
	}
}

func TestConfigEmailSaveAndTestNoAdminEmail(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	form := url.Values{"smtp_host": {"smtp.caslink.test"}, "smtp_port": {"587"}, "smtp_tls": {"auto"}, "smtp_username": {"mailer"}, "smtp_password": {"test-only-password"}, "from_email": {"mailer@caslink.test"}, "from_name": {"Caslink Mailer"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/email", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigEmailSave(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("email save: expected 302, got %d", w.Code)
	}
	val, ok, _ := st.GetConfigValue("server.notifications.email.smtp.host")
	if !ok || val != "smtp.caslink.test" {
		t.Fatalf("expected SMTP host persisted, got %q (ok=%v)", val, ok)
	}
	area, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(area), "host: smtp.caslink.test") || !strings.Contains(string(area), "tls: auto") || !strings.Contains(string(area), "email: mailer@caslink.test") || strings.Contains(string(area), "test-only-password") {
		t.Fatalf("notification area file does not contain saved SMTP settings:\n%s", area)
	}
	secret, err := os.ReadFile(filepath.Join(h.configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secret), "test-only-password") {
		t.Fatal("SMTP password was not stored in the protected secrets file")
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload SMTP configuration: %v", err)
	}
	if reloaded.Server.Notifications.Email.SMTP.Host != "smtp.caslink.test" || reloaded.Server.Notifications.Email.SMTP.TLS != "auto" || reloaded.Server.Notifications.Email.SMTP.Password != "test-only-password" || reloaded.Server.Notifications.Email.From.Email != "mailer@caslink.test" {
		t.Fatal("saved SMTP settings did not survive a config reload")
	}

	// ConfigEmailTest with no admin contact email configured should not
	// attempt a real SMTP connection; it should redirect/render safely.
	r2 := httptest.NewRequest(http.MethodPost, "/server/admin/email/test", nil)
	r2.AddCookie(cookie)
	w2 := httptest.NewRecorder()
	h.ConfigEmailTest(w2, r2)
	if w2.Code != http.StatusFound && w2.Code != http.StatusOK {
		t.Fatalf("email test: expected 200 or 302, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestAPIConfigEmailTestUsesBearerAdminAndHidesSMTPErrors(t *testing.T) {
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_PORT", "1")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("SMTP_TLS", "none")
	h, authService, st := newAdminTestHandler(t)
	seedAdminSession(t, h, authService)
	var adminID int64
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM admins LIMIT 1`).Scan(&adminID); err != nil {
		t.Fatalf("load admin ID: %v", err)
	}
	request := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/test", nil), &service.TokenRecord{OwnerType: "admin", OwnerID: adminID})
	response := httptest.NewRecorder()
	h.ConfigEmailTest(response, request)
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), i18n.T("en", "admin_config.email_test_failed")) {
		t.Fatalf("SMTP failure response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "SMTP") || strings.Contains(response.Body.String(), "smtp") {
		t.Fatalf("SMTP details leaked in API response: %s", response.Body.String())
	}

	request = withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/email/test", nil), &service.TokenRecord{OwnerType: "user", OwnerID: adminID})
	response = httptest.NewRecorder()
	h.ConfigEmailTest(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("non-admin token response = %d, want 401: %s", response.Code, response.Body.String())
	}
}

// --- JSON API handlers ---

func TestAPIConfigReadEndpointsReturnOK(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)

	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"APIConfigSettings", h.APIConfigSettings},
		{"APIConfigBranding", h.APIConfigBranding},
		{"APIConfigInfo", h.APIConfigInfo},
		{"APIConfigScheduler", h.APIConfigScheduler},
		{"APIConfigMaintenance", h.APIConfigMaintenance},
		{"APIConfigNetworkTor", h.APIConfigNetworkTor},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/x", nil)
			w := httptest.NewRecorder()
			tc.handler(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("%s: expected 200, got %d: %s", tc.name, w.Code, w.Body.String())
			}
			if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
				t.Fatalf("%s: expected JSON content type, got %q", tc.name, ct)
			}
		})
	}
}

func TestAPIConfigSettingsSaveValidAndInvalidJSON(t *testing.T) {
	h, _, st := newAdminTestHandler(t)

	// Valid JSON body saves and returns ok:true.
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/settings", strings.NewReader(`{"address":"1.2.3.4","honor_dnt":"yes","clear_site_data_on_logout":"false","clear_site_data_on_account_delete":"false","clear_site_data_on_consent_withdrawal":"false","clear_site_data_execution_contexts":"true","allow_anonymous_creation":"false"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIConfigSettingsSave(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var ok struct {
		OK   bool `json:"ok"`
		Data struct {
			Saved bool `json:"saved"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ok); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !ok.OK || !ok.Data.Saved {
		t.Fatalf("expected ok:true, data.saved:true, got %s", w.Body.String())
	}
	val, found, _ := st.GetConfigValue("server.address")
	if !found || val != "1.2.3.4" {
		t.Fatalf("expected server.address=1.2.3.4 persisted, got %q (found=%v)", val, found)
	}
	val, found, _ = st.GetConfigValue("web.headers.honor_dnt")
	if !found || val != "true" {
		t.Fatalf("expected web.headers.honor_dnt=true persisted, got %q (found=%v)", val, found)
	}
	for key, want := range map[string]string{"web.headers.clear_site_data_on_logout": "false", "web.headers.clear_site_data_on_account_delete": "false", "web.headers.clear_site_data_on_consent_withdrawal": "false", "web.headers.clear_site_data_execution_contexts": "true"} {
		if value, exists, err := st.GetConfigValue(key); err != nil || !exists || value != want {
			t.Errorf("persisted %s = %q (found=%v, err=%v), want %q", key, value, exists, err, want)
		}
	}
	val, found, _ = st.GetConfigValue("caslink.url.allow_anonymous_creation")
	if !found || val != "false" {
		t.Fatalf("expected caslink.url.allow_anonymous_creation=false persisted, got %q (found=%v)", val, found)
	}

	// Invalid JSON body returns 400 INVALID_JSON.
	r2 := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/settings", strings.NewReader(`{not-json`))
	r2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	h.APIConfigSettingsSave(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w2.Code, w2.Body.String())
	}
	var errBody struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if errBody.OK || errBody.Error != "INVALID_JSON" {
		t.Fatalf("expected ok:false error:INVALID_JSON, got %s", w2.Body.String())
	}
}

func TestAPIConfigSettingsIncludesAnonymousCreationSetting(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	w := httptest.NewRecorder()
	h.APIConfigSettings(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/settings", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("settings API status = %d: %s", w.Code, w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			AllowAnonymousCreation           bool `json:"allow_anonymous_creation"`
			ClearSiteDataOnLogout            bool `json:"clear_site_data_on_logout"`
			ClearSiteDataOnAccountDelete     bool `json:"clear_site_data_on_account_delete"`
			ClearSiteDataOnConsentWithdrawal bool `json:"clear_site_data_on_consent_withdrawal"`
			ClearSiteDataExecutionContexts   bool `json:"clear_site_data_execution_contexts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode settings API response: %v", err)
	}
	if !response.OK || !response.Data.AllowAnonymousCreation || !response.Data.ClearSiteDataOnLogout || !response.Data.ClearSiteDataOnAccountDelete || !response.Data.ClearSiteDataOnConsentWithdrawal || response.Data.ClearSiteDataExecutionContexts {
		t.Fatalf("admin setting defaults are missing or incorrect: %s", w.Body.String())
	}
}

func TestAPIConfigSettingsSaveValidatesAdminPath(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/settings", strings.NewReader(`{"admin_path":"preferences"}`))
	w := httptest.NewRecorder()
	h.APIConfigSettingsSave(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "INVALID_ADMIN_PATH") {
		t.Fatalf("expected invalid admin path error, got %d: %s", w.Code, w.Body.String())
	}
	if _, found, err := st.GetConfigValue("server.admin_path"); err != nil || found {
		t.Fatalf("invalid admin path was persisted: found=%v err=%v", found, err)
	}

	r2 := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/settings", strings.NewReader(`{"admin_path":"new-admin"}`))
	w2 := httptest.NewRecorder()
	h.APIConfigSettingsSave(w2, r2)
	compact := compactJSONForTest(t, w2.Body.String())
	if w2.Code != http.StatusOK || !strings.Contains(compact, `"restart_required":true`) || !strings.Contains(compact, `"new_admin_path":"new-admin"`) {
		t.Fatalf("expected successful reload response, got %d: %s", w2.Code, w2.Body.String())
	}
	if value, found, err := st.GetConfigValue("server.admin_path"); err != nil || !found || value != "new-admin" {
		t.Fatalf("admin path wasn't persisted: value=%q found=%v err=%v", value, found, err)
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil || reloaded.Server.AdminPath != "new-admin" {
		t.Fatalf("admin path drop-in did not reload: config=%+v err=%v", reloaded.Server.AdminPath, err)
	}
}

func TestAPIConfigBrandingSaveValidAndInvalidJSON(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/branding", strings.NewReader(`{"title":"NewName","theme":"light"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIConfigBrandingSave(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	loaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload branding drop-in: %v", err)
	}
	if loaded.Server.Branding.Title != "NewName" || loaded.Web.UI.Theme != "light" {
		t.Fatalf("branding config after API save = %#v / %#v", loaded.Server.Branding, loaded.Web.UI)
	}

	r2 := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/branding", strings.NewReader(`[[[`))
	r2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	h.APIConfigBrandingSave(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w2.Code)
	}
}

func TestAPIConfigMaintenanceSaveValidAndInvalidJSON(t *testing.T) {
	h, _, st := newAdminTestHandler(t)

	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/maintenance", strings.NewReader(`{"enabled":"true","message":"brb"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIConfigMaintenanceSave(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	val, found, _ := st.GetConfigValue("maintenance.message")
	if !found || val != "brb" {
		t.Fatalf("expected maintenance.message=brb persisted, got %q (found=%v)", val, found)
	}

	r2 := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/maintenance", strings.NewReader(`notjson`))
	r2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	h.APIConfigMaintenanceSave(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w2.Code)
	}
}

func TestConfigLogsAuditRendersSeededEvents(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	if err := h.auditService.RecordEvent(t.Context(), nil, "admin", "test.event", "resource", "details here", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("RecordEvent failed: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigLogsAudit(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "test.event") {
		t.Fatalf("expected seeded audit event in body, got %q", w.Body.String())
	}
}

// TestConfigUsersInvitesCreateListRevoke exercises the full user-registration
// invite management flow (PART 34): create an invite (one-time link shown once),
// list it, then revoke it and confirm it is gone.
func TestConfigUsersInvitesCreateListRevoke(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	inviteSvc := service.NewInviteService(st)

	// Create.
	form := url.Values{"username": {"newuser"}, "email": {"newuser@caslink.test"}, "expires_in": {"24h"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/users/invites?lang=fr", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigUsersInvitesAction)).ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("create invite: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "/server/auth/invite/user/") {
		t.Fatal("create invite: expected the one-time acceptance link in the response")
	}
	for _, want := range []string{"Invitation créée", "Invitation créée pour newuser.", "Partagez ce lien à usage unique", "Lien d’invitation à usage unique"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("localized created invite page is missing %q", want)
		}
	}

	// It should now appear in the active list.
	invites, err := inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindUserRegistration, 0)
	if err != nil {
		t.Fatalf("ListInvitesByKind failed: %v", err)
	}
	if len(invites) != 1 {
		t.Fatalf("expected exactly 1 active invite, got %d", len(invites))
	}
	inviteID := invites[0].ID

	// Revoke.
	rr := httptest.NewRequest(http.MethodPost, "/server/admin/users/invites/"+strconv.FormatInt(inviteID, 10)+"/revoke", nil)
	rr = withChiParam(rr, "id", strconv.FormatInt(inviteID, 10))
	rr.AddCookie(cookie)
	wr := httptest.NewRecorder()
	h.ConfigUsersInvitesRevoke(wr, rr)
	if wr.Code != http.StatusFound {
		t.Fatalf("revoke invite: expected 302, got %d: %s", wr.Code, wr.Body.String())
	}

	// After revocation the active list is empty.
	invites, err = inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindUserRegistration, 0)
	if err != nil {
		t.Fatalf("ListInvitesByKind (post-revoke) failed: %v", err)
	}
	if len(invites) != 0 {
		t.Fatalf("expected 0 active invites after revoke, got %d", len(invites))
	}
}

func TestConfigUsersInvitesPageLocalizesAndAssociatesControls(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users/invites?lang=fr", nil)
	request.AddCookie(seedAdminSession(t, h, authService))
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigUsersInvites)).ServeHTTP(response, request)
	body := response.Body.String()
	for _, want := range []string{
		`<h1 class="page-title">Invitations utilisateur</h1>`,
		`<label for="invite-username">Nom d’utilisateur</label>`,
		`<input id="invite-username" type="text"`,
		`<label for="invite-expires-in">Expire dans</label>`,
		`<select id="invite-expires-in" name="expires_in">`,
		i18n.Pluralize("fr", "plurals.duration.hours", 1),
		i18n.Pluralize("fr", "plurals.duration.hours", 6),
		i18n.Pluralize("fr", "plurals.duration.days", 7),
		">Générer une invitation</button>",
		`Invitations actives`,
		`<th>Utilisations</th>`,
		`<th>Actions</th>`,
		`name="csrf_token"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized user invites page is missing %q", want)
		}
	}
	for _, unexpected := range []string{"User Invites", "Create Invite", "Expires In", "Generate Invite", "Active Invites", "No active invites."} {
		if strings.Contains(body, unexpected) {
			t.Errorf("localized user invites page contains untranslated text %q", unexpected)
		}
	}
}

func TestConfigUsersInvitesRejectUnsupportedExpiry(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{"username": {"expiresuser"}, "expires_in": {"2h"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/users/invites", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigUsersInvitesAction(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "supported invite expiry") {
		t.Fatalf("unsupported expiry response = %d %s", response.Code, response.Body.String())
	}
	invitations, err := service.NewInviteService(st).ListInvitesByKind(t.Context(), service.InviteKindUserRegistration, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(invitations) != 0 {
		t.Fatalf("unsupported expiry created %d invites", len(invitations))
	}
}

// TestConfigOrgsInvitesCreateListRevoke exercises the full org-creation invite
// management flow (PART 35 invite mode): create an invite (one-time link shown
// once, pointing at the org-creation page), list it, then revoke it and confirm
// it is gone.
func TestConfigOrgsInvitesCreateListRevoke(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	inviteSvc := service.NewInviteService(st)

	// Create.
	form := url.Values{"email": {"founder@caslink.test"}, "expires_in": {"24h"}, "max_uses": {"1"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/orgs/invites", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigOrgsInvitesAction(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("create invite: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "/orgs/new?invite=") {
		t.Fatal("create invite: expected the one-time org-creation acceptance link in the response")
	}

	// It should now appear in the active list.
	invites, err := inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindOrgCreation, 0)
	if err != nil {
		t.Fatalf("ListInvitesByKind failed: %v", err)
	}
	if len(invites) != 1 {
		t.Fatalf("expected exactly 1 active invite, got %d", len(invites))
	}
	inviteID := invites[0].ID

	// Revoke.
	rr := httptest.NewRequest(http.MethodPost, "/server/admin/orgs/invites/"+strconv.FormatInt(inviteID, 10)+"/revoke", nil)
	rr = withChiParam(rr, "id", strconv.FormatInt(inviteID, 10))
	rr.AddCookie(cookie)
	wr := httptest.NewRecorder()
	h.ConfigOrgsInvitesRevoke(wr, rr)
	if wr.Code != http.StatusFound {
		t.Fatalf("revoke invite: expected 302, got %d: %s", wr.Code, wr.Body.String())
	}

	// After revocation the active list is empty.
	invites, err = inviteSvc.ListInvitesByKind(context.Background(), service.InviteKindOrgCreation, 0)
	if err != nil {
		t.Fatalf("ListInvitesByKind (post-revoke) failed: %v", err)
	}
	if len(invites) != 0 {
		t.Fatalf("expected 0 active invites after revoke, got %d", len(invites))
	}
}

// TestConfigOrgsAdminCreate covers PART 35 admin_only org creation: a Server
// Admin provisions an organization and assigns an existing user as its initial
// owner. Success creates an org owned by that user; an unknown owner creates
// nothing and surfaces the not-found error.
func TestConfigOrgsAdminCreate(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	orgService := service.NewOrgService(st)

	owner := registerTestUser(t, authService, "orgowner", "orgowner@caslink.test")

	// Success: owner given by username.
	form := url.Values{"name": {"Acme Corp"}, "slug": {"acme-corp"}, "owner": {"orgowner"}}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/orgs/create", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigOrgsCreateAction(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on create, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Organization Created") {
		t.Fatalf("expected success card, got: %s", w.Body.String())
	}
	orgs, err := orgService.GetUserOrganizations(context.Background(), owner.ID)
	if err != nil {
		t.Fatalf("GetUserOrganizations failed: %v", err)
	}
	if len(orgs) != 1 || orgs[0].Slug != "acme-corp" {
		t.Fatalf("expected owner to own acme-corp, got %+v", orgs)
	}

	// Negative: unknown owner creates nothing.
	form = url.Values{"name": {"Ghost Org"}, "slug": {"ghost-org"}, "owner": {"nobody-xyz"}}
	r = httptest.NewRequest(http.MethodPost, "/server/admin/orgs/create", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ConfigOrgsCreateAction(w, r)

	if !strings.Contains(w.Body.String(), "No user found for that username or email.") {
		t.Fatalf("expected not-found error, got: %s", w.Body.String())
	}
	if _, err := orgService.GetOrganizationBySlug(context.Background(), "ghost-org"); err == nil {
		t.Fatalf("expected ghost-org to not exist, but it was created")
	}
}
