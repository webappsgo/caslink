package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func (h *AdminHandler) AdminNetworkOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	address, port, httpsPort, trusted, trustedForm, header, tls := "[::]", 0, 0, "", "", "auto", false
	if h.cfg != nil {
		address, port, httpsPort = h.cfg.Server.Address, h.cfg.Server.Port, h.cfg.Server.HTTPSPort
		trusted = strings.Join(h.cfg.Server.TrustedProxies.Additional, ", ")
		trustedForm = strings.Join(h.cfg.Server.TrustedProxies.Additional, "\n")
		header = h.cfg.Server.TrustedProxies.ClientIPHeader
		tls = h.cfg.Server.SSL.Enabled
	}
	rows := [][2]string{
		{i18n.Tr(r, "admin_config.ui.address"), address},
		{i18n.Tr(r, "admin_config.ui.port"), adminPortValue(port, httpsPort)},
		{i18n.Tr(r, "admin.nav.ssl_tls"), i18n.Tr(r, enabledTranslationKey(tls))},
		{i18n.Tr(r, "admin_config.trusted_proxies_label"), trusted},
		{i18n.Tr(r, "admin_config.ui.proxy_ip_header"), header},
		{i18n.Tr(r, "admin.nav.tor"), h.torStatus().Status},
		{i18n.Tr(r, "admin.nav.i2p"), string(h.i2pStatus().State)},
	}
	var content strings.Builder
	content.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.network")) + `</h1><section class="section-card" aria-labelledby="network-details"><h2 id="network-details">` + template.HTMLEscapeString(i18n.Tr(r, "common.details")) + `</h2><dl>`)
	for _, row := range rows {
		content.WriteString(`<dt>` + template.HTMLEscapeString(row[0]) + `</dt><dd class="break-anywhere">` + template.HTMLEscapeString(row[1]) + `</dd>`)
	}
	content.WriteString(`</dl></section><section class="section-card" aria-labelledby="network-actions"><h2 id="network-actions">` + template.HTMLEscapeString(i18n.Tr(r, "common.actions")) + `</h2><nav aria-label="` + template.HTMLEscapeString(i18n.Tr(r, "common.actions")) + `"><ul>`)
	for _, link := range [][2]string{{"/network/tor", "admin.nav.tor"}, {"/network/i2p", "admin.nav.i2p"}, {"/network/geoip", "admin.nav.geoip"}, {"/network/blocklists", "admin.nav.blocklists"}} {
		content.WriteString(`<li><a href="` + template.HTMLEscapeString(h.basePath()+link[0]) + `">` + template.HTMLEscapeString(i18n.Tr(r, link[1])) + `</a></li>`)
	}
	content.WriteString(`</ul></nav></section>`)
	if r.URL.Query().Get("saved") == "1" {
		content.WriteString(`<section class="section-card" aria-labelledby="network-status"><h2 id="network-status">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.settings")) + `</h2><p role="status">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.settings_saved")) + `</p>`)
		if r.URL.Query().Get("restart_required") == "1" {
			content.WriteString(`<p role="status">` + template.HTMLEscapeString(i18n.Tr(r, "health.restart_required")) + `</p>`)
		}
		content.WriteString(`</section>`)
	}
	if r.URL.Query().Get("error") == "1" {
		content.WriteString(`<section class="section-card" aria-labelledby="network-error"><h2 id="network-error">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.settings")) + `</h2><p role="alert">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.request_failed")) + `</p></section>`)
	}
	content.WriteString(`<section class="section-card"><h2>` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.settings")) + `</h2><form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/network") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><label for="network-address">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.address")) + `</label><input id="network-address" name="address" value="` + template.HTMLEscapeString(address) + `" required class="input"><label for="network-port">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.port")) + `</label><input id="network-port" name="port" value="` + template.HTMLEscapeString(adminPortValue(port, httpsPort)) + `" required class="input"><label for="trusted-proxies">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.trusted_proxies_label")) + `</label><textarea id="trusted-proxies" name="proxy.trusted" rows="5" class="input">` + template.HTMLEscapeString(trustedForm) + `</textarea><label for="proxy-ip-header">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.proxy_ip_header")) + `</label><input id="proxy-ip-header" name="proxy.ip_header" value="` + template.HTMLEscapeString(header) + `" required class="input"><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(i18n.Tr(r, "common.save")) + `</button></form></section>`)
	title := i18n.Tr(r, "admin.nav.network")
	h.adminLayout(w, r, title, "/network", template.HTML(content.String()), "", "")
}

func (h *AdminHandler) AdminSecurityOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	read, write, strict := 0, 0, 0
	if h.cfg != nil {
		read, write = h.cfg.RateLimit.Read.Requests, h.cfg.RateLimit.Write.Requests
		strict = h.cfg.RateLimit.Strict.Requests
	}
	var content strings.Builder
	content.WriteString(`<header class="page-header"><h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.security")) + `</h1></header><section class="section-card" aria-labelledby="security-rate-limits"><h2 id="security-rate-limits">` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.rate_limiting")) + `</h2><dl>`)
	for _, row := range [][2]string{{i18n.Tr(r, "admin_config.security_read"), fmt.Sprint(read)}, {i18n.Tr(r, "admin_config.security_write"), fmt.Sprint(write)}, {i18n.Tr(r, "admin_config.security_strict"), fmt.Sprint(strict)}} {
		content.WriteString(`<dt>` + template.HTMLEscapeString(row[0]) + `</dt><dd>` + template.HTMLEscapeString(row[1]) + `</dd>`)
	}
	content.WriteString(`</dl></section><nav aria-label="` + template.HTMLEscapeString(i18n.Tr(r, "admin.nav.security")) + `"><ul>`)
	for _, link := range [][2]string{{"/security/settings", "admin.nav.settings"}, {"/security/auth", "admin.nav.authentication"}, {"/security/tokens", "admin.nav.api_tokens"}, {"/security/ratelimit", "admin.nav.rate_limiting"}, {"/security/firewall", "admin.nav.firewall"}, {"/security/blocked-ips", "admin.nav.firewall"}, {"/security/allowlist", "admin.nav.allowlist"}} {
		content.WriteString(`<li><a href="` + template.HTMLEscapeString(h.basePath()+link[0]) + `">` + template.HTMLEscapeString(i18n.Tr(r, link[1])) + `</a></li>`)
	}
	content.WriteString(`</ul></nav>`)
	operatorToken, tokenFound, tokenErr := "", false, fmt.Errorf("configuration directory unavailable")
	if h.configDir != "" {
		operatorToken, tokenFound, tokenErr = config.GetSecretValue(h.configDir, "server.operator_token")
	}
	maskedToken := i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.unavailable")
	if tokenErr == nil && tokenFound && len(operatorToken) >= 4 {
		maskedToken = "adm_••••••••••••••••••••••••••••" + operatorToken[len(operatorToken)-4:]
	}
	lang := i18n.LangFromContext(r.Context())
	csrfToken := csrfTokenFromRequest(r)
	reauthURL := h.basePath() + "/" + url.PathEscape(admin.Username) + "/profile/security/reauthenticate/passkey/challenge"
	content.WriteString(`<section class="section-card" aria-labelledby="operator-token-section" id="operator-token-reauth" data-reauth-url="` + template.HTMLEscapeString(reauthURL) + `" data-csrf-token="` + template.HTMLEscapeString(csrfToken) + `" data-unsupported-label="` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.passkey_unsupported")) + `" data-waiting-label="` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.passkey_waiting")) + `" data-error-label="` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.passkey_failed")) + `"><h2 id="operator-token-section">` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.title")) + `</h2><p><code class="break-anywhere">` + template.HTMLEscapeString(maskedToken) + `</code></p><form id="operator-token-regenerate-form" method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/token/regenerate") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfToken) + `"><input type="hidden" name="reauth_challenge_id"><input type="hidden" name="reauth_assertion"><div class="form-group"><label for="operator-token-current-password">` + template.HTMLEscapeString(i18n.T(lang, "pages.current_password")) + `</label><input id="operator-token-current-password" type="password" name="current_password" autocomplete="current-password" class="input"></div><div class="form-group"><label for="operator-token-server-token">` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.title")) + `</label><input id="operator-token-server-token" type="password" name="server_token" autocomplete="current-password" class="input"></div>`)
	if admin.TOTPEnabled {
		content.WriteString(`<div class="form-group"><label for="operator-token-totp">` + template.HTMLEscapeString(i18n.T(lang, "pages.authenticator_app")) + `</label><input id="operator-token-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" class="input"></div>`)
	}
	content.WriteString(`<div class="form-actions"><button type="submit" class="btn btn-danger">` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.rotate")) + `</button><button type="button" class="btn btn-secondary" data-operator-token-passkey hidden>` + template.HTMLEscapeString(i18n.T(lang, "admin.operator_token.passkey_button")) + `</button></div><p id="operator-token-passkey-status" role="status" aria-live="polite"></p></form></section>`)
	title := i18n.Tr(r, "admin.nav.security")
	h.adminLayout(w, r, title, "/security", template.HTML(content.String()), "", "")
}

func enabledTranslationKey(enabled bool) string {
	if enabled {
		return "common.enabled"
	}
	return "common.disabled"
}
