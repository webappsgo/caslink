package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/extauth"
)

// External identity-provider (OIDC/LDAP/SAML) configuration management for the
// admin panel per AI.md PART 34 "External Identity Provider Requirements".
//
// This is the provider configuration and admin-management layer for named
// OIDC, LDAP, and SAML providers. Protocol login flows use separate handlers
// and services.
//
// Reversible secrets (OIDC client_secret, LDAP bind_password, SAML SP private
// key) are encrypted at rest via AuthConfig.EncryptSecrets and never returned
// decrypted or logged; API/UI output is masked.

// maskedSecret is the placeholder shown for a stored secret in edit forms and
// API output. A submitted value equal to this (or empty) means "keep existing".
const maskedSecret = "********"

// errAuthDuplicate/errAuthNotFound are sentinels the API layer maps to
// CONFLICT/NOT_FOUND; validation errors flow through unwrapped as 400.
var (
	errAuthDuplicate = errors.New("a provider with that name already exists")
	errAuthNotFound  = errors.New("provider not found")
)

// validAuthType returns the canonical provider type or false.
func validAuthType(s string) (string, bool) {
	switch s {
	case "oidc", "ldap", "saml":
		return s, true
	}
	return "", false
}

func apiAuthProviderType(r *http.Request) string {
	if typ := chi.URLParam(r, "type"); typ != "" {
		return typ
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for i, part := range parts {
		if part == "auth" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// splitCommaList parses a comma-separated form value into a trimmed slice.
func splitCommaList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// authKey decodes the at-rest AES-256-GCM encryption key from config.
func (h *AdminHandler) authKey() ([]byte, error) {
	return crypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
}

// persistAuth encrypts provider secrets into secrets.yml and writes only the
// non-secret provider configuration to its current source file.
func (h *AdminHandler) persistAuth() error {
	key, err := h.authKey()
	if err != nil {
		return fmt.Errorf("encryption key unavailable: %w", err)
	}
	if err := h.cfg.Server.Auth.EncryptSecrets(key); err != nil {
		return err
	}
	if err := config.SetAuthProviderSecrets(h.configDir, h.cfg.Server.Auth); err != nil {
		return err
	}
	encoded, err := json.Marshal(h.cfg.Server.Auth)
	if err != nil {
		return err
	}
	var publicAuth config.AuthConfig
	if err := json.Unmarshal(encoded, &publicAuth); err != nil {
		return err
	}
	for index := range publicAuth.OIDC.Providers {
		publicAuth.OIDC.Providers[index].ClientSecret = ""
	}
	for index := range publicAuth.LDAP.Providers {
		publicAuth.LDAP.Providers[index].BindPassword = ""
	}
	for index := range publicAuth.SAML.Providers {
		publicAuth.SAML.Providers[index].SPCertificate = h.cfg.Server.Auth.SAML.Providers[index].SPCertificate
		publicAuth.SAML.Providers[index].SPPrivateKey = ""
	}
	return config.SetConfigValues(h.configDir, map[string]any{"auth": publicAuth})
}

// --------------------------------------------------------------------------
// Upsert / delete core (shared by web + API)
// --------------------------------------------------------------------------

// upsertOIDC creates (orig=="") or updates an OIDC provider, forcing the
// non-negotiable PKCE/state/nonce security flags, keeping an unchanged secret,
// validating, and persisting.
func (h *AdminHandler) upsertOIDC(orig string, p config.OIDCProvider) error {
	p.PKCE, p.UseState, p.UseNonce = true, true, true
	sec := &h.cfg.Server.Auth.OIDC
	if orig == "" {
		p.Normalize()
		if sec.Index(p.Name) != -1 {
			return errAuthDuplicate
		}
		if err := p.Validate(); err != nil {
			return err
		}
		sec.Providers = append(sec.Providers, p)
		return h.persistAuth()
	}
	idx := sec.Index(orig)
	if idx == -1 {
		return errAuthNotFound
	}
	if p.Name != orig && sec.Index(p.Name) != -1 {
		return errAuthDuplicate
	}
	if p.Issuer != sec.Providers[idx].Issuer && p.Issuer == jsonutil.SanitizeText(sec.Providers[idx].Issuer, "url") {
		p.Issuer = sec.Providers[idx].Issuer
	}
	if p.ClientSecret == "" || p.ClientSecret == maskedSecret {
		p.ClientSecret = sec.Providers[idx].ClientSecret
	}
	if p.Enabled == nil {
		p.Enabled = sec.Providers[idx].Enabled
	}
	if p.RPInitiatedLogout == nil {
		p.RPInitiatedLogout = sec.Providers[idx].RPInitiatedLogout
	}
	p.Normalize()
	if err := p.Validate(); err != nil {
		return err
	}
	sec.Providers[idx] = p
	return h.persistAuth()
}

// upsertLDAP creates or updates an LDAP provider.
func (h *AdminHandler) upsertLDAP(orig string, p config.LDAPProvider) error {
	p.Normalize()
	sec := &h.cfg.Server.Auth.LDAP
	if orig == "" {
		if sec.Index(p.Name) != -1 {
			return errAuthDuplicate
		}
		if err := p.Validate(); err != nil {
			return err
		}
		sec.Providers = append(sec.Providers, p)
		return h.persistAuth()
	}
	idx := sec.Index(orig)
	if idx == -1 {
		return errAuthNotFound
	}
	if p.Name != orig && sec.Index(p.Name) != -1 {
		return errAuthDuplicate
	}
	if p.Server != sec.Providers[idx].Server && p.Server == jsonutil.SanitizeText(sec.Providers[idx].Server, "url") {
		p.Server = sec.Providers[idx].Server
	}
	if p.BindPassword == "" || p.BindPassword == maskedSecret {
		p.BindPassword = sec.Providers[idx].BindPassword
	}
	if p.Enabled == nil {
		p.Enabled = sec.Providers[idx].Enabled
	}
	if err := p.Validate(); err != nil {
		return err
	}
	sec.Providers[idx] = p
	return h.persistAuth()
}

// upsertSAML creates or updates a SAML provider.
func (h *AdminHandler) upsertSAML(orig string, p config.SAMLProvider) error {
	p.Normalize()
	sec := &h.cfg.Server.Auth.SAML
	if orig == "" {
		if sec.Index(p.Name) != -1 {
			return errAuthDuplicate
		}
		if p.UsesAutoGeneratedCertificate() && (p.SPCertificate == "" || p.SPPrivateKey == "") {
			certificate, privateKey, err := extauth.GenerateSAMLSPKeyPair(p.Name, p.SPEntityID, p.CertExpiryDays)
			if err != nil {
				return fmt.Errorf("generate SAML SP keypair: %w", err)
			}
			p.SPCertificate, p.SPPrivateKey = certificate, privateKey
		}
		if err := p.Validate(); err != nil {
			return err
		}
		sec.Providers = append(sec.Providers, p)
		return h.persistAuth()
	}
	idx := sec.Index(orig)
	if idx == -1 {
		return errAuthNotFound
	}
	if p.Name != orig && sec.Index(p.Name) != -1 {
		return errAuthDuplicate
	}
	previous := sec.Providers[idx]
	if p.IDPMetadataURL != previous.IDPMetadataURL && p.IDPMetadataURL == jsonutil.SanitizeText(previous.IDPMetadataURL, "url") {
		p.IDPMetadataURL = previous.IDPMetadataURL
	}
	if p.ACSURL != previous.ACSURL && p.ACSURL == jsonutil.SanitizeText(previous.ACSURL, "url") {
		p.ACSURL = previous.ACSURL
	}
	if p.IDPMetadataXML != previous.IDPMetadataXML && p.IDPMetadataXML == jsonutil.SanitizeText(previous.IDPMetadataXML, "") {
		p.IDPMetadataXML = previous.IDPMetadataXML
	}
	if p.SPPrivateKey == "" || p.SPPrivateKey == maskedSecret {
		p.SPPrivateKey = sec.Providers[idx].SPPrivateKey
	}
	if p.Enabled == nil {
		p.Enabled = sec.Providers[idx].Enabled
	}
	if p.SPCertificate == "" {
		p.SPCertificate = sec.Providers[idx].SPCertificate
	}
	if p.UsesAutoGeneratedCertificate() && (p.SPCertificate == "" || p.SPPrivateKey == "") {
		certificate, privateKey, err := extauth.GenerateSAMLSPKeyPair(p.Name, p.SPEntityID, p.CertExpiryDays)
		if err != nil {
			return fmt.Errorf("generate SAML SP keypair: %w", err)
		}
		p.SPCertificate, p.SPPrivateKey = certificate, privateKey
	}
	if err := p.Validate(); err != nil {
		return err
	}
	sec.Providers[idx] = p
	return h.persistAuth()
}

// deleteAuthProvider removes a provider by name for the given type.
func (h *AdminHandler) deleteAuthProvider(typ, name string) error {
	switch typ {
	case "oidc":
		sec := &h.cfg.Server.Auth.OIDC
		idx := sec.Index(name)
		if idx == -1 {
			return errAuthNotFound
		}
		sec.Providers = append(sec.Providers[:idx], sec.Providers[idx+1:]...)
	case "ldap":
		sec := &h.cfg.Server.Auth.LDAP
		idx := sec.Index(name)
		if idx == -1 {
			return errAuthNotFound
		}
		sec.Providers = append(sec.Providers[:idx], sec.Providers[idx+1:]...)
	case "saml":
		sec := &h.cfg.Server.Auth.SAML
		idx := sec.Index(name)
		if idx == -1 {
			return errAuthNotFound
		}
		sec.Providers = append(sec.Providers[:idx], sec.Providers[idx+1:]...)
	default:
		return errAuthNotFound
	}
	return h.persistAuth()
}

// testAuthProvider runs the connectivity test for a stored provider. The result
// map is JSON-safe (no secrets). It never needs a decrypted secret: OIDC uses
// the issuer, LDAP dials the server, SAML fetches/parses metadata.
func (h *AdminHandler) testAuthProvider(ctx context.Context, typ, name string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	switch typ {
	case "oidc":
		idx := h.cfg.Server.Auth.OIDC.Index(name)
		if idx == -1 {
			return nil, errAuthNotFound
		}
		ep, err := h.authTesters.OIDC.Discover(ctx, h.cfg.Server.Auth.OIDC.Providers[idx].Issuer)
		if err != nil {
			return nil, err
		}
		return map[string]any{"endpoints": ep}, nil
	case "ldap":
		idx := h.cfg.Server.Auth.LDAP.Index(name)
		if idx == -1 {
			return nil, errAuthNotFound
		}
		if err := h.authTesters.LDAP.TestBind(ctx, h.cfg.Server.Auth.LDAP.Providers[idx]); err != nil {
			return nil, err
		}
		return map[string]any{"reachable": true}, nil
	case "saml":
		idx := h.cfg.Server.Auth.SAML.Index(name)
		if idx == -1 {
			return nil, errAuthNotFound
		}
		p := h.cfg.Server.Auth.SAML.Providers[idx]
		if strings.TrimSpace(p.IDPMetadataURL) != "" {
			md, err := h.authTesters.SAML.Fetch(ctx, p.IDPMetadataURL)
			if err != nil {
				return nil, err
			}
			return map[string]any{"metadata": md}, nil
		}
		md, err := extauth.ParseSAMLMetadata([]byte(p.IDPMetadataXML))
		if err != nil {
			return nil, err
		}
		return map[string]any{"metadata": md}, nil
	}
	return nil, errAuthNotFound
}

// --------------------------------------------------------------------------
// Web pages
// --------------------------------------------------------------------------

// ConfigAuthProviders handles GET /server/{adminPath}/security/auth/{type}
func (h *AdminHandler) ConfigAuthProviders(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(chi.URLParam(r, "type"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	flash, errMsg := authFlash(r, r.URL.Query())
	edit := strings.TrimSpace(chi.URLParam(r, "provider"))
	if edit == "" {
		edit = strings.TrimSpace(r.URL.Query().Get("edit"))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "<h1 class=\"page-title\">%s</h1>", fmt.Sprintf(i18n.Tr(r, "admin_auth_providers.title"), strings.ToUpper(typ)))
	b.WriteString(h.authProviderTable(r, typ))
	b.WriteString(h.authProviderForm(r, typ, edit))

	h.adminLayout(w, r, fmt.Sprintf(i18n.Tr(r, "admin_auth_providers.title"), strings.ToUpper(typ)),
		"/security/auth/"+typ, template.HTML(b.String()), flash, errMsg)
}

// ConfigAuthProvidersForType adapts explicit provider routes to the shared
// provider editor while preserving their fixed type and optional provider ID.
func (h *AdminHandler) ConfigAuthProvidersForType(typ, provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("type", typ)
		if provider != "" {
			providerID := provider
			if providerID == "{provider}" {
				providerID = chi.URLParam(r, "provider")
			}
			routeContext.URLParams.Add("provider", providerID)
		}
		h.ConfigAuthProviders(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext)))
	}
}

// ConfigAuthProvidersActionForType adapts each explicit provider form action.
func (h *AdminHandler) ConfigAuthProvidersActionForType(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("type", typ)
		h.ConfigAuthProvidersAction(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext)))
	}
}

// ConfigAuthProviderAction adapts a provider-specific HTML action route.
func (h *AdminHandler) ConfigAuthProviderAction(typ, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("type", typ)
		routeContext.URLParams.Add("provider", chi.URLParam(r, "provider"))
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, routeContext)
		ctx = context.WithValue(ctx, authProviderActionKey{}, action)
		h.ConfigAuthProvidersAction(w, r.WithContext(ctx))
	}
}

type authProviderActionKey struct{}

// authFlash maps ?saved=/?err= query tokens to messages.
func authFlash(r *http.Request, q url.Values) (flash, errMsg string) {
	switch q.Get("saved") {
	case "created":
		return i18n.Tr(r, "admin_auth_providers.provider_created"), ""
	case "updated":
		return i18n.Tr(r, "admin_auth_providers.provider_updated"), ""
	case "deleted":
		return i18n.Tr(r, "admin_auth_providers.provider_deleted"), ""
	case "section":
		return i18n.Tr(r, "admin_auth_providers.section_updated"), ""
	case "certificate":
		return i18n.Tr(r, "admin_auth_providers.certificate_saved"), ""
	}
	if q.Get("test") == "ok" {
		return i18n.Tr(r, "admin_auth_providers.connection_test_succeeded"), ""
	}
	if q.Get("err") != "" {
		return "", i18n.Tr(r, "admin_auth_providers.operation_failed")
	}
	return "", ""
}

// authProviderTable lists existing providers with edit/test/delete controls.
func (h *AdminHandler) authProviderTable(r *http.Request, typ string) string {
	csrf := template.HTMLEscapeString(csrfToken(r))
	base := template.HTMLEscapeString(h.basePath() + "/security/auth/" + typ)

	type row struct {
		name, display, detail string
		enabled               bool
	}
	var rows []row
	switch typ {
	case "oidc":
		for _, p := range h.cfg.Server.Auth.OIDC.Providers {
			rows = append(rows, row{p.Name, p.DisplayName, p.Issuer, p.IsEnabled()})
		}
	case "ldap":
		for _, p := range h.cfg.Server.Auth.LDAP.Providers {
			rows = append(rows, row{p.Name, p.DisplayName, p.Server, p.IsEnabled()})
		}
	case "saml":
		for _, p := range h.cfg.Server.Auth.SAML.Providers {
			d := p.IDPMetadataURL
			if d == "" {
				d = i18n.Tr(r, "admin_auth_providers.inline_metadata")
			}
			rows = append(rows, row{p.Name, p.DisplayName, d, p.IsEnabled()})
		}
	}

	if len(rows) == 0 {
		return `<div class="card"><p>` + i18n.Tr(r, "admin_auth_providers.none_configured") + `</p></div>`
	}

	var b strings.Builder
	b.WriteString(`<div class="card"><table class="table"><thead><tr>` +
		`<th>` + i18n.Tr(r, "admin_auth_providers.name") + `</th><th>` + i18n.Tr(r, "admin_auth_providers.display") + `</th><th>` + i18n.Tr(r, "admin_auth_providers.detail") + `</th><th>` + i18n.Tr(r, "admin_auth_providers.actions") + `</th></tr></thead><tbody>`)
	for _, rw := range rows {
		en := template.HTMLEscapeString(rw.name)
		nextEnabled, enabledLabel := "1", i18n.Tr(r, "admin_auth_providers.enable")
		if rw.enabled {
			nextEnabled, enabledLabel = "0", i18n.Tr(r, "admin_auth_providers.disable")
		}
		providerURL := base + "/" + url.PathEscape(rw.name)
		actions := fmt.Sprintf(
			`<a class="btn btn-secondary" href="%s">%s</a> `+
				`<form method="POST" action="%s/enabled" style="display:inline">`+
				`<input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="enabled" value="%s">`+
				`<button type="submit" class="btn btn-secondary">%s</button></form> `+
				`<form method="POST" action="%s" style="display:inline">`+
				`<input type="hidden" name="csrf_token" value="%s">`+
				`<input type="hidden" name="name" value="%s">`+
				`<button type="submit" class="btn btn-secondary">%s</button></form> `+
				`<form method="POST" action="%s" style="display:inline">`+
				`<input type="hidden" name="csrf_token" value="%s">`+
				`<label>`+template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.confirm_provider_name"))+` <input name="confirm" required></label>`+
				`<button type="submit" class="btn btn-danger">%s</button></form>`,
			providerURL, i18n.Tr(r, "admin_auth_providers.edit"), providerURL, csrf, nextEnabled, enabledLabel, providerURL+"/test", csrf, en, i18n.Tr(r, "admin_auth_providers.test"), providerURL+"/remove", csrf, i18n.Tr(r, "admin_auth_providers.delete"))
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td style="font-family:monospace">%s</td><td style="white-space:nowrap">%s</td></tr>`,
			en, template.HTMLEscapeString(jsonutil.SanitizeText(rw.display, "")), template.HTMLEscapeString(jsonutil.SanitizeText(rw.detail, "url")), actions)
	}
	b.WriteString(`</tbody></table></div>`)
	return b.String()
}

// textRow renders a labelled text input for the provider form.
func textRow(r *http.Request, label, name, value, placeholder string) string {
	fieldName := ""
	switch name {
	case "issuer", "server", "idp_metadata_url", "acs_url", "sp_entity_id":
		fieldName = "url"
	}
	return fmt.Sprintf(`<div class="form-group"><label for="f_%s">%s</label>`+
		`<input type="text" id="f_%s" name="%s" value="%s" placeholder="%s"></div>`,
		name, template.HTMLEscapeString(authProviderLabel(r, label)), name, name,
		template.HTMLEscapeString(jsonutil.SanitizeText(value, fieldName)), template.HTMLEscapeString(authProviderLabel(r, placeholder)))
}

// checkRow renders a labelled checkbox for the provider form.
func checkRow(r *http.Request, label, name string, checked bool) string {
	c := ""
	if checked {
		c = " checked"
	}
	return fmt.Sprintf(`<div class="form-group"><label>`+
		`<input type="checkbox" name="%s" value="1"%s> %s</label></div>`,
		name, c, template.HTMLEscapeString(authProviderLabel(r, label)))
}

// authProviderForm renders the add-or-edit form for a provider type. When edit
// names an existing provider its values are pre-filled and secrets are masked.
func (h *AdminHandler) authProviderForm(r *http.Request, typ, edit string) string {
	csrf := template.HTMLEscapeString(csrfToken(r))
	var fields strings.Builder
	title := i18n.Tr(r, "admin_auth_providers.add_provider")
	orig := ""

	switch typ {
	case "oidc":
		var p config.OIDCProvider
		if idx := h.cfg.Server.Auth.OIDC.Index(edit); edit != "" && idx != -1 {
			p, orig, title = h.cfg.Server.Auth.OIDC.Providers[idx], edit, i18n.Tr(r, "admin_auth_providers.edit_provider")
		}
		secVal := ""
		if p.ClientSecret != "" {
			secVal = maskedSecret
		}
		fields.WriteString(textRow(r, "Name (slug)", "name", p.Name, "keycloak"))
		fields.WriteString(textRow(r, "Display Name", "display_name", p.DisplayName, "Company SSO"))
		fields.WriteString(textRow(r, "Issuer URL", "issuer", p.Issuer, "https://idp.caslink.test/realms/main"))
		fields.WriteString(textRow(r, "Client ID", "client_id", p.ClientID, ""))
		fields.WriteString(textRow(r, "Client Secret", "client_secret", secVal, "leave blank to keep"))
		fields.WriteString(textRow(r, "Scopes (comma)", "scopes", strings.Join(p.Scopes, ", "), "openid, profile, email"))
		fields.WriteString(textRow(r, "Admin Groups (comma)", "admin_groups", strings.Join(p.AdminGroups, ", "), ""))
		fields.WriteString(textRow(r, "Claim: username", "claim_username", p.ClaimsMapping.Username, "preferred_username"))
		fields.WriteString(textRow(r, "Claim: email", "claim_email", p.ClaimsMapping.Email, "email"))
		fields.WriteString(textRow(r, "Claim: name", "claim_name", p.ClaimsMapping.Name, "name"))
		fields.WriteString(textRow(r, "Claim: groups", "claim_groups", p.ClaimsMapping.Groups, "groups"))
		fields.WriteString(`<input type="hidden" name="enabled_present" value="1">`)
		fields.WriteString(checkRow(r, "Provider enabled", "enabled", p.IsEnabled()))
		fields.WriteString(checkRow(r, "Auto-register users on first login", "auto_register", p.AutoRegister))
		fields.WriteString(checkRow(r, "RP-initiated logout", "rp_initiated_logout", p.RPInitiatedLogoutEnabled()))
		fields.WriteString(checkRow(r, "Back-channel logout", "backchannel_logout", p.BackchannelLogout))
		fields.WriteString(`<p class="muted">` + i18n.Tr(r, "admin_auth_providers.pkce_enforced") + `</p>`)
	case "ldap":
		var p config.LDAPProvider
		if idx := h.cfg.Server.Auth.LDAP.Index(edit); edit != "" && idx != -1 {
			p, orig, title = h.cfg.Server.Auth.LDAP.Providers[idx], edit, i18n.Tr(r, "admin_auth_providers.edit_provider")
		}
		secVal := ""
		if p.BindPassword != "" {
			secVal = maskedSecret
		}
		fields.WriteString(textRow(r, "Name (slug)", "name", p.Name, "corp"))
		fields.WriteString(textRow(r, "Display Name", "display_name", p.DisplayName, "Corp Directory"))
		fields.WriteString(textRow(r, "Server URL", "server", p.Server, "ldaps://ldap.caslink.test"))
		fields.WriteString(textRow(r, "Bind DN", "bind_dn", p.BindDN, "cn=svc,dc=example,dc=com"))
		fields.WriteString(textRow(r, "Bind Password", "bind_password", secVal, "leave blank to keep"))
		fields.WriteString(textRow(r, "Base DN", "base_dn", p.BaseDN, "dc=example,dc=com"))
		fields.WriteString(textRow(r, "User Filter", "user_filter", p.UserFilter, "(uid=%s)"))
		fields.WriteString(textRow(r, "TLS Mode (ldaps|starttls|none)", "tls_mode", p.TLSMode, "starttls"))
		fields.WriteString(textRow(r, "Admin Groups (comma)", "admin_groups", strings.Join(p.AdminGroups, ", "), ""))
		fields.WriteString(textRow(r, "Attr: username", "attr_username", p.Attributes.Username, "uid"))
		fields.WriteString(textRow(r, "Attr: email", "attr_email", p.Attributes.Email, "mail"))
		fields.WriteString(textRow(r, "Attr: name", "attr_name", p.Attributes.Name, "cn"))
		fields.WriteString(textRow(r, "Attr: groups", "attr_groups", p.Attributes.Groups, "memberOf"))
		fields.WriteString(textRow(r, i18n.Tr(r, "admin_auth_providers.attr_unique_id"), "attr_unique_id", p.Attributes.UniqueID, "entryUUID"))
		fields.WriteString(`<input type="hidden" name="tls_verify_present" value="1">`)
		fields.WriteString(checkRow(r, "Verify TLS certificate", "tls_verify", p.EffectiveTLSVerify()))
		fields.WriteString(`<input type="hidden" name="enabled_present" value="1">`)
		fields.WriteString(checkRow(r, "Provider enabled", "enabled", p.IsEnabled()))
		fields.WriteString(checkRow(r, "Auto-register users on first login", "auto_register", p.AutoRegister))
	case "saml":
		var p config.SAMLProvider
		if idx := h.cfg.Server.Auth.SAML.Index(edit); edit != "" && idx != -1 {
			p, orig, title = h.cfg.Server.Auth.SAML.Providers[idx], edit, i18n.Tr(r, "admin_auth_providers.edit_provider")
		}
		fields.WriteString(textRow(r, "Name (slug)", "name", p.Name, "okta"))
		fields.WriteString(textRow(r, "Display Name", "display_name", p.DisplayName, "Okta SSO"))
		fields.WriteString(textRow(r, "IdP Metadata URL", "idp_metadata_url", p.IDPMetadataURL, "https://idp.caslink.test/metadata"))
		_, _ = fmt.Fprintf(&fields, `<div class="form-group"><label for="f_idp_metadata_xml">`+i18n.Tr(r, "admin_auth_providers.idp_metadata_xml")+`</label>`+
			`<textarea id="f_idp_metadata_xml" name="idp_metadata_xml" rows="4">%s</textarea></div>`,
			template.HTMLEscapeString(p.IDPMetadataXML))
		fields.WriteString(textRow(r, "SP Entity ID", "sp_entity_id", p.SPEntityID, ""))
		fields.WriteString(textRow(r, "ACS URL", "acs_url", p.ACSURL, ""))
		fields.WriteString(textRow(r, "Admin Groups (comma)", "admin_groups", strings.Join(p.AdminGroups, ", "), ""))
		fields.WriteString(textRow(r, "Attr: username", "attr_username", p.AttributeMapping.Username, ""))
		fields.WriteString(textRow(r, "Attr: email", "attr_email", p.AttributeMapping.Email, ""))
		fields.WriteString(textRow(r, "Attr: name", "attr_name", p.AttributeMapping.Name, ""))
		fields.WriteString(textRow(r, "Attr: groups", "attr_groups", p.AttributeMapping.Groups, "groups"))
		fields.WriteString(textRow(r, "SP Cert Path (manual cert)", "sp_cert_path", p.SPCertPath, ""))
		fields.WriteString(textRow(r, "SP Key Path (manual cert)", "sp_key_path", p.SPKeyPath, ""))
		fields.WriteString(checkRow(r, "Auto-generate SP certificate", "auto_generate_cert", p.UsesAutoGeneratedCertificate()))
		fields.WriteString(checkRow(r, "Auto-register users on first login", "auto_register", p.AutoRegister))
		fields.WriteString(`<input type="hidden" name="enabled_present" value="1">`)
		fields.WriteString(checkRow(r, "Provider enabled", "enabled", p.IsEnabled()))
	}
	actionPath := h.basePath() + "/security/auth/" + typ + "/new"
	if orig != "" {
		actionPath = h.basePath() + "/security/auth/" + typ + "/" + url.PathEscape(orig)
	}
	action := template.HTMLEscapeString(actionPath)

	certificatePanel := ""
	if typ == "saml" && orig != "" {
		if idx := h.cfg.Server.Auth.SAML.Index(orig); idx != -1 {
			certificatePanel = h.samlCertificatePanel(r, h.cfg.Server.Auth.SAML.Providers[idx])
		}
	}
	return fmt.Sprintf(`<div class="card"><h2>%s</h2>`+
		`<form method="POST" action="%s">`+
		`<input type="hidden" name="csrf_token" value="%s">`+
		`%s`+
		`<button type="submit" class="btn btn-primary">%s</button></form></div>%s`,
		template.HTMLEscapeString(title), action, csrf,
		fields.String(), i18n.Tr(r, "admin_auth_providers.save_provider"), certificatePanel)
}

// ConfigAuthProvidersAction handles POST /server/{adminPath}/security/auth/{type}
func (h *AdminHandler) ConfigAuthProvidersAction(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(chi.URLParam(r, "type"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	dest := h.basePath() + "/security/auth/" + typ
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, dest+"?err="+url.QueryEscape("invalid_form"), http.StatusSeeOther)
		return
	}
	admin := h.getAdminFromSession(r)
	var actorID *int64
	if admin != nil {
		actorID = &admin.ID
	}
	action := r.FormValue("action")
	if routeAction, ok := r.Context().Value(authProviderActionKey{}).(string); ok {
		action = routeAction
	}

	switch action {
	case "toggle_section":
		enabled := config.IsTruthy(r.FormValue("enabled"))
		switch typ {
		case "oidc":
			h.cfg.Server.Auth.OIDC.Enabled = enabled
		case "ldap":
			h.cfg.Server.Auth.LDAP.Enabled = enabled
		case "saml":
			h.cfg.Server.Auth.SAML.Enabled = enabled
		}
		if err := h.persistAuth(); err != nil {
			http.Redirect(w, r, dest+"?err="+url.QueryEscape("operation_failed"), http.StatusSeeOther)
			return
		}
		h.recordAudit(r, actorID, "auth_"+typ+"_section_toggle", "auth:"+typ, r.FormValue("enabled"))
		http.Redirect(w, r, dest+"?saved=section", http.StatusSeeOther)
		return

	case "delete":
		name := chi.URLParam(r, "provider")
		if name == "" {
			name = r.FormValue("name")
		}
		if r.FormValue("confirm") != name {
			http.Redirect(w, r, dest+"?err="+url.QueryEscape("confirmation_required"), http.StatusSeeOther)
			return
		}
		if err := h.deleteAuthProvider(typ, name); err != nil {
			http.Redirect(w, r, dest+"?err="+url.QueryEscape("operation_failed"), http.StatusSeeOther)
			return
		}
		h.recordAudit(r, actorID, "auth_provider_delete", typ+":"+name, "")
		http.Redirect(w, r, dest+"?saved=deleted", http.StatusSeeOther)
		return

	case "test":
		name := chi.URLParam(r, "provider")
		if name == "" {
			name = r.FormValue("name")
		}
		if _, err := h.testAuthProvider(r.Context(), typ, name); err != nil {
			h.recordAudit(r, actorID, "auth_provider_test_failed", typ+":"+name, err.Error())
			http.Redirect(w, r, dest+"?err="+url.QueryEscape("test_failed"), http.StatusSeeOther)
			return
		}
		h.recordAudit(r, actorID, "auth_provider_test", typ+":"+name, "")
		http.Redirect(w, r, dest+"?test=ok", http.StatusSeeOther)
		return

	case "enabled":
		name := chi.URLParam(r, "provider")
		if name == "" {
			http.NotFound(w, r)
			return
		}
		enabled := config.IsTruthy(r.FormValue("enabled"))
		var err error
		switch typ {
		case "oidc":
			idx := h.cfg.Server.Auth.OIDC.Index(name)
			if idx < 0 {
				err = errAuthNotFound
			} else {
				h.cfg.Server.Auth.OIDC.Providers[idx].Enabled = &enabled
			}
		case "ldap":
			idx := h.cfg.Server.Auth.LDAP.Index(name)
			if idx < 0 {
				err = errAuthNotFound
			} else {
				h.cfg.Server.Auth.LDAP.Providers[idx].Enabled = &enabled
			}
		case "saml":
			idx := h.cfg.Server.Auth.SAML.Index(name)
			if idx < 0 {
				err = errAuthNotFound
			} else {
				h.cfg.Server.Auth.SAML.Providers[idx].Enabled = &enabled
			}
		}
		if err == nil {
			err = h.persistAuth()
		}
		if err != nil {
			http.Redirect(w, r, dest+"?err=operation_failed", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return

	case "save":
		orig := strings.TrimSpace(chi.URLParam(r, "provider"))
		if orig == "" {
			orig = strings.TrimSpace(r.FormValue("orig"))
		}
		var err error
		var name string
		switch typ {
		case "oidc":
			p := oidcFromForm(r)
			name = p.Name
			err = h.upsertOIDC(orig, p)
		case "ldap":
			p := ldapFromForm(r)
			name = p.Name
			err = h.upsertLDAP(orig, p)
		case "saml":
			p := samlFromForm(r)
			name = p.Name
			err = h.upsertSAML(orig, p)
		}
		if err != nil {
			http.Redirect(w, r, dest+"?err="+url.QueryEscape("operation_failed"), http.StatusSeeOther)
			return
		}
		savedTok := "created"
		auditAction := "auth_provider_create"
		if orig != "" {
			savedTok, auditAction = "updated", "auth_provider_update"
		}
		h.recordAudit(r, actorID, auditAction, typ+":"+name, "")
		http.Redirect(w, r, dest+"?saved="+savedTok, http.StatusSeeOther)
		return

	default:
		http.Redirect(w, r, dest+"?err="+url.QueryEscape("invalid_action"), http.StatusSeeOther)
	}
}

// oidcFromForm builds an OIDC provider from form values (secrets untouched here).
func oidcFromForm(r *http.Request) config.OIDCProvider {
	rpInitiatedLogout := config.IsTruthy(r.FormValue("rp_initiated_logout"))
	p := config.OIDCProvider{
		Name:              strings.TrimSpace(r.FormValue("name")),
		DisplayName:       strings.TrimSpace(r.FormValue("display_name")),
		Issuer:            strings.TrimSpace(r.FormValue("issuer")),
		ClientID:          strings.TrimSpace(r.FormValue("client_id")),
		ClientSecret:      r.FormValue("client_secret"),
		Scopes:            splitCommaList(r.FormValue("scopes")),
		AutoRegister:      config.IsTruthy(r.FormValue("auto_register")),
		RPInitiatedLogout: &rpInitiatedLogout,
		BackchannelLogout: config.IsTruthy(r.FormValue("backchannel_logout")),
		AdminGroups:       splitCommaList(r.FormValue("admin_groups")),
		ClaimsMapping: config.OIDCClaimsMapping{
			Username: strings.TrimSpace(r.FormValue("claim_username")),
			Email:    strings.TrimSpace(r.FormValue("claim_email")),
			Name:     strings.TrimSpace(r.FormValue("claim_name")),
			Groups:   strings.TrimSpace(r.FormValue("claim_groups")),
		},
	}
	if r.FormValue("enabled_present") != "" {
		enabled := config.IsTruthy(r.FormValue("enabled"))
		p.Enabled = &enabled
	}
	return p
}

// ldapFromForm builds an LDAP provider from form values. tls_verify is a
// checkbox, which the browser omits entirely when unchecked — so a hidden
// "tls_verify_present" sentinel (always submitted by our own form) is used
// to distinguish "checkbox rendered and left unchecked" (explicit false)
// from "field never submitted at all" (leave nil so Normalize applies the
// secure tls_verify:true default instead of silently disabling verification).
func ldapFromForm(r *http.Request) config.LDAPProvider {
	var tlsVerify *bool
	if r.FormValue("tls_verify_present") != "" {
		v := config.IsTruthy(r.FormValue("tls_verify"))
		tlsVerify = &v
	}
	p := config.LDAPProvider{
		Name:         strings.TrimSpace(r.FormValue("name")),
		DisplayName:  strings.TrimSpace(r.FormValue("display_name")),
		Server:       strings.TrimSpace(r.FormValue("server")),
		BindDN:       strings.TrimSpace(r.FormValue("bind_dn")),
		BindPassword: r.FormValue("bind_password"),
		BaseDN:       strings.TrimSpace(r.FormValue("base_dn")),
		UserFilter:   strings.TrimSpace(r.FormValue("user_filter")),
		TLSMode:      strings.TrimSpace(r.FormValue("tls_mode")),
		TLSVerify:    tlsVerify,
		AutoRegister: config.IsTruthy(r.FormValue("auto_register")),
		AdminGroups:  splitCommaList(r.FormValue("admin_groups")),
		Attributes: config.LDAPAttributes{
			Username: strings.TrimSpace(r.FormValue("attr_username")),
			Email:    strings.TrimSpace(r.FormValue("attr_email")),
			Name:     strings.TrimSpace(r.FormValue("attr_name")),
			Groups:   strings.TrimSpace(r.FormValue("attr_groups")),
			UniqueID: strings.TrimSpace(r.FormValue("attr_unique_id")),
		},
	}
	if r.FormValue("enabled_present") != "" {
		enabled := config.IsTruthy(r.FormValue("enabled"))
		p.Enabled = &enabled
	}
	return p
}

// samlFromForm builds a SAML provider from form values.
func samlFromForm(r *http.Request) config.SAMLProvider {
	autoGenerate := config.IsTruthy(r.FormValue("auto_generate_cert"))
	p := config.SAMLProvider{
		Name:             strings.TrimSpace(r.FormValue("name")),
		DisplayName:      strings.TrimSpace(r.FormValue("display_name")),
		IDPMetadataURL:   strings.TrimSpace(r.FormValue("idp_metadata_url")),
		IDPMetadataXML:   strings.TrimSpace(r.FormValue("idp_metadata_xml")),
		SPEntityID:       strings.TrimSpace(r.FormValue("sp_entity_id")),
		ACSURL:           strings.TrimSpace(r.FormValue("acs_url")),
		AutoRegister:     config.IsTruthy(r.FormValue("auto_register")),
		AdminGroups:      splitCommaList(r.FormValue("admin_groups")),
		AutoGenerateCert: &autoGenerate,
		SPCertPath:       strings.TrimSpace(r.FormValue("sp_cert_path")),
		SPKeyPath:        strings.TrimSpace(r.FormValue("sp_key_path")),
		AttributeMapping: config.SAMLAttributeMapping{
			Username: strings.TrimSpace(r.FormValue("attr_username")),
			Email:    strings.TrimSpace(r.FormValue("attr_email")),
			Name:     strings.TrimSpace(r.FormValue("attr_name")),
			Groups:   strings.TrimSpace(r.FormValue("attr_groups")),
		},
	}
	if r.FormValue("enabled_present") != "" {
		enabled := config.IsTruthy(r.FormValue("enabled"))
		p.Enabled = &enabled
	}
	return p
}

// --------------------------------------------------------------------------
// Admin API
// --------------------------------------------------------------------------

// mapAuthErr writes the canonical error for an upsert/delete/test failure.
func mapAuthErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errAuthDuplicate):
		jsonAdminErr(w, http.StatusConflict, "CONFLICT", i18n.Tr(r, "admin_auth_providers.duplicate"))
	case errors.Is(err, errAuthNotFound):
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.not_found"))
	default:
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Tr(r, "admin_auth_providers.invalid_configuration"))
	}
}

// APIAuthProvidersList handles GET .../security/auth/{type}/providers
func (h *AdminHandler) APIAuthProvidersList(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(apiAuthProviderType(r))
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
		return
	}
	masked := h.cfg.Server.Auth.MaskedCopy()
	switch typ {
	case "oidc":
		jsonAdminOK(w, masked.OIDC.Providers)
	case "ldap":
		jsonAdminOK(w, masked.LDAP.Providers)
	case "saml":
		jsonAdminOK(w, masked.SAML.Providers)
	}
}

// APIAuthProviderGet handles GET .../providers/{provider}
func (h *AdminHandler) APIAuthProviderGet(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(apiAuthProviderType(r))
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
		return
	}
	name := chi.URLParam(r, "provider")
	masked := h.cfg.Server.Auth.MaskedCopy()
	switch typ {
	case "oidc":
		if i := masked.OIDC.Index(name); i != -1 {
			jsonAdminOK(w, masked.OIDC.Providers[i])
			return
		}
	case "ldap":
		if i := masked.LDAP.Index(name); i != -1 {
			jsonAdminOK(w, masked.LDAP.Providers[i])
			return
		}
	case "saml":
		if i := masked.SAML.Index(name); i != -1 {
			jsonAdminOK(w, masked.SAML.Providers[i])
			return
		}
	}
	jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.not_found"))
}

// APIAuthProviderCreate handles POST .../providers
func (h *AdminHandler) APIAuthProviderCreate(w http.ResponseWriter, r *http.Request) {
	h.apiAuthUpsert(w, r, "")
}

// APIAuthProviderUpdate handles PATCH .../providers/{provider}
func (h *AdminHandler) APIAuthProviderUpdate(w http.ResponseWriter, r *http.Request) {
	body, readErr := io.ReadAll(r.Body)
	var fields map[string]json.RawMessage
	decodeErr := json.Unmarshal(body, &fields)
	if readErr == nil && decodeErr == nil && len(fields) == 1 {
		if raw, ok := fields["enabled"]; ok {
			var enabled bool
			if err := json.Unmarshal(raw, &enabled); err != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_auth_providers.invalid_json"))
				return
			}
			typ, valid := validAuthType(apiAuthProviderType(r))
			name := chi.URLParam(r, "provider")
			if !valid {
				jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
				return
			}
			var err error
			switch typ {
			case "oidc":
				idx := h.cfg.Server.Auth.OIDC.Index(name)
				if idx < 0 {
					err = errAuthNotFound
				} else {
					h.cfg.Server.Auth.OIDC.Providers[idx].Enabled = &enabled
				}
			case "ldap":
				idx := h.cfg.Server.Auth.LDAP.Index(name)
				if idx < 0 {
					err = errAuthNotFound
				} else {
					h.cfg.Server.Auth.LDAP.Providers[idx].Enabled = &enabled
				}
			case "saml":
				http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
				return
			}
			if err == nil {
				err = h.persistAuth()
			}
			if err != nil {
				mapAuthErr(w, r, err)
				return
			}
			h.recordAudit(r, apiActorID(r), "auth_provider_enabled", typ+":"+name, fmt.Sprint(enabled))
			jsonAdminOK(w, map[string]any{"saved": true, "name": name, "enabled": enabled})
			return
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	h.apiAuthUpsert(w, r, chi.URLParam(r, "provider"))
}

// apiAuthUpsert decodes the JSON body and creates (orig=="") or updates a
// provider. On update the path name identifies the target and defaults the body
// name when omitted.
func (h *AdminHandler) apiAuthUpsert(w http.ResponseWriter, r *http.Request, orig string) {
	typ, ok := validAuthType(apiAuthProviderType(r))
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
		return
	}
	var err error
	var name string
	switch typ {
	case "oidc":
		var p config.OIDCProvider
		if derr := json.NewDecoder(r.Body).Decode(&p); derr != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_auth_providers.invalid_json"))
			return
		}
		if orig != "" && p.Name == "" {
			p.Name = orig
		}
		name = p.Name
		err = h.upsertOIDC(orig, p)
	case "ldap":
		var p config.LDAPProvider
		if derr := json.NewDecoder(r.Body).Decode(&p); derr != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_auth_providers.invalid_json"))
			return
		}
		if orig != "" && p.Name == "" {
			p.Name = orig
		}
		name = p.Name
		err = h.upsertLDAP(orig, p)
	case "saml":
		var p config.SAMLProvider
		if derr := json.NewDecoder(r.Body).Decode(&p); derr != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_auth_providers.invalid_json"))
			return
		}
		if orig != "" && p.Name == "" {
			p.Name = orig
		}
		name = p.Name
		err = h.upsertSAML(orig, p)
	}
	if err != nil {
		mapAuthErr(w, r, err)
		return
	}
	auditAction := "auth_provider_create"
	if orig != "" {
		auditAction = "auth_provider_update"
	}
	h.recordAudit(r, apiActorID(r), auditAction, typ+":"+name, "")
	jsonAdminOK(w, map[string]any{"saved": true, "name": name})
}

// APIAuthProviderDelete handles DELETE .../providers/{provider}
func (h *AdminHandler) APIAuthProviderDelete(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(apiAuthProviderType(r))
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
		return
	}
	name := chi.URLParam(r, "provider")
	if err := h.deleteAuthProvider(typ, name); err != nil {
		mapAuthErr(w, r, err)
		return
	}
	h.recordAudit(r, apiActorID(r), "auth_provider_delete", typ+":"+name, "")
	jsonAdminOK(w, map[string]any{"deleted": true, "name": name})
}

// APIAuthProviderTest handles POST .../providers/{provider}/test
func (h *AdminHandler) APIAuthProviderTest(w http.ResponseWriter, r *http.Request) {
	typ, ok := validAuthType(apiAuthProviderType(r))
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.unknown_type"))
		return
	}
	name := chi.URLParam(r, "provider")
	result, err := h.testAuthProvider(r.Context(), typ, name)
	if err != nil {
		if errors.Is(err, errAuthNotFound) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.not_found"))
			return
		}
		h.recordAudit(r, apiActorID(r), "auth_provider_test_failed", typ+":"+name, err.Error())
		jsonAdminErr(w, http.StatusBadGateway, "TEST_FAILED", i18n.Tr(r, "admin_auth_providers.test_failed"))
		return
	}
	h.recordAudit(r, apiActorID(r), "auth_provider_test", typ+":"+name, "")
	jsonAdminOK(w, result)
}

func authProviderLabel(r *http.Request, label string) string {
	keys := map[string]string{
		"Name (slug)": "name_slug", "Display Name": "display_name", "Issuer URL": "issuer_url", "Client ID": "client_id", "Client Secret": "client_secret", "leave blank to keep": "secret_keep_hint", "Scopes (comma)": "scopes", "Admin Groups (comma)": "admin_groups", "Claim: username": "claim_username", "Claim: email": "claim_email", "Claim: name": "claim_name", "Claim: groups": "claim_groups", "Auto-register users on first login": "auto_register", "Server URL": "server_url", "Bind DN": "bind_dn", "Bind Password": "bind_password", "Base DN": "base_dn", "User Filter": "user_filter", "TLS Mode (ldaps|starttls|none)": "tls_mode", "Attr: username": "attr_username", "Attr: email": "attr_email", "Attr: name": "attr_name", "Attr: groups": "attr_groups", "Verify TLS certificate": "verify_tls", "IdP Metadata URL": "idp_metadata_url", "IdP Metadata XML (alternative to URL)": "idp_metadata_xml", "SP Entity ID": "sp_entity_id", "ACS URL": "acs_url", "SP Cert Path (manual cert)": "sp_cert_path", "SP Key Path (manual cert)": "sp_key_path", "Auto-generate SP certificate": "auto_generate_cert",
	}
	if key, ok := keys[label]; ok {
		return i18n.Tr(r, "admin_auth_providers."+key)
	}
	return label
}
