package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type ldapAuthenticateFunc func(context.Context, config.LDAPProvider, string, string) (extauth.LDAPIdentity, error)

func (h *OIDCHandler) ldapProvider(name string) (config.LDAPProvider, bool) {
	if h == nil || h.config == nil || !h.config.Server.Auth.LDAP.Enabled {
		return config.LDAPProvider{}, false
	}
	for _, provider := range h.config.Server.Auth.LDAP.Providers {
		if strings.EqualFold(provider.Name, name) {
			return resolveLDAPProvider(h.config, provider)
		}
	}
	return config.LDAPProvider{}, false
}

func resolveLDAPProvider(cfg *config.ServerConfig, provider config.LDAPProvider) (config.LDAPProvider, bool) {
	if cfg == nil || !cfg.Server.Auth.LDAP.Enabled || !provider.IsEnabled() || strings.TrimSpace(provider.Server) == "" || strings.TrimSpace(provider.BaseDN) == "" {
		return config.LDAPProvider{}, false
	}
	if provider.BindPassword != "" {
		key, err := appcrypto.DecodeKey(cfg.Server.Security.RuntimeEncryptionKey())
		if err != nil {
			return config.LDAPProvider{}, false
		}
		provider.BindPassword, err = config.DecryptSecret(key, provider.BindPassword)
		if err != nil {
			return config.LDAPProvider{}, false
		}
	}
	return provider, true
}

func (h *OIDCHandler) enabledLDAPLinks() []oidcProviderLink {
	if h == nil || h.config == nil || !h.config.Server.Auth.LDAP.Enabled {
		return nil
	}
	links := make([]oidcProviderLink, 0, len(h.config.Server.Auth.LDAP.Providers))
	for _, provider := range h.config.Server.Auth.LDAP.Providers {
		if _, ok := h.ldapProvider(provider.Name); !ok {
			continue
		}
		name := strings.TrimSpace(provider.DisplayName)
		if name == "" {
			name = provider.Name
		}
		links = append(links, oidcProviderLink{DisplayName: name, URL: "/server/auth/ldap/" + url.PathEscape(provider.Name)})
	}
	return links
}

// LDAPChooser lists only providers whose family and individual switches are enabled.
func (h *OIDCHandler) LDAPChooser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	providers := h.enabledLDAPLinks()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	data := struct {
		tmpl.Data
		Providers []oidcProviderLink
	}{Data: newPageData(h.config, r, i18n.Tr(r, "auth.ldap_choose_provider"), nil), Providers: providers}
	h.renderer.Render(w, "template/auth/ldap_chooser.tmpl", data)
}

// LDAPLogin renders the provider form and authenticates its submitted credentials.
func (h *OIDCHandler) LDAPLogin(w http.ResponseWriter, r *http.Request) {
	provider, ok := h.ldapProvider(chi.URLParam(r, "provider"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		h.renderLDAPLogin(w, r, provider, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.renderLDAPLogin(w, r, provider, i18n.Tr(r, "auth.ldap_invalid_request"), http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	if len(username) > 256 || len(password) > 1024 || username == "" || password == "" {
		h.renderLDAPLogin(w, r, provider, i18n.Tr(r, "auth.ldap_invalid_credentials"), http.StatusUnauthorized)
		return
	}
	identity, err := h.authenticateLDAP(r.Context(), provider, username, password)
	if ldapProviderConfigurationFailure(err, identity) {
		h.renderLDAPLogin(w, r, provider, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	if err != nil || strings.TrimSpace(identity.ExternalID) == "" {
		h.renderLDAPLogin(w, r, provider, i18n.Tr(r, "auth.ldap_invalid_credentials"), http.StatusUnauthorized)
		return
	}
	h.completeLDAPLogin(w, r, provider, identity)
}

func ldapProviderConfigurationFailure(err error, identity extauth.LDAPIdentity) bool {
	var configErr *extauth.LDAPProviderConfigurationError
	if errors.As(err, &configErr) {
		return true
	}
	return err == nil && strings.TrimSpace(identity.ExternalID) == ""
}

func (h *OIDCHandler) renderLDAPLogin(w http.ResponseWriter, r *http.Request, provider config.LDAPProvider, message string, status int) {
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	displayName := strings.TrimSpace(provider.DisplayName)
	if displayName == "" {
		displayName = provider.Name
	}
	data := struct {
		tmpl.Data
		ProviderName string
		DisplayName  string
		Error        string
	}{Data: newPageData(h.config, r, i18n.Tr(r, "auth.ldap_sign_in"), nil), ProviderName: provider.Name, DisplayName: displayName, Error: message}
	h.renderer.Render(w, "template/auth/ldap_login.tmpl", data)
}

func (h *OIDCHandler) authenticateLDAP(ctx context.Context, provider config.LDAPProvider, username, password string) (extauth.LDAPIdentity, error) {
	if h.ldapAuthenticate != nil {
		return h.ldapAuthenticate(ctx, provider, username, password)
	}
	return (extauth.LDAPAuthenticator{Provider: provider}).Authenticate(ctx, username, password)
}

// APILDAPProviders returns only enabled providers available to native clients.
func (h *OIDCHandler) APILDAPProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	providers := h.enabledLDAPLinks()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	type providerItem struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	}
	items := make([]providerItem, 0, len(providers))
	for _, provider := range h.config.Server.Auth.LDAP.Providers {
		if _, ok := h.ldapProvider(provider.Name); !ok {
			continue
		}
		displayName := strings.TrimSpace(provider.DisplayName)
		if displayName == "" {
			displayName = provider.Name
		}
		items = append(items, providerItem{ID: provider.Name, DisplayName: displayName})
	}
	respondJSON(w, http.StatusOK, map[string]any{"providers": items})
}

// APILDAPLogin authenticates an already-mapped LDAP identity for a native client.
func (h *OIDCHandler) APILDAPLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	providerName := chi.URLParam(r, "provider")
	provider, ok := h.ldapProvider(providerName)
	if !ok {
		h.recordLDAPAPIFailure(r, "")
		respondErrorCode(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		h.recordLDAPAPIFailure(r, provider.Name)
		respondErrorCode(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", i18n.Tr(r, "errors.unauthorized"))
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || len(username) > 256 || len(body.Password) == 0 || len(body.Password) > 1024 {
		h.recordLDAPAPIFailure(r, provider.Name)
		respondErrorCode(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", i18n.Tr(r, "errors.unauthorized"))
		return
	}
	identity, err := h.authenticateLDAP(r.Context(), provider, username, body.Password)
	if ldapProviderConfigurationFailure(err, identity) {
		respondErrorCode(w, http.StatusServiceUnavailable, "PROVIDER_CONFIGURATION_ERROR", i18n.Tr(r, "errors.server_error"))
		return
	}
	if err != nil || strings.TrimSpace(identity.ExternalID) == "" {
		h.recordLDAPAPIFailure(r, provider.Name)
		respondErrorCode(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if err := h.completeLDAPAPILogin(w, r, provider, identity); err != nil {
		if err == errLDAPLoginUnmapped {
			h.recordLDAPAPIFailure(r, provider.Name)
			respondErrorCode(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", i18n.Tr(r, "errors.unauthorized"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
	}
}

// APILDAPExchange completes a native LDAP login after browser onboarding.
func (h *OIDCHandler) APILDAPExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	provider, ok := h.ldapProvider(chi.URLParam(r, "provider"))
	if !ok {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	h.exchangeNativeOIDCLogin(w, r, provider.Name)
}

var errLDAPLoginUnmapped = errors.New("LDAP identity is not mapped to an existing account")

func (h *OIDCHandler) completeLDAPAPILogin(w http.ResponseWriter, r *http.Request, provider config.LDAPProvider, identity extauth.LDAPIdentity) error {
	source := "ldap:" + provider.Name
	externalID := strings.TrimSpace(identity.ExternalID)
	if externalID == "" {
		return &extauth.LDAPProviderConfigurationError{Attribute: provider.Attributes.UniqueID, Reason: "directory did not return the configured unique ID"}
	}
	account, err := h.authService.FindExternalAccount(r.Context(), source, externalID)
	if err != nil {
		return err
	}
	adminAllowed := matchesConfiguredGroup(identity.Groups, provider.AdminGroups)
	userRole := mappedOIDCRole(identity.Groups, provider.RoleMapping)
	var userType string
	var userID int64
	if account.Admin != nil {
		if !adminAllowed {
			return errLDAPLoginUnmapped
		}
		admin, err := h.authService.GetAdminByID(r.Context(), account.Admin.ID)
		if err != nil || admin.Disabled {
			return errLDAPLoginUnmapped
		}
		if err := h.authService.SyncExternalAccount(r.Context(), source, externalID, identity.Email, identity.Name, userRole, identity.Groups); err != nil {
			return err
		}
		userType, userID = "admin", admin.ID
	} else if account.User != nil && !adminAllowed {
		user, err := h.authService.GetUserByID(r.Context(), account.User.ID)
		if err != nil {
			return errLDAPLoginUnmapped
		}
		if err := h.authService.SyncExternalAccount(r.Context(), source, externalID, identity.Email, identity.Name, userRole, identity.Groups); err != nil {
			return err
		}
		userType, userID = "user", user.ID
	} else if account.Admin == nil && account.User == nil && !adminAllowed && !provider.AutoRegister {
		return errLDAPLoginUnmapped
	} else {
		principal := oidcPreAuthState{
			Kind: "ldap", Provider: provider.Name, Subject: externalID,
			Username: identity.Username, Email: identity.Email, DisplayName: identity.Name,
			Role: userRole, Groups: identity.Groups, Admin: adminAllowed,
			AllowCustom: provider.UsernameResolution.AllowCustomOnFirstLogin,
		}
		candidate, err := h.availableCandidate(r, candidateFromPrincipal(principal), principal.Admin)
		if err != nil {
			return err
		}
		principal.Username = candidate
		requestID, err := h.storeNativeLDAPOnboarding(provider.Name, principal)
		if err != nil {
			return err
		}
		redirectURL := requestBaseURL(r, h.config) + "/server/auth/external/username?request_id=" + url.QueryEscape(requestID)
		respondJSON(w, http.StatusAccepted, map[string]string{
			"status": "username_required", "request_id": requestID, "redirect_url": redirectURL,
		})
		return nil
	}
	requiresMFA, err := h.externalLoginRequiresMFA(r, userType, userID)
	if err != nil {
		return err
	}
	if requiresMFA {
		partialToken, err := h.authService.IssuePartialSession(r.Context(), userType, userID)
		if err != nil {
			return err
		}
		respondJSON(w, http.StatusAccepted, map[string]any{
			"requires_2fa":  true,
			"partial_token": partialToken,
			"expires_in":    300,
		})
		return nil
	}
	if h.tokenService == nil {
		return errors.New("API token service is unavailable")
	}
	required, err := h.authService.PasswordChangeRequired(r.Context(), userType, userID)
	if err != nil {
		return fmt.Errorf("check LDAP password lifecycle: %w", err)
	}
	expires := time.Now().UTC().Add(24 * time.Hour)
	token, err := h.tokenService.CreateToken(r.Context(), userID, userType, "login", []string{"global"}, &expires)
	if err != nil {
		return err
	}
	recordLoginAudit(r, h.authService, h.auditService, userType, userID, "ldap", "")
	response := map[string]any{"token": token}
	if required {
		response["must_change_password"] = true
	}
	respondJSON(w, http.StatusOK, response)
	return nil
}

func (h *OIDCHandler) recordLDAPAPIFailure(r *http.Request, provider string) {
	_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "unknown", 0, realClientIP(r), r.UserAgent(), "invalid_ldap_credentials")
	if h.auditService != nil {
		resource := "ldap:provider"
		if provider != "" {
			resource = "ldap:" + provider
		}
		_ = h.auditService.RecordEvent(r.Context(), nil, "system", "ldap.login_failed", resource, "reason=invalid_credentials", realClientIP(r), r.UserAgent())
	}
}

func (h *OIDCHandler) completeLDAPLogin(w http.ResponseWriter, r *http.Request, provider config.LDAPProvider, identity extauth.LDAPIdentity) {
	source := "ldap:" + provider.Name
	externalID := strings.TrimSpace(identity.ExternalID)
	if externalID == "" {
		h.oidcError(w, r, http.StatusServiceUnavailable, i18n.Tr(r, "errors.server_error"))
		return
	}
	account, err := h.authService.FindExternalAccount(r.Context(), source, externalID)
	if err != nil {
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to resolve the external account")
		return
	}
	adminAllowed := matchesConfiguredGroup(identity.Groups, provider.AdminGroups)
	role := mappedOIDCRole(identity.Groups, provider.RoleMapping)
	if account.Admin != nil && adminAllowed {
		if err := h.authService.SyncExternalAccount(r.Context(), source, externalID, identity.Email, identity.Name, role, identity.Groups); err != nil {
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to update the external account")
			return
		}
		h.finishExternalLogin(w, r, account.Admin, nil, "", "ldap")
		return
	}
	if account.Admin != nil && !adminAllowed && account.User == nil {
		h.oidcError(w, r, http.StatusForbidden, "This identity is not provisioned for sign-in")
		return
	}
	if account.User != nil && !adminAllowed {
		if err := h.authService.SyncExternalAccount(r.Context(), source, externalID, identity.Email, identity.Name, role, identity.Groups); err != nil {
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to update the external account")
			return
		}
		h.finishExternalLogin(w, r, nil, account.User, "", "ldap")
		return
	}
	if account.Admin == nil && account.User == nil && !adminAllowed && !provider.AutoRegister {
		h.oidcError(w, r, http.StatusForbidden, "This identity is not provisioned for sign-in")
		return
	}
	principal := oidcPreAuthState{
		Kind: "ldap", Provider: provider.Name, Subject: externalID,
		Username: identity.Username, Email: identity.Email, DisplayName: identity.Name,
		Role: role, Groups: identity.Groups, Admin: adminAllowed,
		AllowCustom: provider.UsernameResolution.AllowCustomOnFirstLogin,
		Expires:     time.Now().Add(oidcPreAuthTTL).Unix(),
	}
	candidate, err := h.availableCandidate(r, candidateFromPrincipal(principal), principal.Admin)
	if err != nil {
		h.oidcError(w, r, http.StatusConflict, "No available username could be suggested")
		return
	}
	principal.Username = candidate
	if err := h.setEncryptedCookie(w, r, oidcPreAuthCookie, "/", principal, oidcPreAuthTTL); err != nil {
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to continue sign-in")
		return
	}
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}
