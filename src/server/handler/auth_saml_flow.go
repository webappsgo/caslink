package handler

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/go-chi/chi/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type samlBrowserTransaction struct {
	Provider  string
	RequestID string
	Relay     string
	NativeID  string
	Expires   time.Time
}

type samlLogoutTransaction struct {
	Provider  string
	RequestID string
	Relay     string
	Expires   int64
	Native    bool
	UserType  string
	UserID    int64
}

func (h *OIDCHandler) enabledSAMLLinks() []oidcProviderLink {
	if h == nil || h.config == nil || !h.config.Server.Auth.SAML.Enabled {
		return nil
	}
	links := make([]oidcProviderLink, 0, len(h.config.Server.Auth.SAML.Providers))
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		if !provider.IsEnabled() {
			continue
		}
		displayName := strings.TrimSpace(provider.DisplayName)
		if displayName == "" {
			displayName = provider.Name
		}
		links = append(links, oidcProviderLink{DisplayName: displayName, URL: "/server/auth/saml/" + url.PathEscape(provider.Name)})
	}
	return links
}

// SAMLChooser lists enabled providers for browser sign-in.
func (h *OIDCHandler) SAMLChooser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	providers := h.enabledSAMLLinks()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	data := struct {
		tmpl.Data
		Providers []oidcProviderLink
	}{Data: newPageData(h.config, r, i18n.Tr(r, "auth.saml_choose_provider"), nil), Providers: providers}
	h.renderer.Render(w, "template/auth/saml_chooser.tmpl", data)
}

// APISAMLProviders lists enabled SAML providers for native clients.
func (h *OIDCHandler) APISAMLProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h == nil || h.config == nil {
		http.NotFound(w, r)
		return
	}
	providers := h.enabledSAMLLinks()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	type providerItem struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	}
	items := make([]providerItem, 0, len(providers))
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		if !h.config.Server.Auth.SAML.Enabled || !provider.IsEnabled() {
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

func (h *OIDCHandler) samlProvider(name string) (config.SAMLProvider, bool) {
	if h == nil || h.config == nil {
		return config.SAMLProvider{}, false
	}
	if !h.config.Server.Auth.SAML.Enabled {
		if h.samlProviders != nil {
			h.samlProviders.Clear()
		}
		return config.SAMLProvider{}, false
	}
	names := make([]string, 0, len(h.config.Server.Auth.SAML.Providers))
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		names = append(names, provider.Name)
	}
	if h.samlProviders != nil {
		h.samlProviders.Retain(names)
	}
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		if strings.EqualFold(provider.Name, name) {
			if !provider.IsEnabled() && h.samlProviders != nil {
				h.samlProviders.Remove(provider.Name)
			}
			return provider, provider.IsEnabled()
		}
	}
	if h.samlProviders != nil {
		h.samlProviders.Remove(name)
	}
	return config.SAMLProvider{}, false
}

func (h *OIDCHandler) samlServiceProvider(ctx context.Context, provider config.SAMLProvider) (*saml.ServiceProvider, error) {
	var metadataBytes []byte
	if strings.TrimSpace(provider.IDPMetadataXML) != "" {
		metadataBytes = []byte(provider.IDPMetadataXML)
	} else {
		var err error
		metadataBytes, err = fetchSAMLMetadata(ctx, provider.IDPMetadataURL)
		if err != nil {
			return nil, err
		}
	}
	metadata, err := extauth.ParseSAMLIDPMetadata(metadataBytes)
	if err != nil {
		return nil, err
	}
	key, err := appcrypto.DecodeKey(h.config.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return nil, err
	}
	certificate, signingKey, err := decodeSAMLSPMaterial(provider, key, h.configDir)
	if err != nil {
		return nil, err
	}
	return h.samlProviders.GetOrBuild(provider, metadata, signingKey, certificate, h.samlReplay)
}

func fetchSAMLMetadata(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("SAML metadata URL must be an absolute HTTPS URL")
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil || len(ips) == 0 {
		return nil, errors.New("SAML metadata host cannot be resolved")
	}
	for _, ip := range ips {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return nil, errors.New("SAML metadata URL resolves to a non-public address")
		}
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var body []byte
	err = httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, u.String(), nil)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
		if readErr == nil && len(body) > 2<<20 {
			return errors.New("SAML metadata response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return nil, fmt.Errorf("SAML metadata response: %w", err)
	}
	return body, nil
}

// SAMLBegin starts an SP-initiated browser request or returns its URL to a native client.
func (h *OIDCHandler) SAMLBegin(w http.ResponseWriter, r *http.Request) {
	provider, ok := h.samlProvider(chi.URLParam(r, "provider"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	needsSetup, setupErr := h.authService.NeedsSetup(r.Context())
	if setupErr != nil {
		h.oidcError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if needsSetup {
		h.oidcError(w, r, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), provider)
	if err != nil {
		h.samlFailure(w, r, provider.Name, "provider_unavailable", http.StatusServiceUnavailable)
		return
	}
	relay, err := newOIDCOpaqueValue()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	native := strings.HasPrefix(r.URL.Path, "/api/")
	nativeID := ""
	if native {
		nativeID, err = h.storeNativeOIDCTransaction(provider.Name, extauth.OIDCTransaction{State: relay})
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
			return
		}
	}
	request, err := extauth.StartSAMLAuthentication(sp, relay)
	if err != nil {
		h.discardNativeOIDCTransaction(nativeID)
		h.samlFailure(w, r, provider.Name, "request_failed", http.StatusBadGateway)
		return
	}
	tx := samlBrowserTransaction{Provider: provider.Name, RequestID: request.RequestID, Relay: relay, NativeID: nativeID, Expires: time.Now().Add(oidcTransactionTTL)}
	h.mu.Lock()
	if len(h.samlTransactions) >= maxPendingNativeOIDCLogins {
		h.mu.Unlock()
		h.discardNativeOIDCTransaction(nativeID)
		http.Error(w, i18n.Tr(r, "errors.rate_limited"), http.StatusServiceUnavailable)
		return
	}
	h.samlTransactions[relay] = tx
	if native {
		h.samlNativeExpiry[nativeID] = tx.Expires
	}
	h.mu.Unlock()
	if native {
		respondJSON(w, http.StatusOK, map[string]string{"redirect_url": request.RedirectURL, "request_id": nativeID})
		return
	}
	if err := h.setSignedCookie(w, r, "caslink_saml_transaction", "/server/auth/saml/"+provider.Name+"/acs", oidcTransactionState{Provider: provider.Name, State: relay, Expires: tx.Expires.Unix()}, oidcTransactionTTL); err != nil {
		h.discardSAMLTransaction(relay)
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	forceSAMLPostCookie(w, "caslink_saml_transaction")
	http.Redirect(w, r, request.RedirectURL, http.StatusSeeOther)
}

func (h *OIDCHandler) discardSAMLTransaction(relay string) {
	h.mu.Lock()
	tx := h.samlTransactions[relay]
	delete(h.samlTransactions, relay)
	h.mu.Unlock()
	h.discardNativeOIDCTransaction(tx.NativeID)
}

func (h *OIDCHandler) removeSAMLBrowserTransaction(relay string) {
	h.mu.Lock()
	delete(h.samlTransactions, relay)
	h.mu.Unlock()
}

func (h *OIDCHandler) SAMLACS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	provider, ok := h.samlProvider(chi.URLParam(r, "provider"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		h.samlFailure(w, r, provider.Name, "invalid_response", http.StatusBadRequest)
		return
	}
	relay := r.PostForm.Get("RelayState")
	var tx samlBrowserTransaction
	if relay != "" {
		h.mu.Lock()
		tx, ok = h.samlTransactions[relay]
		if ok && (tx.Provider != provider.Name || !tx.Expires.After(time.Now())) {
			delete(h.samlTransactions, relay)
			ok = false
		}
		h.mu.Unlock()
		if !ok {
			h.samlFailure(w, r, provider.Name, "invalid_state", http.StatusUnauthorized)
			return
		}
	}
	if relay == "" && !provider.AllowIDPInitiated {
		h.samlFailure(w, r, provider.Name, "unsolicited_response", http.StatusUnauthorized)
		return
	}
	if tx.NativeID == "" && relay != "" {
		var browser oidcTransactionState
		if h.readSignedCookie(r, "caslink_saml_transaction", &browser) != nil || browser.Provider != provider.Name || subtle.ConstantTimeCompare([]byte(browser.State), []byte(relay)) != 1 || browser.Expires < time.Now().Unix() {
			h.discardSAMLTransaction(relay)
			h.samlFailure(w, r, provider.Name, "invalid_state", http.StatusUnauthorized)
			return
		}
		h.clearCookie(w, r, "caslink_saml_transaction", "/server/auth/saml/"+provider.Name+"/acs")
	}
	if tx.NativeID != "" {
		claimedID, _, claimed := h.claimNativeOIDCTransaction(provider.Name, relay)
		if !claimed || claimedID != tx.NativeID {
			h.discardSAMLTransaction(relay)
			h.samlFailure(w, r, provider.Name, "invalid_state", http.StatusUnauthorized)
			return
		}
	}
	h.removeSAMLBrowserTransaction(relay)
	if tx.Expires.IsZero() {
		tx.Expires = time.Now().Add(oidcPreAuthTTL)
	}
	sp, err := h.samlServiceProvider(r.Context(), provider)
	if err != nil {
		h.discardSAMLTransaction(relay)
		h.samlFailure(w, r, provider.Name, "provider_unavailable", http.StatusServiceUnavailable)
		return
	}
	requestIDs := []string(nil)
	if tx.RequestID != "" {
		requestIDs = []string{tx.RequestID}
	}
	identity, err := extauth.ParseSAMLAssertionWithMapping(sp, r.PostForm.Get("SAMLResponse"), requestIDs, sp.AcsURL, provider.AttributeMapping.ExternalID, mustSAMLDuration(provider.ClockSkew))
	if err != nil {
		h.discardSAMLTransaction(relay)
		h.samlFailure(w, r, provider.Name, "assertion_rejected", http.StatusUnauthorized)
		return
	}
	h.resolveSAMLIdentity(w, r, provider, identity, tx)
}

func mustSAMLDuration(raw string) time.Duration {
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < 0 || duration > 10*time.Minute {
		return 2 * time.Minute
	}
	return duration
}

func (h *OIDCHandler) resolveSAMLIdentity(w http.ResponseWriter, r *http.Request, provider config.SAMLProvider, identity extauth.SAMLIdentity, tx samlBrowserTransaction) {
	attrs := identity.Attributes
	principal := oidcPreAuthState{Kind: "saml", Provider: provider.Name, Subject: identity.ExternalID, SAMLNameID: identity.NameID, SAMLSessionIndex: identity.SessionIndex, EmailVerified: true, Groups: attrs[provider.AttributeMapping.Groups], Admin: matchesConfiguredGroup(attrs[provider.AttributeMapping.Groups], provider.AdminGroups), AllowCustom: provider.UsernameResolution.AllowCustomOnFirstLogin, RequestID: tx.NativeID, Expires: tx.Expires.Unix()}
	principal.Username = firstSAMLConfiguredAttribute(attrs, provider.AttributeMapping.Username)
	principal.Email = firstSAMLConfiguredAttribute(attrs, provider.AttributeMapping.Email)
	principal.DisplayName = firstSAMLConfiguredAttribute(attrs, provider.AttributeMapping.Name)
	if principal.Username == "" {
		principal.Username = principal.Email
	}
	if principal.DisplayName == "" {
		principal.DisplayName = principal.Username
	}
	source := "saml:" + provider.Name
	account, err := h.authService.FindExternalAccount(r.Context(), source, identity.ExternalID)
	if err != nil {
		h.removeSAMLBrowserTransaction(tx.Relay)
		h.samlFailure(w, r, provider.Name, "account_lookup_failed", http.StatusInternalServerError)
		return
	}
	role := mappedOIDCRole(principal.Groups, provider.RoleMapping)
	adminAllowed := principal.Admin
	if account.Admin != nil && !adminAllowed {
		if account.Admin.IsPrimary {
			h.samlFailure(w, r, provider.Name, "primary_admin_group_required", http.StatusForbidden)
			return
		}
		if _, err := h.authService.DeleteAdmin(r.Context(), account.Admin.Username); err != nil {
			h.samlFailure(w, r, provider.Name, "admin_revocation_failed", http.StatusInternalServerError)
			return
		}
		if h.auditService != nil {
			adminID := account.Admin.ID
			if err := h.auditService.RecordEvent(r.Context(), &adminID, "system", "saml.admin_revoked", "admin:"+fmt.Sprint(adminID), "provider="+provider.Name, realClientIP(r), r.UserAgent()); err != nil {
				log.Printf("[audit] failed to record SAML administrator revocation: %v", err)
			}
		}
		account.Admin = nil
	}
	if account.Admin != nil && adminAllowed {
		if err := h.authService.SyncExternalAccount(r.Context(), source, identity.ExternalID, principal.Email, principal.DisplayName, role, principal.Groups); err != nil {
			h.samlFailure(w, r, provider.Name, "account_sync_failed", http.StatusInternalServerError)
			return
		}
		h.removeSAMLBrowserTransaction(tx.Relay)
		h.finishExternalLoginWithSAML(w, r, account.Admin, nil, tx.NativeID, "saml", provider.Name, identity.NameID, identity.SessionIndex)
		return
	}
	if account.Admin != nil && !adminAllowed {
		h.samlFailure(w, r, provider.Name, "admin_group_required", http.StatusForbidden)
		return
	}
	if account.User != nil {
		if err := h.authService.SyncExternalAccount(r.Context(), source, identity.ExternalID, principal.Email, principal.DisplayName, role, principal.Groups); err != nil {
			h.samlFailure(w, r, provider.Name, "account_sync_failed", http.StatusInternalServerError)
			return
		}
		h.discardSAMLTransaction(tx.Relay)
		h.finishExternalLoginWithSAML(w, r, nil, account.User, tx.NativeID, "saml", provider.Name, identity.NameID, identity.SessionIndex)
		return
	}
	if !adminAllowed && !provider.AutoRegister {
		h.samlFailure(w, r, provider.Name, "registration_disabled", http.StatusForbidden)
		return
	}
	principal.Role = role
	candidate, err := h.availableCandidate(r, candidateFromPrincipal(principal), principal.Admin)
	if err != nil {
		h.samlFailure(w, r, provider.Name, "username_unavailable", http.StatusConflict)
		return
	}
	principal.Username = candidate
	if err := h.setEncryptedCookie(w, r, oidcPreAuthCookie, "/", principal, time.Until(tx.Expires)); err != nil {
		h.samlFailure(w, r, provider.Name, "onboarding_failed", http.StatusInternalServerError)
		return
	}
	h.removeSAMLBrowserTransaction(tx.Relay)
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}

func firstSAMLConfiguredAttribute(attributes map[string][]string, name string) string {
	values := attributes[name]
	if len(values) == 0 {
		return ""
	}
	return strings.TrimSpace(values[0])
}

func (h *OIDCHandler) samlFailure(w http.ResponseWriter, r *http.Request, provider, reason string, status int) {
	if h.auditService != nil {
		if err := h.auditService.RecordEvent(r.Context(), nil, "anonymous", "saml.login_failed", "saml:"+provider, "reason="+reason, realClientIP(r), r.UserAgent()); err != nil {
			log.Printf("[audit] failed to record SAML login failure: %v", err)
		}
	}
	http.Error(w, http.StatusText(status), status)
}

func (h *OIDCHandler) recordSAMLLogin(r *http.Request, accountType string, accountID int64, provider string) {
	if h.auditService == nil {
		return
	}
	resource := accountType + ":" + fmt.Sprint(accountID)
	if err := h.auditService.RecordEvent(r.Context(), &accountID, accountType, "saml.login", resource, "provider="+provider, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record SAML login: %v", err)
	}
}

// SAMLExchange returns 202 while the browser flow is pending, then consumes its
// one-time native login code and returns the completed credential response.
func (h *OIDCHandler) SAMLExchange(w http.ResponseWriter, r *http.Request) {
	var request struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || strings.TrimSpace(request.RequestID) == "" {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	h.mu.Lock()
	for id, expires := range h.samlNativeExpiry {
		if expires.Add(oidcTransactionTTL).Before(time.Now()) {
			delete(h.samlNativeExpiry, id)
		}
	}
	login := h.nativeLogins[request.RequestID]
	if login == nil {
		expires, known := h.samlNativeExpiry[request.RequestID]
		delete(h.samlNativeExpiry, request.RequestID)
		h.mu.Unlock()
		if known && !expires.After(time.Now()) {
			respondErrorCode(w, http.StatusGone, "LOGIN_EXPIRED", i18n.Tr(r, "errors.token_expired"))
			return
		}
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !strings.EqualFold(login.Provider, chi.URLParam(r, "provider")) {
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !login.Expires.After(time.Now()) {
		h.deleteNativeOIDCLoginLocked(request.RequestID)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusGone, "LOGIN_EXPIRED", i18n.Tr(r, "errors.token_expired"))
		return
	}
	if !login.Completed {
		h.mu.Unlock()
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	if request.Code != "" && subtle.ConstantTimeCompare([]byte(login.Code), []byte(request.Code)) != 1 {
		h.deleteNativeOIDCLoginLocked(request.RequestID)
		h.mu.Unlock()
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	response := login.Response
	h.deleteNativeOIDCLoginLocked(request.RequestID)
	delete(h.samlNativeExpiry, request.RequestID)
	h.mu.Unlock()
	respondJSON(w, http.StatusOK, response)
}

// SAMLAPILogout revokes the bearer token and returns a signed IdP logout URL
// for native clients to open in the system browser.
func (h *OIDCHandler) SAMLAPILogout(w http.ResponseWriter, r *http.Request) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || (record.OwnerType != "admin" && record.OwnerType != "user") {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	provider, ok := h.samlProvider(chi.URLParam(r, "provider"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if h.tokenService == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	source, nameID, sessionIndex, err := h.tokenService.SAMLTokenIdentity(r.Context(), record.ID)
	if err != nil || source != "saml:"+provider.Name || nameID == "" {
		respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
		return
	}
	if err := h.tokenService.RevokeToken(r.Context(), record.ID, record.OwnerType, record.OwnerID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	setClearSiteDataHeader(w, clearSiteDataTokenRevocation)
	if !provider.SLOEnabled {
		respondJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), provider)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	endpoint, err := url.Parse(provider.IDPSLOURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Fragment != "" {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	request, err := sp.MakeLogoutRequest(endpoint.String(), nameID)
	if err != nil {
		respondError(w, http.StatusBadGateway, i18n.Tr(r, "errors.server_error"))
		return
	}
	if sessionIndex != "" {
		request.SessionIndex = &saml.SessionIndex{Value: sessionIndex}
	}
	request.Signature = nil
	if err := sp.SignLogoutRequest(request); err != nil {
		respondError(w, http.StatusBadGateway, i18n.Tr(r, "errors.server_error"))
		return
	}
	relay, err := newOIDCOpaqueValue()
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	tx := samlLogoutTransaction{Provider: provider.Name, RequestID: request.ID, Relay: relay, Expires: time.Now().Add(oidcTransactionTTL).Unix(), Native: true}
	tx.UserType, tx.UserID = record.OwnerType, record.OwnerID
	h.mu.Lock()
	if len(h.samlLogouts) >= maxPendingNativeOIDCLogins {
		h.mu.Unlock()
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	h.samlLogouts[relay] = tx
	h.mu.Unlock()
	h.recordSAMLLogoutAudit(r, "saml.slo_initiated", record.OwnerType, record.OwnerID, provider.Name, "sp")
	respondJSON(w, http.StatusOK, map[string]string{"redirect_url": request.Redirect(relay).String()})
}

// SAMLLogout ends the current SAML browser session before redirecting to the IdP.
func (h *OIDCHandler) SAMLLogout(w http.ResponseWriter, r *http.Request) {
	provider, ok := h.samlProvider(chi.URLParam(r, "provider"))
	if !ok || !provider.SLOEnabled {
		http.NotFound(w, r)
		return
	}
	var userType, sessionID string
	for _, candidate := range []string{"admin", "user"} {
		cookie, err := r.Cookie(h.authService.SessionCookieName(candidate))
		if err != nil || cookie.Value == "" {
			continue
		}
		id, err := h.authService.VerifySessionCookie(r.Context(), candidate, cookie.Value)
		if err == nil {
			userType, sessionID = candidate, id
			break
		}
	}
	if sessionID == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	source, nameID, sessionIndex, err := h.authService.SAMLSessionIdentity(r.Context(), userType, sessionID)
	if err != nil || source != "saml:"+provider.Name || nameID == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), provider)
	if err != nil {
		h.samlFailure(w, r, provider.Name, "logout_provider_unavailable", http.StatusServiceUnavailable)
		return
	}
	logoutEndpoint, err := url.Parse(provider.IDPSLOURL)
	if err != nil || logoutEndpoint.Scheme != "https" || logoutEndpoint.Host == "" || logoutEndpoint.User != nil || logoutEndpoint.Fragment != "" {
		h.samlFailure(w, r, provider.Name, "logout_endpoint_invalid", http.StatusServiceUnavailable)
		return
	}
	request, err := sp.MakeLogoutRequest(logoutEndpoint.String(), nameID)
	if err != nil {
		h.samlFailure(w, r, provider.Name, "logout_request_failed", http.StatusBadGateway)
		return
	}
	if sessionIndex != "" {
		request.SessionIndex = &saml.SessionIndex{Value: sessionIndex}
	}
	request.Signature = nil
	if err := sp.SignLogoutRequest(request); err != nil {
		h.samlFailure(w, r, provider.Name, "logout_request_failed", http.StatusBadGateway)
		return
	}
	relay, err := newOIDCOpaqueValue()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	accountID := int64(0)
	if userType == "admin" {
		if account, validateErr := h.authService.ValidateSession(r.Context(), sessionID); validateErr == nil {
			accountID = account.ID
		}
	} else if account, validateErr := h.authService.ValidateUserSession(r.Context(), sessionID); validateErr == nil {
		accountID = account.ID
	}
	tx := samlLogoutTransaction{Provider: provider.Name, RequestID: request.ID, Relay: relay, Expires: time.Now().Add(oidcTransactionTTL).Unix(), UserType: userType, UserID: accountID}
	h.mu.Lock()
	h.samlLogouts[relay] = tx
	h.mu.Unlock()
	h.recordSAMLLogoutAudit(r, "saml.slo_initiated", userType, accountID, provider.Name, "sp")
	callbackPath := "/server/auth/saml/" + provider.Name + "/slo/callback"
	if err := h.setSignedCookie(w, r, "caslink_saml_logout", callbackPath, tx, oidcTransactionTTL); err != nil {
		h.mu.Lock()
		delete(h.samlLogouts, relay)
		h.mu.Unlock()
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	forceSAMLPostCookie(w, "caslink_saml_logout")
	if userType == "admin" {
		err = h.authService.DeleteSession(r.Context(), sessionID)
	} else {
		err = h.authService.RevokeSession(r.Context(), sessionID)
	}
	if err != nil {
		h.mu.Lock()
		delete(h.samlLogouts, relay)
		h.mu.Unlock()
		h.samlFailure(w, r, provider.Name, "local_logout_failed", http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
	http.SetCookie(w, &http.Cookie{Name: h.authService.SessionCookieName(userType), Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(0, 0), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite})
	http.Redirect(w, r, request.Redirect(relay).String(), http.StatusSeeOther)
}

func forceSAMLPostCookie(w http.ResponseWriter, name string) {
	values := w.Header().Values("Set-Cookie")
	w.Header().Del("Set-Cookie")
	for _, value := range values {
		if strings.HasPrefix(value, name+"=") {
			value = strings.Replace(value, "SameSite=Lax", "SameSite=None", 1)
		}
		w.Header().Add("Set-Cookie", value)
	}
}

// SAMLLogoutCallback validates SP LogoutResponses and signed IdP LogoutRequests.
func (h *OIDCHandler) SAMLLogoutCallback(w http.ResponseWriter, r *http.Request) {
	provider, ok := h.samlProvider(chi.URLParam(r, "provider"))
	if !ok || !provider.SLOEnabled {
		http.NotFound(w, r)
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), provider)
	if err != nil {
		h.samlFailure(w, r, provider.Name, "logout_provider_unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
	} else if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if encoded := samlMessageValue(r, "SAMLRequest"); encoded != "" {
		h.handleIDPLogoutRequest(w, r, provider, sp, encoded)
		return
	}
	relay := samlMessageValue(r, "RelayState")
	h.mu.Lock()
	tx, found := h.samlLogouts[relay]
	h.mu.Unlock()
	if !found || tx.Provider != provider.Name || tx.Relay != relay || tx.Expires <= time.Now().Unix() {
		h.samlFailure(w, r, provider.Name, "invalid_logout_state", http.StatusUnauthorized)
		return
	}
	if !tx.Native {
		var cookieTx samlLogoutTransaction
		if h.readSignedCookie(r, "caslink_saml_logout", &cookieTx) != nil || cookieTx.Provider != provider.Name || cookieTx.Relay != relay || cookieTx.RequestID != tx.RequestID || cookieTx.Expires <= time.Now().Unix() {
			h.samlFailure(w, r, provider.Name, "invalid_logout_state", http.StatusUnauthorized)
			return
		}
	}
	h.mu.Lock()
	current, stillPending := h.samlLogouts[relay]
	if stillPending && current.RequestID == tx.RequestID {
		delete(h.samlLogouts, relay)
	} else {
		stillPending = false
	}
	h.mu.Unlock()
	if !stillPending {
		h.samlFailure(w, r, provider.Name, "invalid_logout_state", http.StatusUnauthorized)
		return
	}
	if len(samlMessageValue(r, "SAMLResponse")) == 0 || len(samlMessageValue(r, "SAMLResponse")) > base64.StdEncoding.EncodedLen(1<<20) {
		h.samlFailure(w, r, provider.Name, "logout_response_rejected", http.StatusBadRequest)
		return
	}
	if err := sp.ValidateLogoutResponseRequest(r); err != nil {
		h.samlFailure(w, r, provider.Name, "logout_response_rejected", http.StatusUnauthorized)
		return
	}
	var responseXML []byte
	if r.Method == http.MethodGet {
		responseXML, err = extauth.DecodeSAMLRedirectMessage(samlMessageValue(r, "SAMLResponse"))
	} else {
		responseXML, err = base64.StdEncoding.DecodeString(samlMessageValue(r, "SAMLResponse"))
	}
	var response saml.LogoutResponse
	if err != nil || xml.Unmarshal(responseXML, &response) != nil || response.InResponseTo != tx.RequestID {
		h.samlFailure(w, r, provider.Name, "logout_response_rejected", http.StatusUnauthorized)
		return
	}
	h.recordSAMLLogoutAudit(r, "saml.slo_completed", tx.UserType, tx.UserID, provider.Name, "sp")
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func samlMessageValue(r *http.Request, name string) string {
	if r.Method == http.MethodPost {
		return r.PostForm.Get(name)
	}
	return r.URL.Query().Get(name)
}

func (h *OIDCHandler) handleIDPLogoutRequest(w http.ResponseWriter, r *http.Request, provider config.SAMLProvider, sp *saml.ServiceProvider, encoded string) {
	var signingCert *x509.Certificate
	for _, descriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, key := range descriptor.KeyDescriptors {
			if key.Use != "" && key.Use != "signing" {
				continue
			}
			for _, candidate := range key.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(candidate.Data))
				if err == nil {
					signingCert, _ = x509.ParseCertificate(der)
					if signingCert != nil {
						break
					}
				}
			}
		}
	}
	if signingCert == nil {
		h.samlFailure(w, r, provider.Name, "logout_signature_missing", http.StatusUnauthorized)
		return
	}
	var payload []byte
	var err error
	if r.Method == http.MethodGet {
		payload, err = extauth.DecodeSAMLRedirectMessage(encoded)
		if err == nil {
			err = validateSAMLRedirectSignature(r.URL.RawQuery, signingCert)
		}
	} else {
		payload, err = base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			err = validateSAMLXMLSignature(payload, signingCert)
		}
	}
	var request saml.LogoutRequest
	if err != nil || len(payload) > 1<<20 || xml.Unmarshal(payload, &request) != nil || request.ID == "" || request.Issuer == nil || request.Issuer.Value != sp.IDPMetadata.EntityID || request.NameID == nil || request.NameID.Value == "" || request.Destination != sp.SloURL.String() || time.Since(request.IssueInstant) > 5*time.Minute || request.IssueInstant.After(time.Now().Add(2*time.Minute)) {
		h.samlFailure(w, r, provider.Name, "logout_request_rejected", http.StatusUnauthorized)
		return
	}
	if request.NotOnOrAfter != nil && !time.Now().Before(*request.NotOnOrAfter) {
		h.samlFailure(w, r, provider.Name, "logout_request_expired", http.StatusUnauthorized)
		return
	}
	if err := h.samlReplay.Consume(request.ID, time.Now().Add(5*time.Minute)); err != nil {
		h.samlFailure(w, r, provider.Name, "logout_request_replayed", http.StatusUnauthorized)
		return
	}
	index := ""
	if request.SessionIndex != nil {
		index = request.SessionIndex.Value
	}
	if err := h.authService.RevokeSAMLIdentitySessions(r.Context(), "saml:"+provider.Name, request.NameID.Value, index); err != nil {
		h.samlFailure(w, r, provider.Name, "logout_session_revoke_failed", http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	h.recordSAMLLogoutAudit(r, "saml.slo_initiated", "", 0, provider.Name, "idp")
	responseURL, err := sp.MakeRedirectLogoutResponse(request.ID, samlMessageValue(r, "RelayState"))
	if err != nil {
		h.samlFailure(w, r, provider.Name, "logout_response_failed", http.StatusBadGateway)
		return
	}
	h.recordSAMLLogoutAudit(r, "saml.slo_completed", "", 0, provider.Name, "idp")
	http.Redirect(w, r, responseURL.String(), http.StatusSeeOther)
}

func (h *OIDCHandler) recordSAMLLogoutAudit(r *http.Request, action, accountType string, accountID int64, provider, initiator string) {
	if h.auditService == nil {
		return
	}
	var actor *int64
	if accountID > 0 {
		actor = &accountID
	}
	details := "provider=" + provider + ";initiator=" + initiator
	if err := h.auditService.RecordEvent(r.Context(), actor, accountType, action, "saml:"+provider, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record SAML logout event: %v", err)
	}
}

func validateSAMLXMLSignature(payload []byte, certificate *x509.Certificate) error {
	document := etree.NewDocument()
	if err := document.ReadFromBytes(payload); err != nil || document.Root() == nil {
		return errors.New("invalid SAML XML")
	}
	context := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{certificate}})
	_, err := context.Validate(document.Root())
	return err
}

func validateSAMLRedirectSignature(rawQuery string, certificate *x509.Certificate) error {
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values["Signature"]) != 1 || len(values["SigAlg"]) != 1 || len(values["SAMLRequest"]) != 1 {
		return errors.New("SAML Redirect signature parameters are invalid")
	}
	if values.Get("SigAlg") != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
		return errors.New("SAML Redirect signature algorithm is unsupported")
	}
	canonical := "SAMLRequest=" + url.QueryEscape(values.Get("SAMLRequest"))
	if relay, ok := values["RelayState"]; ok && len(relay) == 1 {
		canonical += "&RelayState=" + url.QueryEscape(relay[0])
	}
	canonical += "&SigAlg=" + url.QueryEscape(values.Get("SigAlg"))
	signature, err := base64.StdEncoding.DecodeString(values.Get("Signature"))
	if err != nil {
		return errors.New("SAML Redirect signature encoding is invalid")
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("SAML Redirect signing certificate is not RSA")
	}
	digest := sha256.Sum256([]byte(canonical))
	return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature)
}
