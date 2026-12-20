package handler

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

const (
	oidcTransactionCookie = "caslink_oidc_transaction"
	oidcPreAuthCookie     = "caslink_oidc_pre_auth"
	oidcTransactionTTL    = 5 * time.Minute
	oidcPreAuthTTL        = 5 * time.Minute
)

type oidcFlowClient interface {
	AuthorizationURL(context.Context, string, string, string, []string, extauth.OIDCTransaction) (string, error)
	EndSessionURL(context.Context, string, string, string, string, string) (string, error)
	Exchange(context.Context, string, string, string, string, string, string, extauth.OIDCTransaction) (extauth.OIDCIdentity, error)
	VerifyBackchannelLogout(context.Context, string, string, string) (extauth.OIDCBackchannelLogoutClaims, error)
}

// RPLogoutRedirect resolves a session's provider and returns its IdP logout URL
// when the provider supports and enables RP-Initiated Logout.
func (h *OIDCHandler) RPLogoutRedirect(ctx context.Context, r *http.Request, accountType, sessionCookie string) string {
	providerName, encryptedIDToken, accountID, err := h.authService.OIDCLogoutSession(ctx, accountType, sessionCookie)
	if err != nil {
		return ""
	}
	provider, ok := h.provider(providerName)
	if !ok || !provider.RPInitiatedLogoutEnabled() {
		h.recordOIDCLogout(r, accountType, accountID, providerName, false)
		return ""
	}
	idToken, err := h.decryptConfiguredSecret(encryptedIDToken)
	if err != nil {
		log.Printf("WARN OIDC logout hint unavailable: provider=%s", providerName)
		h.recordOIDCLogout(r, accountType, accountID, providerName, false)
		return ""
	}
	baseURL := requestBaseURL(r, h.config)
	if baseURL == "" {
		h.recordOIDCLogout(r, accountType, accountID, providerName, false)
		return ""
	}
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		log.Printf("WARN OIDC logout state could not be created: provider=%s", providerName)
		h.recordOIDCLogout(r, accountType, accountID, providerName, false)
		return ""
	}
	redirectURI := baseURL + "/server/auth/login"
	logoutURL, err := h.client(provider).EndSessionURL(ctx, provider.Issuer, provider.ClientID, idToken, redirectURI, tx.State)
	if err != nil || logoutURL == "" {
		if err != nil {
			log.Printf("WARN OIDC end-session endpoint unavailable: provider=%s", providerName)
		}
		h.recordOIDCLogout(r, accountType, accountID, providerName, false)
		return ""
	}
	h.recordOIDCLogout(r, accountType, accountID, providerName, true)
	return logoutURL
}

func (h *OIDCHandler) recordOIDCLogout(r *http.Request, accountType string, accountID int64, provider string, initiated bool) {
	if h.auditService == nil || accountID <= 0 {
		return
	}
	details := fmt.Sprintf("provider=%s;rp_initiated=%t", provider, initiated)
	if err := h.auditService.RecordEvent(r.Context(), &accountID, accountType, "oidc.logout", "provider:"+provider, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("WARN OIDC logout audit failed: provider=%s", provider)
	}
}

type oidcTransactionState struct {
	Provider string `json:"provider"`
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Expires  int64  `json:"expires"`
}

type oidcPreAuthState struct {
	Kind             string   `json:"kind,omitempty"`
	Provider         string   `json:"provider"`
	Subject          string   `json:"subject"`
	Username         string   `json:"username"`
	Email            string   `json:"email"`
	EmailVerified    bool     `json:"email_verified"`
	DisplayName      string   `json:"display_name"`
	Role             string   `json:"role"`
	Groups           []string `json:"groups"`
	Admin            bool     `json:"admin"`
	AllowCustom      bool     `json:"allow_custom"`
	RequestID        string   `json:"request_id,omitempty"`
	SAMLNameID       string   `json:"saml_name_id,omitempty"`
	SAMLSessionIndex string   `json:"saml_session_index,omitempty"`
	IDPSID           string   `json:"idp_sid,omitempty"`
	IDPSub           string   `json:"idp_sub,omitempty"`
	IDToken          string   `json:"id_token,omitempty"`
	Expires          int64    `json:"expires"`
}

type OIDCHandler struct {
	authService           *service.AuthService
	tokenService          *service.TokenService
	notifications         *service.NotificationService
	emailService          *service.EmailService
	loginLocation         func(string) string
	auditService          *service.AuditService
	passkeysEnabled       bool
	config                *config.ServerConfig
	configDir             string
	renderer              *tmpl.Renderer
	mu                    sync.Mutex
	clients               map[string]oidcFlowClient
	nativeLogins          map[string]*oidcNativeLogin
	nativeStates          map[string]string
	ldapAuthenticate      ldapAuthenticateFunc
	samlReplay            *extauth.MemorySAMLReplayCache
	samlProviders         *extauth.SAMLProviderService
	samlTransactions      map[string]samlBrowserTransaction
	samlLogouts           map[string]samlLogoutTransaction
	samlNativeExpiry      map[string]time.Time
	consumeBackchannelJTI func(context.Context, string, string) (bool, error)
}

func (h *OIDCHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notifications = notifications
}

func (h *OIDCHandler) SetConfigDir(configDir string) { h.configDir = configDir }

// ValidateSAMLProviders disables only providers whose SP material is unusable.
func (h *OIDCHandler) ValidateSAMLProviders() {
	for i := range h.config.Server.Auth.SAML.Providers {
		provider := h.config.Server.Auth.SAML.Providers[i]
		if !provider.IsEnabled() {
			continue
		}
		key, err := appcrypto.DecodeKey(h.config.Server.Security.RuntimeEncryptionKey())
		if err == nil && provider.UsesAutoGeneratedCertificate() && provider.SPCertPath == "" && provider.SPKeyPath == "" && provider.SPCertificate == "" && provider.SPPrivateKey == "" {
			var certificatePEM, privateKeyPEM string
			certificatePEM, privateKeyPEM, err = extauth.GenerateSAMLSPKeyPair(provider.Name, provider.SPEntityID, provider.CertExpiryDays)
			if err == nil {
				provider.SPCertificate, provider.SPPrivateKey = certificatePEM, privateKeyPEM
				h.config.Server.Auth.SAML.Providers[i] = provider
				err = h.persistAuthProviderSecrets(key)
				if err == nil {
					provider = h.config.Server.Auth.SAML.Providers[i]
				}
			}
		}
		if err == nil {
			_, _, err = decodeSAMLSPMaterial(provider, key, h.configDir)
		}
		if err == nil {
			continue
		}
		disabled := false
		h.config.Server.Auth.SAML.Providers[i].Enabled = &disabled
		certPath := "inline SP certificate"
		keyPath := "inline SP private key"
		if provider.SPCertPath != "" {
			if resolved, resolveErr := config.ResolveSAMLProviderPath(h.configDir, provider.SPCertPath); resolveErr == nil {
				certPath = resolved
			} else {
				certPath = provider.SPCertPath
			}
		}
		if provider.SPKeyPath != "" {
			if resolved, resolveErr := config.ResolveSAMLProviderPath(h.configDir, provider.SPKeyPath); resolveErr == nil {
				keyPath = resolved
			} else {
				keyPath = provider.SPKeyPath
			}
		}
		log.Printf("ERROR: SAML provider %s disabled; certificate %s and key %s: %v", provider.Name, certPath, keyPath, err)
		if h.notifications != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			noticeErr := h.notifications.NotifyAdminsEvent(ctx, "configuration_error", "error", "SAML provider disabled: "+provider.Name, fmt.Sprintf("The provider certificate or private key at %s or %s is unavailable or invalid.", certPath, keyPath))
			cancel()
			if noticeErr != nil {
				log.Printf("WARN: could not create admin notice for disabled SAML provider %s: %v", provider.Name, noticeErr)
			}
		}
	}
}

func (h *OIDCHandler) persistAuthProviderSecrets(key []byte) error {
	if err := h.config.Server.Auth.EncryptSecrets(key); err != nil {
		return err
	}
	if err := config.SetAuthProviderSecrets(h.configDir, h.config.Server.Auth); err != nil {
		return err
	}
	encoded, err := json.Marshal(h.config.Server.Auth)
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
		publicAuth.SAML.Providers[index].SPCertificate = h.config.Server.Auth.SAML.Providers[index].SPCertificate
		publicAuth.SAML.Providers[index].SPPrivateKey = ""
	}
	return config.SetConfigValues(h.configDir, map[string]any{"server.auth": publicAuth})
}

func (h *OIDCHandler) SetEmailService(email *service.EmailService) {
	h.emailService = email
}

func (h *OIDCHandler) SetLoginLocationLookup(lookup func(string) string) {
	h.loginLocation = lookup
}

func (h *OIDCHandler) SetAuditService(auditService *service.AuditService) {
	h.auditService = auditService
}

func (h *OIDCHandler) SetPasskeysEnabled(enabled bool) { h.passkeysEnabled = enabled }

func (h *OIDCHandler) SetTokenService(tokenService *service.TokenService) {
	h.tokenService = tokenService
}

type oidcProviderLink struct {
	DisplayName string
	URL         string
}

func oidcProviderLinks(cfg *config.ServerConfig) []oidcProviderLink {
	if cfg == nil || !cfg.Server.Auth.OIDC.Enabled {
		return nil
	}
	providers := make([]oidcProviderLink, 0, len(cfg.Server.Auth.OIDC.Providers))
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		name := strings.TrimSpace(provider.Name)
		if !provider.IsEnabled() || name == "" || strings.TrimSpace(provider.Issuer) == "" || strings.TrimSpace(provider.ClientID) == "" {
			continue
		}
		displayName := strings.TrimSpace(provider.DisplayName)
		if displayName == "" {
			displayName = name
		}
		providers = append(providers, oidcProviderLink{DisplayName: displayName, URL: "/server/auth/oidc/" + url.PathEscape(name)})
	}
	return providers
}

// NewOIDCHandler builds the browser and API OIDC login handlers. The key is
// derived from the persisted server encryption key and signs/encrypts short-lived cookies.
func NewOIDCHandler(authService *service.AuthService, cfg *config.ServerConfig, renderer *tmpl.Renderer) (*OIDCHandler, error) {
	if authService == nil || cfg == nil || renderer == nil || strings.TrimSpace(cfg.Server.Security.RuntimeEncryptionKey()) == "" {
		return nil, errors.New("OIDC handler dependencies or server encryption key are unavailable")
	}
	for i := range cfg.Server.Auth.OIDC.Providers {
		cfg.Server.Auth.OIDC.Providers[i].Normalize()
	}
	return &OIDCHandler{
		authService:      authService,
		config:           cfg,
		renderer:         renderer,
		clients:          make(map[string]oidcFlowClient),
		nativeLogins:     make(map[string]*oidcNativeLogin),
		nativeStates:     make(map[string]string),
		samlReplay:       &extauth.MemorySAMLReplayCache{},
		samlProviders:    extauth.NewSAMLProviderService(),
		samlTransactions: make(map[string]samlBrowserTransaction),
		samlLogouts:      make(map[string]samlLogoutTransaction),
		samlNativeExpiry: make(map[string]time.Time),
	}, nil
}

func (h *OIDCHandler) provider(name string) (config.OIDCProvider, bool) {
	if !h.config.Server.Auth.OIDC.Enabled {
		return config.OIDCProvider{}, false
	}
	for _, provider := range h.config.Server.Auth.OIDC.Providers {
		if strings.EqualFold(provider.Name, name) {
			secret, err := h.decryptConfiguredSecret(provider.ClientSecret)
			if err != nil {
				return config.OIDCProvider{}, false
			}
			provider.ClientSecret = secret
			return provider, provider.IsEnabled() && strings.TrimSpace(provider.Issuer) != "" && strings.TrimSpace(provider.ClientID) != ""
		}
	}
	return config.OIDCProvider{}, false
}

func (h *OIDCHandler) decryptConfiguredSecret(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	key, err := appcrypto.DecodeKey(h.config.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return "", err
	}
	return config.DecryptSecret(key, value)
}

func (h *OIDCHandler) encryptSessionIDToken(value string) (string, error) {
	key, err := appcrypto.DecodeKey(h.config.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return "", err
	}
	return config.EncryptSecretValue(key, value)
}

func (h *OIDCHandler) client(provider config.OIDCProvider) oidcFlowClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	if client := h.clients[provider.Name]; client != nil {
		return client
	}
	client := extauth.NewOIDCClient()
	if ttl, err := time.ParseDuration(provider.DiscoveryCacheTTL); err == nil && ttl > 0 {
		client.CacheTTL = ttl
	}
	if skew, err := time.ParseDuration(provider.ClockSkew); err == nil && skew >= 0 {
		client.ClockSkew = skew
	}
	h.clients[provider.Name] = client
	return client
}

func (h *OIDCHandler) callbackURL(r *http.Request, provider string) string {
	return requestBaseURL(r, h.config) + "/server/auth/oidc/" + url.PathEscape(provider) + "/callback"
}

// Begin starts the browser authorization-code flow or returns its URL for API callers.
func (h *OIDCHandler) Begin(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")
	provider, ok := h.provider(providerName)
	if !ok {
		http.NotFound(w, r)
		return
	}
	needsSetup, setupErr := h.authService.NeedsSetup(r.Context())
	if setupErr != nil {
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to check server setup")
		return
	}
	if needsSetup {
		h.oidcError(w, r, http.StatusServiceUnavailable, "Authentication is not available until initial server setup is complete")
		return
	}
	tx, err := extauth.NewOIDCTransaction()
	if err != nil {
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to start sign-in")
		return
	}
	state := oidcTransactionState{Provider: provider.Name, State: tx.State, Nonce: tx.Nonce, Verifier: tx.CodeVerifier, Expires: time.Now().Add(oidcTransactionTTL).Unix()}
	native := strings.HasPrefix(r.URL.Path, "/api/")
	if native {
		requestID, err := h.storeNativeOIDCTransaction(provider.Name, tx)
		if err != nil {
			h.oidcError(w, r, http.StatusServiceUnavailable, "Unable to start sign-in")
			return
		}
		state.Expires = time.Now().Add(oidcTransactionTTL).Unix()
		redirectURI := h.callbackURL(r, provider.Name)
		redirectURL, err := h.client(provider).AuthorizationURL(r.Context(), provider.Issuer, provider.ClientID, redirectURI, provider.Scopes, tx)
		if err != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusBadGateway, "Identity provider sign-in is unavailable")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"redirect_url": redirectURL, "request_id": requestID})
		return
	}
	if err := h.setSignedCookie(w, r, oidcTransactionCookie, "/", state, oidcTransactionTTL); err != nil {
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to start sign-in")
		return
	}
	redirectURI := h.callbackURL(r, provider.Name)
	redirectURL, err := h.client(provider).AuthorizationURL(r.Context(), provider.Issuer, provider.ClientID, redirectURI, provider.Scopes, tx)
	if err != nil {
		h.oidcError(w, r, http.StatusBadGateway, "Identity provider sign-in is unavailable")
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
}

// Callback completes the OIDC code exchange after validating the browser-bound state cookie.
func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")
	provider, ok := h.provider(providerName)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodPost {
		h.exchangeNativeOIDCLogin(w, r, provider.Name)
		return
	}
	var callback struct {
		Code  string `json:"code"`
		State string `json:"state"`
	}
	switch r.Method {
	case http.MethodGet:
		callback.Code, callback.State = r.URL.Query().Get("code"), r.URL.Query().Get("state")
	case http.MethodPost:
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&callback); err != nil {
			h.oidcError(w, r, http.StatusBadRequest, "Invalid OIDC callback")
			return
		}
	default:
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	var state oidcTransactionState
	var nativeRequestID string
	if h.readSignedCookie(r, oidcTransactionCookie, &state) == nil && state.Provider == provider.Name && state.Expires > time.Now().Unix() && subtle.ConstantTimeCompare([]byte(state.State), []byte(callback.State)) == 1 {
		h.clearCookie(w, r, oidcTransactionCookie, "/")
	} else {
		nativeRequestID, state, ok = h.claimNativeOIDCTransaction(provider.Name, callback.State)
		if !ok {
			h.clearCookie(w, r, oidcTransactionCookie, "/")
			h.oidcError(w, r, http.StatusUnauthorized, "OIDC sign-in state is invalid or expired")
			return
		}
	}
	tx := extauth.OIDCTransaction{State: state.State, Nonce: state.Nonce, CodeVerifier: state.Verifier}
	identity, err := h.client(provider).Exchange(r.Context(), provider.Issuer, provider.ClientID, provider.ClientSecret, h.callbackURL(r, provider.Name), callback.Code, callback.State, tx)
	if err != nil {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusUnauthorized, "Identity provider sign-in could not be verified")
		return
	}
	principal := mappedOIDCIdentity(provider, identity)
	principal.Kind = "oidc"
	source := "oidc:" + provider.Name
	account, err := h.authService.FindExternalAccount(r.Context(), source, identity.Subject)
	if err != nil {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to resolve the external account")
		return
	}
	adminAllowed := matchesConfiguredGroup(principal.Groups, provider.AdminGroups)
	if account.Admin != nil && adminAllowed {
		if err := h.authService.SyncExternalAccount(r.Context(), source, identity.Subject, principal.Email, principal.DisplayName, mappedOIDCRole(principal.Groups, provider.RoleMapping), principal.Groups); err != nil {
			h.discardNativeOIDCTransaction(nativeRequestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to update the external account")
			return
		}
		h.finishOIDCLogin(w, r, account.Admin, nil, nativeRequestID, provider.Name, mappedClaim(identity.Claims, "sid"), identity.Subject, identity.IDToken)
		return
	}
	if account.Admin != nil && !adminAllowed && account.User == nil {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusForbidden, "This identity is no longer mapped to a Server Admin group")
		return
	}
	if account.User != nil && !adminAllowed {
		if err := h.authService.SyncExternalAccount(r.Context(), source, identity.Subject, principal.Email, principal.DisplayName, mappedOIDCRole(principal.Groups, provider.RoleMapping), principal.Groups); err != nil {
			h.discardNativeOIDCTransaction(nativeRequestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to update the external account")
			return
		}
		h.finishOIDCLogin(w, r, nil, account.User, nativeRequestID, provider.Name, mappedClaim(identity.Claims, "sid"), identity.Subject, identity.IDToken)
		return
	}
	if account.Admin == nil && account.User == nil && !adminAllowed && (!h.config.Server.Users.Enabled || !provider.AutoRegister) {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusForbidden, "This identity is not provisioned for sign-in")
		return
	}
	principal.Provider = provider.Name
	principal.Subject = identity.Subject
	principal.IDPSID = mappedClaim(identity.Claims, "sid")
	principal.IDPSub = identity.Subject
	principal.IDToken = identity.IDToken
	principal.RequestID = nativeRequestID
	principal.Admin = adminAllowed
	principal.AllowCustom = provider.UsernameResolution.AllowCustomOnFirstLogin
	candidate, err := h.availableCandidate(r, candidateFromPrincipal(principal), principal.Admin)
	if err != nil {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusConflict, "No available username could be suggested")
		return
	}
	principal.Username = candidate
	if err := h.setEncryptedCookie(w, r, oidcPreAuthCookie, "/", principal, oidcPreAuthTTL); err != nil {
		h.discardNativeOIDCTransaction(nativeRequestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to continue sign-in")
		return
	}
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}

// BackchannelLogout validates an IdP-signed logout token and revokes matching
// browser sessions without accepting cookies or exposing token details.
func (h *OIDCHandler) BackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	providerName := chi.URLParam(r, "provider")
	provider, ok := h.provider(providerName)
	if !ok || !provider.BackchannelLogout {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		h.rejectBackchannelLogout(provider.Name, errors.New("logout receiver requires POST"))
		h.oidcBackchannelError(w, http.StatusMethodNotAllowed, "POST is required")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		h.rejectBackchannelLogout(provider.Name, errors.New("logout receiver content type is invalid"))
		h.oidcBackchannelError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	if err != nil {
		status := http.StatusBadRequest
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}
		h.rejectBackchannelLogout(provider.Name, errors.New("logout receiver body is invalid or exceeds 8 KiB"))
		h.oidcBackchannelError(w, status, "Request body is invalid")
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form) != 1 || len(form["logout_token"]) != 1 {
		h.rejectBackchannelLogout(provider.Name, errors.New("logout receiver requires one logout_token field"))
		h.oidcBackchannelError(w, http.StatusBadRequest, "A single logout_token field is required")
		return
	}
	logoutToken := form.Get("logout_token")
	if logoutToken == "" || len(logoutToken) > 4<<10 {
		h.rejectBackchannelLogout(provider.Name, errors.New("logout_token is missing or exceeds 4 KiB"))
		h.oidcBackchannelError(w, http.StatusBadRequest, "logout_token is missing or too large")
		return
	}
	claims, err := h.client(provider).VerifyBackchannelLogout(r.Context(), provider.Issuer, provider.ClientID, logoutToken)
	if err != nil {
		h.rejectBackchannelLogout(provider.Name, err)
		h.oidcBackchannelError(w, http.StatusBadRequest, "logout_token could not be verified")
		return
	}
	consumeJTI := h.authService.ConsumeOIDCBackchannelJTI
	if h.consumeBackchannelJTI != nil {
		consumeJTI = h.consumeBackchannelJTI
	}
	consumed, err := consumeJTI(r.Context(), provider.Name, claims.JTI)
	if err != nil || !consumed {
		if err == nil {
			err = errors.New("logout token replay detected")
		}
		h.rejectBackchannelLogout(provider.Name, err)
		h.oidcBackchannelError(w, http.StatusBadRequest, "logout_token is invalid or has already been used")
		return
	}
	revoked, err := h.authService.RevokeOIDCIdentitySessions(r.Context(), provider.Name, claims.SID, claims.Sub)
	if err != nil {
		h.rejectBackchannelLogout(provider.Name, err)
		h.oidcBackchannelError(w, http.StatusBadRequest, "logout_token could not be applied")
		return
	}
	if h.auditService != nil {
		details := fmt.Sprintf("provider=%s;sessions_revoked=%d;sub=%s", provider.Name, revoked, maskOIDCSubject(claims.Sub))
		if err := h.auditService.RecordEvent(r.Context(), nil, "system", "oidc.backchannel_logout", "provider:"+provider.Name, details, realClientIP(r), r.UserAgent()); err != nil {
			log.Printf("WARN OIDC back-channel logout audit failed: provider=%s", provider.Name)
		}
	}
	setClearSiteDataHeader(w, h.config.Web.Headers, clearSiteDataSessionRevocation)
	w.WriteHeader(http.StatusOK)
}

func (h *OIDCHandler) oidcBackchannelError(w http.ResponseWriter, status int, description string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": description})
}

func (h *OIDCHandler) rejectBackchannelLogout(provider string, err error) {
	if err != nil {
		log.Printf("WARN OIDC back-channel logout rejected: provider=%s reason=%q", provider, err.Error())
	}
}

func maskOIDCSubject(subject string) string {
	if len(subject) <= 4 {
		return "****"
	}
	return subject[:2] + "****" + subject[len(subject)-2:]
}

// ExternalUsername confirms the local username before creating a new OIDC-backed account.
func (h *OIDCHandler) ExternalUsername(w http.ResponseWriter, r *http.Request) {
	var principal oidcPreAuthState
	cookieErr := h.readEncryptedCookie(r, oidcPreAuthCookie, &principal)
	requestID := strings.TrimSpace(r.URL.Query().Get("request_id"))
	if requestID != "" {
		w.Header().Set("Referrer-Policy", "no-referrer")
		if cookieErr == nil && principal.RequestID != "" {
			if principal.Kind != "ldap" || subtle.ConstantTimeCompare([]byte(principal.RequestID), []byte(requestID)) != 1 {
				h.clearCookie(w, r, oidcPreAuthCookie, "/")
				h.discardNativeOIDCTransaction(requestID)
				http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
				return
			}
		} else {
			boundPrincipal, ok := h.nativeLDAPPreAuth(requestID, "")
			if !ok {
				h.clearCookie(w, r, oidcPreAuthCookie, "/")
				http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
				return
			}
			principal = boundPrincipal
			if err := h.setEncryptedCookie(w, r, oidcPreAuthCookie, "/", principal, time.Until(time.Unix(principal.Expires, 0))); err != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			cookieErr = nil
		}
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
	}
	if cookieErr != nil || principal.Expires <= time.Now().Unix() {
		h.clearCookie(w, r, oidcPreAuthCookie, "/")
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		lang := i18n.LangFromContext(r.Context())
		data := struct {
			tmpl.Data
			Username    string
			Email       string
			Error       string
			Admin       bool
			AllowCustom bool
		}{Data: newPageData(h.config, r, i18n.T(lang, "auth.register"), nil), Username: principal.Username, Email: principal.Email, Admin: principal.Admin, AllowCustom: principal.AllowCustom}
		h.renderer.Render(w, "template/auth/external_username.tmpl", data)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	var username, email string
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	username, email = strings.TrimSpace(r.PostFormValue("username")), strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	if principal.Admin {
		lang := i18n.LangFromContext(r.Context())
		if strings.TrimSpace(password) != password {
			h.renderExternalUsernameError(w, r, principal, username, email, i18n.T(lang, "auth.password_whitespace"))
			return
		}
		if reason := NewSetupHandler(h.authService, h.config, "").validatePassword(password, lang); reason != "" {
			h.renderExternalUsernameError(w, r, principal, username, email, reason)
			return
		}
		if password != r.PostFormValue("confirm_password") {
			h.renderExternalUsernameError(w, r, principal, username, email, i18n.T(lang, "auth.password_mismatch"))
			return
		}
	}
	if !principal.AllowCustom && !strings.EqualFold(username, principal.Username) {
		h.renderExternalUsernameError(w, r, principal, principal.Username, email, "This username cannot be changed.")
		return
	}
	if err := h.validateExternalUsername(r.Context(), username, principal.Admin); err != nil {
		h.renderExternalUsernameError(w, r, principal, username, email, err.Error())
		return
	}
	kind := principal.Kind
	if kind == "" {
		kind = "oidc"
	}
	var source string
	switch kind {
	case "oidc":
		provider, ok := h.provider(principal.Provider)
		if !ok {
			h.clearCookie(w, r, oidcPreAuthCookie, "/")
			http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusGone)
			return
		}
		source = "oidc:" + provider.Name
	case "ldap":
		provider, ok := h.ldapProvider(principal.Provider)
		if !ok {
			h.clearCookie(w, r, oidcPreAuthCookie, "/")
			http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusGone)
			return
		}
		source = "ldap:" + provider.Name
	case "saml":
		provider, ok := h.samlProvider(principal.Provider)
		if !ok {
			h.clearCookie(w, r, oidcPreAuthCookie, "/")
			http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusGone)
			return
		}
		source = "saml:" + provider.Name
	default:
		h.clearCookie(w, r, oidcPreAuthCookie, "/")
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusGone)
		return
	}
	var admin *service.Admin
	var user *service.User
	var err error
	if principal.Admin {
		admin, err = h.authService.CreateExternalAdmin(r.Context(), source, principal.Subject, username, email, password, principal.Groups)
	} else {
		user, err = h.authService.CreateExternalUser(r.Context(), source, principal.Subject, username, email, principal.DisplayName, principal.Role, principal.EmailVerified, principal.Groups)
	}
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		data := struct {
			tmpl.Data
			Username string
			Email    string
			Error    string
			Admin    bool
		}{Data: newPageData(h.config, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil), Username: username, Email: email, Error: "Unable to create the account. Choose another username and try again.", Admin: principal.Admin}
		h.renderer.Render(w, "template/auth/external_username.tmpl", data)
		return
	}
	if user != nil {
		recordUserEvent(r, h.auditService, user.ID, "user.registered", "user:"+strconv.FormatInt(user.ID, 10), "registration_method="+kind)
	}
	if kind == "saml" && h.auditService != nil {
		if principal.Admin && admin != nil {
			if err := h.auditService.RecordEvent(r.Context(), &admin.ID, "admin", "saml.admin_granted", "admin:"+strconv.FormatInt(admin.ID, 10), "provider="+principal.Provider, realClientIP(r), r.UserAgent()); err != nil {
				log.Printf("[audit] failed to record SAML administrator grant: %v", err)
			}
		} else if user != nil {
			if err := h.auditService.RecordEvent(r.Context(), &user.ID, "user", "saml.user_created", "user:"+strconv.FormatInt(user.ID, 10), "provider="+principal.Provider, realClientIP(r), r.UserAgent()); err != nil {
				log.Printf("[audit] failed to record SAML user creation: %v", err)
			}
		}
	}
	h.clearCookie(w, r, oidcPreAuthCookie, "/")
	if kind == "saml" {
		h.finishExternalLoginWithSAML(w, r, admin, user, principal.RequestID, kind, principal.Provider, principal.SAMLNameID, principal.SAMLSessionIndex)
	} else {
		if kind == "oidc" {
			h.finishOIDCLogin(w, r, admin, user, principal.RequestID, principal.Provider, principal.IDPSID, principal.IDPSub, principal.IDToken)
		} else {
			h.finishExternalLogin(w, r, admin, user, principal.RequestID, kind)
		}
	}
}

func (h *OIDCHandler) finishOIDCLogin(w http.ResponseWriter, r *http.Request, admin *service.Admin, user *service.User, requestID, provider, sid, sub, idToken string) {
	h.finishExternalLoginWithOIDC(w, r, admin, user, requestID, provider, sid, sub, idToken)
}

func (h *OIDCHandler) finishExternalLogin(w http.ResponseWriter, r *http.Request, admin *service.Admin, user *service.User, requestID, authMethod string) {
	h.finishExternalLoginWithSAML(w, r, admin, user, requestID, authMethod, "", "", "")
}

func (h *OIDCHandler) finishExternalLoginWithOIDC(w http.ResponseWriter, r *http.Request, admin *service.Admin, user *service.User, requestID, provider, sid, sub, idToken string) {
	h.finishExternalLoginWithSAMLIdentity(w, r, admin, user, requestID, "oidc", provider, sid, sub, idToken, "", "", "")
}

func (h *OIDCHandler) finishExternalLoginWithSAML(w http.ResponseWriter, r *http.Request, admin *service.Admin, user *service.User, requestID, authMethod, samlProvider, samlNameID, samlSessionIndex string) {
	h.finishExternalLoginWithSAMLIdentity(w, r, admin, user, requestID, authMethod, "", "", "", "", samlProvider, samlNameID, samlSessionIndex)
}

func (h *OIDCHandler) finishExternalLoginWithSAMLIdentity(w http.ResponseWriter, r *http.Request, admin *service.Admin, user *service.User, requestID, authMethod, oidcProvider, oidcSID, oidcSub, oidcIDToken, samlProvider, samlNameID, samlSessionIndex string) {
	userType := "user"
	var userID int64
	var username string
	if admin != nil {
		userType = "admin"
		userID = admin.ID
		username = admin.Username
	} else if user != nil {
		userID = user.ID
		username = user.Username
	} else {
		h.discardNativeOIDCTransaction(requestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to complete sign-in")
		return
	}
	requiresMFA, err := h.externalLoginRequiresMFA(r, userType, userID)
	if err != nil {
		h.discardNativeOIDCTransaction(requestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to verify account security")
		return
	}
	if requiresMFA {
		partialToken, err := h.authService.IssuePartialSession(r.Context(), userType, userID)
		if err != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to create two-factor session")
			return
		}
		if oidcProvider != "" {
			encryptedIDToken, encryptErr := h.encryptSessionIDToken(oidcIDToken)
			if encryptErr != nil {
				_, _, _ = h.authService.ConsumePartialSession(r.Context(), partialToken)
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to protect identity-provider session")
				return
			}
			if err := h.authService.SetOIDCPartialSessionIdentity(r.Context(), partialToken, oidcProvider, oidcSID, oidcSub, encryptedIDToken); err != nil {
				h.discardNativeOIDCTransaction(requestID)
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to preserve identity-provider session")
				return
			}
		}
		if requestID != "" {
			if err := h.completeNativeOIDCLogin(requestID, map[string]any{
				"user_type":     userType,
				"username":      username,
				"requires_2fa":  true,
				"partial_token": partialToken,
				"expires_in":    int(5 * time.Minute / time.Second),
			}); err != nil {
				h.discardNativeOIDCTransaction(requestID)
				h.oidcError(w, r, http.StatusGone, "OIDC login request expired")
				return
			}
			h.renderNativeOIDCLoginComplete(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: "/", MaxAge: 300, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	if admin != nil {
		credential, _, err := h.createExternalLoginCredential(r, "admin", admin.ID, requestID)
		if err != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to create administrator session")
			return
		}
		if authMethod == "saml" && requestID != "" && h.tokenService != nil {
			if err := h.tokenService.SetSAMLTokenIdentity(r.Context(), credential, "saml:"+samlProvider, samlNameID, samlSessionIndex); err != nil {
				h.discardNativeOIDCTransaction(requestID)
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to bind SAML token")
				return
			}
		}
		if authMethod == "saml" && requestID == "" {
			if err := h.authService.SetSAMLSessionIdentity(r.Context(), "admin", credential, "saml:"+samlProvider, samlNameID, samlSessionIndex); err != nil {
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to bind SAML session")
				return
			}
		}
		if oidcProvider != "" && requestID == "" {
			encryptedIDToken, encryptErr := h.encryptSessionIDToken(oidcIDToken)
			if encryptErr != nil {
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to protect identity-provider session")
				return
			}
			if err := h.authService.SetOIDCSessionIdentity(r.Context(), "admin", credential, oidcProvider, oidcSID, oidcSub, encryptedIDToken); err != nil {
				_ = h.authService.DeleteSession(r.Context(), credential)
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to record identity-provider session")
				return
			}
		}
		if authMethod == "saml" {
			h.recordSAMLLogin(r, "admin", admin.ID, samlProvider)
		}
		path := "/server/" + h.config.Server.AdminPath
		if path == "/server/" {
			path = "/server/administration"
		}
		notifyOtherAdminsLogin(r, h.notifications, admin.ID, path+"/"+admin.Username+"/notifications")
		if requestID != "" {
			recordLoginAudit(r, h.authService, h.auditService, "admin", admin.ID, authMethod, "")
			loginResult := map[string]any{"token": credential}
			if required, checkErr := h.authService.PasswordChangeRequired(r.Context(), "admin", admin.ID); checkErr != nil {
				h.discardNativeOIDCTransaction(requestID)
				h.oidcError(w, r, http.StatusInternalServerError, "Unable to verify password state")
				return
			} else if required {
				loginResult["must_change_password"] = true
			}
			if err := h.completeNativeOIDCLogin(requestID, loginResult); err != nil {
				h.discardNativeOIDCTransaction(requestID)
				h.oidcError(w, r, http.StatusGone, "OIDC login request expired")
				return
			}
			h.renderNativeOIDCLoginComplete(w, r)
			return
		}
		secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
		if !writeSignedSessionCookie(w, r, h.authService, "admin", &http.Cookie{Name: h.authService.SessionCookieName("admin"), Value: credential, Path: "/", MaxAge: int(h.authService.SessionMaxAge("admin").Seconds()), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
			return
		}
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	if user == nil {
		h.discardNativeOIDCTransaction(requestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to create user session")
		return
	}
	credential, isNewLogin, err := h.createExternalLoginCredential(r, "user", user.ID, requestID)
	if err != nil {
		h.discardNativeOIDCTransaction(requestID)
		h.oidcError(w, r, http.StatusInternalServerError, "Unable to create user session")
		return
	}
	if authMethod == "saml" && requestID != "" && h.tokenService != nil {
		if err := h.tokenService.SetSAMLTokenIdentity(r.Context(), credential, "saml:"+samlProvider, samlNameID, samlSessionIndex); err != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to bind SAML token")
			return
		}
	}
	if authMethod == "saml" && requestID == "" {
		if err := h.authService.SetSAMLSessionIdentity(r.Context(), "user", credential, "saml:"+samlProvider, samlNameID, samlSessionIndex); err != nil {
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to bind SAML session")
			return
		}
	}
	if oidcProvider != "" && requestID == "" {
		encryptedIDToken, encryptErr := h.encryptSessionIDToken(oidcIDToken)
		if encryptErr != nil {
			_ = h.authService.RevokeSession(r.Context(), credential)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to protect identity-provider session")
			return
		}
		if err := h.authService.SetOIDCSessionIdentity(r.Context(), "user", credential, oidcProvider, oidcSID, oidcSub, encryptedIDToken); err != nil {
			_ = h.authService.RevokeSession(r.Context(), credential)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to record identity-provider session")
			return
		}
	}
	if authMethod == "saml" {
		h.recordSAMLLogin(r, "user", user.ID, samlProvider)
	}
	if requestID != "" {
		recordLoginAudit(r, h.authService, h.auditService, "user", user.ID, authMethod, "")
		loginResult := map[string]any{"token": credential}
		if required, checkErr := h.authService.PasswordChangeRequired(r.Context(), "user", user.ID); checkErr != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusInternalServerError, "Unable to verify password state")
			return
		} else if required {
			loginResult["must_change_password"] = true
		}
		if err := h.completeNativeOIDCLogin(requestID, loginResult); err != nil {
			h.discardNativeOIDCTransaction(requestID)
			h.oidcError(w, r, http.StatusGone, "OIDC login request expired")
			return
		}
		h.renderNativeOIDCLoginComplete(w, r)
		return
	}
	if isNewLogin {
		notifyNewUserLogin(r, h.authService, h.notifications, h.emailService, h.loginLocation, user.ID, realClientIP(r), r.UserAgent())
	}
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, "user", &http.Cookie{Name: h.authService.SessionCookieName("user"), Value: credential, Path: "/", MaxAge: int(h.authService.SessionMaxAge("user").Seconds()), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *OIDCHandler) validateExternalUsername(ctx context.Context, username string, admin bool) error {
	return h.authService.ExternalUsernameAvailable(ctx, username, admin)
}

func (h *OIDCHandler) availableCandidate(r *http.Request, raw string, admin bool) (string, error) {
	base := normalizeOIDCUsername(raw)
	if base == "" {
		base = "account"
	}
	if len(base) > 26 {
		base = base[:26]
	}
	if err := h.validateExternalUsername(r.Context(), base, admin); err == nil {
		return base, nil
	}
	for attempt := 0; attempt < 30; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(9000))
		if err != nil {
			return "", err
		}
		candidate := fmt.Sprintf("%s%d", base, n.Int64()+1000)
		if h.validateExternalUsername(r.Context(), candidate, admin) == nil {
			return candidate, nil
		}
	}
	return "", errors.New("no available username suggestion")
}

func normalizeOIDCUsername(raw string) string {
	value := strings.TrimSpace(raw)
	value = strings.TrimPrefix(value, "@")
	if at := strings.IndexByte(value, '@'); at >= 0 {
		value = value[:at]
	}
	value = strings.ToLower(value)
	var out strings.Builder
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			out.WriteRune(r)
		}
	}
	return strings.Trim(out.String(), "_-")
}

func candidateFromPrincipal(p oidcPreAuthState) string {
	if strings.TrimSpace(p.Username) != "" {
		return p.Username
	}
	if strings.TrimSpace(p.Email) != "" {
		return p.Email
	}
	if strings.TrimSpace(p.DisplayName) != "" {
		return p.DisplayName
	}
	return p.Subject
}

func mappedOIDCIdentity(provider config.OIDCProvider, identity extauth.OIDCIdentity) oidcPreAuthState {
	state := oidcPreAuthState{Provider: provider.Name, Subject: identity.Subject, Expires: time.Now().Add(oidcPreAuthTTL).Unix()}
	state.Email = mappedClaim(identity.Claims, provider.ClaimsMapping.Email)
	state.DisplayName = mappedClaim(identity.Claims, provider.ClaimsMapping.Name)
	state.Username = mappedClaim(identity.Claims, provider.ClaimsMapping.Username)
	state.EmailVerified, _ = claimAt(identity.Claims, "email_verified").(bool)
	if provider.ClaimsMapping.Groups != "" {
		value, _ := claimAt(identity.Claims, provider.ClaimsMapping.Groups).([]any)
		for _, group := range value {
			if len(state.Groups) >= 32 {
				break
			}
			if text, ok := group.(string); ok && strings.TrimSpace(text) != "" {
				state.Groups = append(state.Groups, strings.TrimSpace(text))
			}
		}
		if text, ok := claimAt(identity.Claims, provider.ClaimsMapping.Groups).(string); ok && strings.TrimSpace(text) != "" && len(state.Groups) < 32 {
			state.Groups = append(state.Groups, strings.TrimSpace(text))
		}
	}
	state.DisplayName = strings.TrimSpace(state.DisplayName)
	state.Email = strings.TrimSpace(state.Email)
	state.Role = mappedOIDCRole(state.Groups, provider.RoleMapping)
	return state
}

func mappedOIDCRole(groups []string, roleMapping map[string][]string) string {
	for _, role := range []string{"admin", "moderator", "user"} {
		for _, group := range groups {
			for _, mapped := range roleMapping[role] {
				if group == mapped {
					return role
				}
			}
		}
	}
	return "user"
}

func mappedClaim(claims map[string]any, path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	value := claimAt(claims, path)
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func claimAt(claims map[string]any, path string) any {
	var value any = claims
	for _, part := range strings.Split(path, ".") {
		current, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = current[part]
	}
	return value
}

func matchesConfiguredGroup(groups, configured []string) bool {
	for _, group := range groups {
		for _, allowed := range configured {
			if group == allowed {
				return true
			}
		}
	}
	return false
}

func (h *OIDCHandler) cookieKey(purpose string) []byte {
	base := sha256.Sum256([]byte("caslink-oidc-cookie-v1:" + h.config.Server.Security.RuntimeEncryptionKey()))
	key := sha256.Sum256(append(append([]byte(nil), base[:]...), []byte(purpose)...))
	return key[:]
}

func (h *OIDCHandler) setSignedCookie(w http.ResponseWriter, r *http.Request, name, path string, value any, age time.Duration) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	encoded := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, h.cookieKey("signed:"+name))
	mac.Write([]byte(encoded))
	encoded += "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	h.setCookie(w, r, name, encoded, path, age)
	return nil
}

func (h *OIDCHandler) readSignedCookie(r *http.Request, name string, value any) error {
	cookie, err := r.Cookie(name)
	if err != nil {
		return err
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return errors.New("invalid signed cookie")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid signed cookie")
	}
	mac := hmac.New(sha256.New, h.cookieKey("signed:"+name))
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return errors.New("invalid signed cookie")
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	return json.Unmarshal(body, value)
}

func (h *OIDCHandler) setEncryptedCookie(w http.ResponseWriter, r *http.Request, name, path string, value any, age time.Duration) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(h.cookieKey("encrypted:" + name))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ciphertext := aead.Seal(nonce, nonce, body, []byte(name))
	if len(ciphertext) > 3000 {
		return errors.New("OIDC pre-auth state exceeds the cookie size limit")
	}
	h.setCookie(w, r, name, base64.RawURLEncoding.EncodeToString(ciphertext), path, age)
	return nil
}

func (h *OIDCHandler) readEncryptedCookie(r *http.Request, name string, value any) error {
	cookie, err := r.Cookie(name)
	if err != nil {
		return err
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(h.cookieKey("encrypted:" + name))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(ciphertext) < aead.NonceSize() {
		return errors.New("invalid encrypted cookie")
	}
	nonce, ciphertext := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	body, err := aead.Open(nil, nonce, ciphertext, []byte(name))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, value)
}

func (h *OIDCHandler) setCookie(w http.ResponseWriter, r *http.Request, name, value, path string, age time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: int(age.Seconds()), HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
}

func (h *OIDCHandler) clearCookie(w http.ResponseWriter, r *http.Request, name, path string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, Expires: time.Unix(0, 0), HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
}

func (h *OIDCHandler) oidcError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	w.WriteHeader(status)
	data := struct {
		tmpl.Data
		Error           string
		Identifier      string
		OIDCProviders   []oidcProviderLink
		MustChange      bool
		PasskeysEnabled bool
	}{Data: newPageData(h.config, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.login"), nil), Error: message, OIDCProviders: oidcProviderLinks(h.config), PasskeysEnabled: h.passkeysEnabled}
	h.renderer.Render(w, "template/auth/login.tmpl", data)
}

func (h *OIDCHandler) renderExternalUsernameError(w http.ResponseWriter, r *http.Request, principal oidcPreAuthState, username, email, message string) {
	w.WriteHeader(http.StatusUnprocessableEntity)
	data := struct {
		tmpl.Data
		Username    string
		Email       string
		Error       string
		Admin       bool
		AllowCustom bool
	}{Data: newPageData(h.config, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil), Username: username, Email: email, Error: message, Admin: principal.Admin, AllowCustom: principal.AllowCustom}
	h.renderer.Render(w, "template/auth/external_username.tmpl", data)
}
