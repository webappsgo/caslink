package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
	appssl "github.com/webappsgo/caslink/src/ssl"
)

var sslProviderNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

type adminSSLSettings struct {
	Enabled       string              `json:"enabled"`
	LetsEncrypt   adminSSLLetsEncrypt `json:"letsencrypt"`
	Domains       []string            `json:"domains"`
	Source        string              `json:"certificate_source"`
	ExpiresAt     *string             `json:"expires_at"`
	LastAttemptAt *string             `json:"last_attempt_at"`
	LastErrorCode *string             `json:"last_error_code"`
}

type adminSSLLetsEncrypt struct {
	Enabled   bool        `json:"enabled"`
	Email     string      `json:"email"`
	Challenge string      `json:"challenge"`
	DNS       adminSSLDNS `json:"dns"`
}

type adminSSLDNS struct {
	Provider string `json:"provider"`
}

type adminSSLUpdate struct {
	Enabled     *string
	Domains     *[]string
	LetsEncrypt *adminSSLLetsEncryptUpdate
}

type adminSSLLetsEncryptUpdate struct {
	Enabled   *bool
	Email     *string
	Challenge *string
	DNS       *adminSSLDNSUpdate
}

type adminSSLDNSUpdate struct {
	Provider *string
}

// APIAdminSSL serves the server-level SSL settings API.
func (h *AdminHandler) APIAdminSSL(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Server SSL settings are unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, h.adminSSLSettings(r))
	case http.MethodPatch:
		h.apiAdminSSLUpdate(w, r)
	default:
		adminWebMethodNotAllowed(w)
	}
}

type dnsCredentialVariable struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

type dnsCredentialStatus struct {
	Provider    string                  `json:"provider"`
	Variables   []dnsCredentialVariable `json:"variables"`
	ValidatedAt *string                 `json:"validated_at"`
}

func (h *AdminHandler) APIAdminSSLDNSCredentials(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "DNS credential settings are unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		status, err := h.dnsCredentialStatus(r.Context())
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "READ_FAILED", "Unable to read DNS credential status")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		jsonAdminOK(w, status)
	case http.MethodPatch:
		h.apiAdminSSLDNSCredentialsUpdate(w, r)
	default:
		adminWebMethodNotAllowed(w)
	}
}

func (h *AdminHandler) dnsCredentialStatus(ctx context.Context) (dnsCredentialStatus, error) {
	provider := h.cfg.Server.SSL.LetsEncrypt.DNS.Provider
	stored, err := config.DNSCredentialSecrets(h.configDir)
	if err != nil {
		return dnsCredentialStatus{}, err
	}
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return dnsCredentialStatus{}, err
	}
	decrypted := make(map[string]string, len(stored))
	for name, value := range stored {
		decrypted[name], err = config.DecryptSecretValue(key, value)
		if err != nil {
			return dnsCredentialStatus{}, fmt.Errorf("decrypt DNS credential")
		}
	}
	names := make(map[string]struct{}, len(stored))
	for _, name := range appssl.CommonDNSProviderVariables(provider) {
		names[name] = struct{}{}
	}
	for name := range stored {
		names[name] = struct{}{}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	variables := make([]dnsCredentialVariable, 0, len(ordered))
	for _, name := range ordered {
		variables = append(variables, dnsCredentialVariable{Name: name, Set: decrypted[name] != ""})
	}
	var validatedAt *string
	if h.store != nil {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		var value string
		err := h.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name='dns_validated_at'`).Scan(&value)
		cancelQuery()
		if err == nil {
			if parsed, parseErr := time.Parse(time.RFC3339Nano, value); parseErr == nil {
				formatted := parsed.UTC().Format(time.RFC3339)
				validatedAt = &formatted
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return dnsCredentialStatus{}, err
		}
	}
	return dnsCredentialStatus{Provider: provider, Variables: variables, ValidatedAt: validatedAt}, nil
}

func (h *AdminHandler) apiAdminSSLDNSCredentialsUpdate(w http.ResponseWriter, r *http.Request) {
	if h.configDir == "" || h.authService == nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Server configuration path is unavailable")
		return
	}
	var request struct {
		Credentials     map[string]*string `json:"credentials"`
		Clear           bool               `json:"clear"`
		CurrentPassword string             `json:"current_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid DNS credential request")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid DNS credential request")
		return
	}
	adminID := adminActorID(r)
	if adminID == nil {
		if admin := h.getAdminFromSession(r); admin != nil {
			adminID = &admin.ID
		}
	}
	if adminID == nil || h.authService.VerifyAdminPassword(r.Context(), *adminID, request.CurrentPassword) != nil {
		jsonAdminErr(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Current administrator password is invalid")
		return
	}
	provider := h.cfg.Server.SSL.LetsEncrypt.DNS.Provider
	if !containsDNSProvider(appssl.DNSProviderCodes(), provider) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A supported DNS provider must be selected first")
		return
	}
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Encryption settings are unavailable")
		return
	}
	stored, err := config.DNSCredentialSecrets(h.configDir)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "READ_FAILED", "Unable to read DNS credential settings")
		return
	}
	plain := make(map[string]string, len(stored)+len(request.Credentials))
	for name, value := range stored {
		plain[name], err = config.DecryptSecretValue(key, value)
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "READ_FAILED", "Stored DNS credentials cannot be decrypted")
			return
		}
	}
	changed := make(map[string]struct{})
	if request.Clear {
		for name := range plain {
			changed[name] = struct{}{}
		}
		clear(plain)
	} else {
		for name, value := range request.Credentials {
			if !dnsCredentialNamePattern.MatchString(name) {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "DNS credential variable name is invalid")
				return
			}
			if value == nil {
				if _, exists := plain[name]; exists {
					changed[name] = struct{}{}
				}
				delete(plain, name)
				continue
			}
			if len(*value) > 4096 || *value == "" {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "DNS credential values must contain 1 to 4096 characters")
				return
			}
			if plain[name] != *value {
				changed[name] = struct{}{}
			}
			plain[name] = *value
		}
	}
	_, providerErr := appssl.NewDNSProvider(provider, plain)
	warnings := appssl.DNSProviderMissingVariables(providerErr)
	if len(changed) == 0 {
		status, statusErr := h.dnsCredentialStatus(r.Context())
		if statusErr != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "READ_FAILED", "Unable to read DNS credential status")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		jsonAdminOK(w, map[string]any{"saved": true, "variables": status.Variables, "warnings": warnings})
		return
	}
	encrypted := make(map[string]string, len(plain))
	for name, value := range plain {
		encrypted[name], err = config.EncryptSecretValue(key, value)
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to encrypt DNS credentials")
			return
		}
	}
	if err := h.clearDNSCredentialValidation(r.Context()); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to reset DNS credential validation status")
		return
	}
	if err := config.SetDNSCredentialSecrets(h.configDir, encrypted); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save DNS credentials")
		return
	}
	changedNames := make([]string, 0, len(changed))
	for name := range changed {
		changedNames = append(changedNames, name)
	}
	sort.Strings(changedNames)
	h.recordAudit(r, adminID, "config.updated", "ssl.letsencrypt.dns_credentials", "variables="+strings.Join(changedNames, ","))
	status, err := h.dnsCredentialStatus(r.Context())
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "READ_FAILED", "Credentials were saved but status could not be loaded")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonAdminOK(w, map[string]any{"saved": true, "variables": status.Variables, "warnings": warnings})
}

func (h *AdminHandler) clearDNSCredentialValidation(ctx context.Context) error {
	if h.store == nil {
		return nil
	}
	return h.store.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='dns_validated_at'`)
		return err
	})
}

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func containsDNSProvider(codes []string, provider string) bool {
	index := sort.SearchStrings(codes, provider)
	return index < len(codes) && codes[index] == provider
}

func (h *AdminHandler) adminSSLSettings(r *http.Request) adminSSLSettings {
	sslConfig := h.cfg.Server.SSL
	domains := append([]string(nil), sslConfig.LetsEncrypt.Domains...)
	if len(domains) == 0 {
		domains = append(domains, h.cfg.Server.Domains...)
	}
	settings := adminSSLSettings{
		Enabled: adminSSLMode(sslConfig.EnabledMode, sslConfig.Enabled),
		LetsEncrypt: adminSSLLetsEncrypt{
			Enabled:   sslConfig.LetsEncrypt.Enabled,
			Email:     sslConfig.LetsEncrypt.Email,
			Challenge: sslConfig.LetsEncrypt.Challenge,
			DNS:       adminSSLDNS{Provider: sslConfig.LetsEncrypt.DNS.Provider},
		},
		Domains: domains,
		Source:  appssl.SourceNone.String(),
	}
	fqdn := config.RequestFQDNConfigured(r, h.cfg)
	if cert, ok := appssl.DiscoverCertificate(fqdn, h.configDir); ok {
		settings.Source = cert.Source.String()
		if cert.Certificate != nil && cert.Certificate.Leaf != nil {
			expires := cert.Certificate.Leaf.NotAfter.UTC().Format(time.RFC3339)
			settings.ExpiresAt = &expires
		}
	}
	h.sslRenewalMu.Lock()
	if !h.sslLastAttempt.IsZero() {
		lastAttempt := h.sslLastAttempt.UTC().Format(time.RFC3339)
		settings.LastAttemptAt = &lastAttempt
	}
	if h.sslLastErrorCode != "" {
		lastError := h.sslLastErrorCode
		settings.LastErrorCode = &lastError
	}
	h.sslRenewalMu.Unlock()
	if h.store != nil {
		var attempt, code string
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		err := h.store.ReadServer(ctx, func(q store.ReadQuerier) error {
			return q.QueryRowContext(ctx, `SELECT last_attempt_at,last_error_code FROM ssl_renewal_state WHERE id='server'`).Scan(&attempt, &code)
		})
		if err == nil {
			if parsed, parseErr := time.Parse(time.RFC3339Nano, attempt); parseErr == nil {
				value := parsed.UTC().Format(time.RFC3339)
				settings.LastAttemptAt = &value
			}
			settings.LastErrorCode = nil
			if code != "" {
				settings.LastErrorCode = &code
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			settings.LastAttemptAt = nil
			settings.LastErrorCode = nil
		}
	}
	return settings
}

func adminSSLMode(mode string, _ bool) string {
	switch mode {
	case "true", "false", "auto":
		return mode
	default:
		return "auto"
	}
}

func (h *AdminHandler) persistSSLRenewalState(ctx context.Context, attempted time.Time, errorCode string) error {
	if h.store == nil {
		return nil
	}
	return h.store.WriteWithTimeout(ctx, store.ServerRole, 10*time.Second, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO ssl_renewal_state(id,last_attempt_at,last_error_code) VALUES('server',?,?) ON CONFLICT(id) DO UPDATE SET last_attempt_at=excluded.last_attempt_at,last_error_code=excluded.last_error_code`, attempted.UTC().Format(time.RFC3339Nano), errorCode)
		return err
	})
}

func (h *AdminHandler) apiAdminSSLUpdate(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeAdminSSLUpdate(w, r)
	if !ok {
		return
	}
	current := h.cfg.Server.SSL
	current.EnabledMode = adminSSLMode(current.EnabledMode, current.Enabled)
	updated := current
	if body.Enabled != nil {
		updated.EnabledMode = *body.Enabled
		if *body.Enabled != "auto" {
			updated.Enabled = *body.Enabled == "true"
		}
	}
	if body.Domains != nil {
		updated.LetsEncrypt.Domains = append([]string(nil), (*body.Domains)...)
	}
	if body.LetsEncrypt != nil {
		if body.LetsEncrypt.Enabled != nil {
			updated.LetsEncrypt.Enabled = *body.LetsEncrypt.Enabled
		}
		if body.LetsEncrypt.Email != nil {
			updated.LetsEncrypt.Email = strings.TrimSpace(*body.LetsEncrypt.Email)
		}
		if body.LetsEncrypt.Challenge != nil {
			updated.LetsEncrypt.Challenge = strings.TrimSpace(*body.LetsEncrypt.Challenge)
		}
		if body.LetsEncrypt.DNS != nil && body.LetsEncrypt.DNS.Provider != nil {
			updated.LetsEncrypt.DNS.Provider = strings.TrimSpace(*body.LetsEncrypt.DNS.Provider)
			updated.LetsEncrypt.DNSProvider = updated.LetsEncrypt.DNS.Provider
		}
	}
	if err := validateAdminSSLConfig(updated, h.cfg.Server.Mode); err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if h.configDir == "" {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Server configuration path is unavailable")
		return
	}
	if updated.LetsEncrypt.DNS.Provider != current.LetsEncrypt.DNS.Provider {
		if err := h.clearDNSCredentialValidation(r.Context()); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to reset DNS credential validation status")
			return
		}
	}
	values := map[string]any{
		"ssl.enabled":                  updated.EnabledMode,
		"ssl.letsencrypt.enabled":      updated.LetsEncrypt.Enabled,
		"ssl.letsencrypt.email":        updated.LetsEncrypt.Email,
		"ssl.letsencrypt.challenge":    updated.LetsEncrypt.Challenge,
		"ssl.letsencrypt.dns.provider": updated.LetsEncrypt.DNS.Provider,
		"ssl.letsencrypt.domains":      updated.LetsEncrypt.Domains,
	}
	if err := config.SetServerValues(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save SSL settings")
		return
	}
	h.cfg.Server.SSL = updated
	restartRequired := updated.EnabledMode != current.EnabledMode
	h.recordAudit(r, adminActorID(r), "ssl_settings_updated", "ssl", "TLS listener or certificate settings updated")
	status := http.StatusOK
	if restartRequired {
		h.markRestartSettings("ssl.enabled")
		status = http.StatusAccepted
	}
	_ = writeIndentedJSON(w, status, map[string]any{
		"ok":   true,
		"data": map[string]bool{"saved": true, "restart_required": restartRequired},
	})
	if restartRequired {
		h.scheduleServerRestart()
	}
}

func decodeAdminSSLUpdate(w http.ResponseWriter, r *http.Request) (adminSSLUpdate, bool) {
	var top map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(&top); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid SSL settings JSON")
		return adminSSLUpdate{}, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid SSL settings JSON")
		return adminSSLUpdate{}, false
	}
	if len(top) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "At least one SSL setting is required")
		return adminSSLUpdate{}, false
	}
	var result adminSSLUpdate
	for key, raw := range top {
		switch key {
		case "enabled":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
				return adminSSLUpdate{}, false
			}
			result.Enabled = &value
		case "domains":
			var value []string
			if json.Unmarshal(raw, &value) != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
				return adminSSLUpdate{}, false
			}
			result.Domains = &value
		case "letsencrypt":
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || len(fields) == 0 {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
				return adminSSLUpdate{}, false
			}
			settings := &adminSSLLetsEncryptUpdate{}
			for field, value := range fields {
				switch field {
				case "enabled":
					var item bool
					if json.Unmarshal(value, &item) != nil {
						jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
						return adminSSLUpdate{}, false
					}
					settings.Enabled = &item
				case "email", "challenge":
					var item string
					if json.Unmarshal(value, &item) != nil {
						jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
						return adminSSLUpdate{}, false
					}
					switch field {
					case "email":
						settings.Email = &item
					case "challenge":
						settings.Challenge = &item
					}
				case "dns":
					var dnsFields map[string]json.RawMessage
					if json.Unmarshal(value, &dnsFields) != nil || len(dnsFields) == 0 {
						jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
						return adminSSLUpdate{}, false
					}
					dns := &adminSSLDNSUpdate{}
					for dnsField, dnsValue := range dnsFields {
						if dnsField != "provider" {
							jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown, read-only, or secret SSL setting")
							return adminSSLUpdate{}, false
						}
						var item string
						if json.Unmarshal(dnsValue, &item) != nil {
							jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid SSL setting")
							return adminSSLUpdate{}, false
						}
						dns.Provider = &item
					}
					settings.DNS = dns
				default:
					jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown, read-only, or secret SSL setting")
					return adminSSLUpdate{}, false
				}
			}
			result.LetsEncrypt = settings
		default:
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown, read-only, or secret SSL setting")
			return adminSSLUpdate{}, false
		}
	}
	return result, true
}

func validateAdminSSLConfig(settings config.SSLConfig, mode string) error {
	if settings.EnabledMode != "" && adminSSLMode(settings.EnabledMode, settings.Enabled) != settings.EnabledMode {
		return errors.New("invalid SSL enabled mode")
	}
	if settings.LetsEncrypt.Challenge == "" {
		settings.LetsEncrypt.Challenge = "http-01"
	}
	switch settings.LetsEncrypt.Challenge {
	case "http-01", "tls-alpn-01", "dns-01":
	default:
		return errors.New("invalid Let's Encrypt challenge")
	}
	if strings.TrimSpace(settings.LetsEncrypt.Email) != "" {
		address, err := mail.ParseAddress(settings.LetsEncrypt.Email)
		if err != nil || address.Address != settings.LetsEncrypt.Email {
			return errors.New("invalid Let's Encrypt email")
		}
	}
	if settings.LetsEncrypt.Enabled && settings.LetsEncrypt.Email == "" {
		return errors.New("acme email is required when enabled")
	}
	provider := settings.LetsEncrypt.DNS.Provider
	if provider != "" && !sslProviderNamePattern.MatchString(provider) {
		return errors.New("invalid Let's Encrypt DNS provider")
	}
	if provider != "" && !containsDNSProvider(appssl.DNSProviderCodes(), provider) {
		return errors.New("unsupported Let's Encrypt DNS provider")
	}
	if settings.LetsEncrypt.Challenge == "dns-01" && settings.LetsEncrypt.Enabled && provider == "" {
		return errors.New("acme DNS provider is required for DNS-01")
	}
	devMode := strings.EqualFold(mode, "development") || strings.EqualFold(mode, "debug")
	seen := make(map[string]struct{}, len(settings.LetsEncrypt.Domains))
	for _, domain := range settings.LetsEncrypt.Domains {
		domain = strings.TrimSpace(domain)
		if !config.IsValidDomain(domain, devMode, "caslink") {
			return errors.New("invalid SSL domain")
		}
		key := strings.ToLower(domain)
		if _, exists := seen[key]; exists {
			return errors.New("duplicate SSL domain")
		}
		seen[key] = struct{}{}
	}
	return nil
}

// APIAdminSSLRenew forces renewal only for a certificate owned by the app.
func (h *AdminHandler) APIAdminSSLRenew(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Server SSL settings are unavailable")
		return
	}
	fqdn := config.RequestFQDNConfigured(r, h.cfg)
	discovered, ok := appssl.DiscoverCertificate(fqdn, h.configDir)
	if !ok || discovered.Source != appssl.SourceApp {
		source := "none"
		if ok {
			source = discovered.Source.String()
		}
		jsonAdminErr(w, http.StatusConflict, "CERTIFICATE_NOT_APP_MANAGED", "Certificate source is "+source+"; only app-managed certificates can be renewed")
		return
	}
	if h.serverSSLRenewer == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "RENEWAL_UNAVAILABLE", "Server certificate renewal is unavailable")
		return
	}
	h.sslRenewalMu.Lock()
	attempted := time.Now().UTC()
	h.sslLastAttempt = attempted
	h.sslLastErrorCode = ""
	h.sslRenewalMu.Unlock()
	if err := h.persistSSLRenewalState(r.Context(), attempted, ""); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "RENEWAL_STATE_FAILED", "Unable to record certificate renewal attempt")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	expiresAt, err := h.serverSSLRenewer(ctx, fqdn)
	cancel()
	if err != nil {
		code := "ACME_ERROR"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = "ACME_TIMEOUT"
		}
		h.sslRenewalMu.Lock()
		h.sslLastErrorCode = code
		h.sslRenewalMu.Unlock()
		_ = h.persistSSLRenewalState(r.Context(), attempted, code)
		jsonAdminErr(w, http.StatusBadGateway, "RENEWAL_FAILED", code)
		h.recordAudit(r, adminActorID(r), "ssl_renewal_failed", fqdn, code)
		if h.notificationService != nil {
			if notifyErr := h.notificationService.NotifyAdminsEvent(r.Context(), "ssl_renewal_failed", "error", "SSL renewal failed: "+fqdn, "The app-managed certificate could not be renewed. Check SSL settings and server logs."); notifyErr != nil {
				log.Printf("admin SSL renewal failure notification: %v", notifyErr)
			}
		}
		return
	}
	h.sslRenewalMu.Lock()
	h.sslLastErrorCode = ""
	h.sslRenewalMu.Unlock()
	_ = h.persistSSLRenewalState(r.Context(), attempted, "")
	expires := expiresAt.UTC().Format(time.RFC3339)
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"renewed": true, "expires_at": expires}})
	h.recordAudit(r, adminActorID(r), "ssl_renewed", fqdn, "expires_at="+expires)
	if h.notificationService != nil {
		if notifyErr := h.notificationService.NotifyAdminsEvent(r.Context(), "ssl_renewed", "success", "SSL certificate renewed: "+fqdn, "The app-managed certificate is valid until "+expires+"."); notifyErr != nil {
			log.Printf("admin SSL renewal notification: %v", notifyErr)
		}
	}
}
