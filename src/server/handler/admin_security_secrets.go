package handler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type adminEncryptionData struct {
	adminPageData
	Version     int
	RotatedAt   string
	Fingerprint string
	Error       string
	Success     string
}

type operatorTokenReauthentication struct {
	CurrentPassword string
	ServerToken     string
	TOTPCode        string
	ChallengeID     string
	Assertion       string
}

func parseOperatorTokenReauthentication(r *http.Request, totpEnabled bool) (operatorTokenReauthentication, error) {
	input := operatorTokenReauthentication{
		CurrentPassword: r.FormValue("current_password"),
		ServerToken:     r.FormValue("server_token"),
		TOTPCode:        strings.TrimSpace(r.FormValue("totp_code")),
		ChallengeID:     strings.TrimSpace(r.FormValue("reauth_challenge_id")),
		Assertion:       strings.TrimSpace(r.FormValue("reauth_assertion")),
	}
	passkeyAuth := input.ChallengeID != "" && input.Assertion != ""
	if (input.ChallengeID == "") != (input.Assertion == "") ||
		(passkeyAuth && (input.CurrentPassword != "" || input.ServerToken != "" || input.TOTPCode != "")) ||
		(!passkeyAuth && ((input.CurrentPassword == "") == (input.ServerToken == "") || (totpEnabled && input.TOTPCode == ""))) {
		return operatorTokenReauthentication{}, errors.New("invalid reauthentication fields")
	}
	return input, nil
}

func validRootSecretRotationName(name string) bool {
	return name == "installation_secret" || name == "encryption_key"
}

// AdminSecurityEncryption renders encryption-key status without disclosing key material.
func (h *AdminHandler) AdminSecurityEncryption(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.renderer == nil || h.cfg == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	data := adminEncryptionData{adminPageData: h.adminTemplateData(r, admin, i18n.T(lang, "admin.security_encryption.title"), "security/encryption"), Version: h.cfg.Server.Security.RuntimeEncryptionKeyVersion(), RotatedAt: h.cfg.Server.Security.EncryptionKeyRotatedAt}
	if key, err := base64.StdEncoding.DecodeString(h.cfg.Server.Security.RuntimeEncryptionKey()); err == nil && len(key) == 32 {
		digest := sha256.Sum256(key)
		data.Fingerprint = hex.EncodeToString(digest[:8])
	}
	if strings.TrimSpace(r.URL.Query().Get("rotated")) == "1" {
		data.Success = i18n.T(lang, "admin.security_encryption.rotated")
	}
	h.renderer.Render(w, "template/admin/security/encryption.tmpl", data)
}

// AdminSecuritySecretRotate applies the shared root-secret rotation service.
func (h *AdminHandler) AdminSecuritySecretRotate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) >= 2 && parts[len(parts)-1] == "rotate" {
			name = parts[len(parts)-2]
		}
	}
	if name == "" {
		name = strings.TrimSpace(r.FormValue("name"))
	}
	if !validRootSecretRotationName(name) {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	if h.renderer == nil || h.cfg == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	errorPage := func(status int, key string) {
		w.WriteHeader(status)
		if name == "installation_secret" {
			data := adminSecurityKeypairData{adminPageData: h.adminTemplateData(r, admin, i18n.T(lang, "admin.security_keypair.title"), "security/keypair"), Admin: admin}
			data.Error = i18n.T(lang, "admin.security_encryption."+key)
			h.renderer.Render(w, "template/admin/security/keypair.tmpl", data)
			return
		}
		data := adminEncryptionData{adminPageData: h.adminTemplateData(r, admin, i18n.T(lang, "admin.security_encryption.title"), "security/encryption"), Version: h.cfg.Server.Security.RuntimeEncryptionKeyVersion(), RotatedAt: h.cfg.Server.Security.EncryptionKeyRotatedAt, Error: i18n.T(lang, "admin.security_encryption."+key)}
		h.renderer.Render(w, "template/admin/security/encryption.tmpl", data)
	}
	if h.authService == nil || h.store == nil {
		errorPage(http.StatusServiceUnavailable, "unavailable")
		return
	}
	if strings.TrimSpace(r.FormValue("confirm")) != "ROTATE" {
		errorPage(http.StatusBadRequest, "confirmation_required")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if n := len([]rune(reason)); n < 10 || n > 500 {
		errorPage(http.StatusBadRequest, "reason_invalid")
		return
	}
	if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, r.FormValue("password")); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "root_secret_rotation_reauthentication_failed")
		errorPage(http.StatusUnauthorized, "reauthentication_failed")
		return
	}
	if !h.verifyAdminCurrentFactor(admin, r.FormValue("totp_code"), "") {
		errorPage(http.StatusUnauthorized, "reauthentication_failed")
		return
	}
	var clusterHealth func(context.Context) error
	if h.clusterService != nil {
		clusterHealth = h.clusterService.CheckSecretRotationHealth
	}
	encryptionKey, decodeErr := base64.StdEncoding.DecodeString(h.cfg.Server.Security.RuntimeEncryptionKey())
	if decodeErr != nil || len(encryptionKey) != 32 {
		errorPage(http.StatusServiceUnavailable, "unavailable")
		return
	}
	rotation, err := service.NewRootSecretRotationService(h.store, h.configDir, encryptionKey, clusterHealth)
	if err != nil {
		errorPage(http.StatusServiceUnavailable, "unavailable")
		return
	}
	if h.rootSecretRotationSetup != nil {
		h.rootSecretRotationSetup(rotation)
	}
	_, err = rotation.Rotate(r.Context(), service.RootSecretRotationRequest{Name: name, Actor: "admin:" + admin.Username, Reason: reason, SourceIP: realClientIP(r)})
	if err != nil {
		errorPage(http.StatusConflict, "rotation_failed")
		return
	}
	h.scheduleServerRestart()
	if name == "installation_secret" {
		http.Redirect(w, r, h.basePath()+"/security/keypair?installation_rotated=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/encryption?rotated=1", http.StatusSeeOther)
}

// AdminSecurityTokenRegenerate rotates the global operator token through the
// server-owned callback and returns the replacement once in a no-store page.
func (h *AdminHandler) AdminSecurityTokenRegenerate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.operatorTokenRegenerator == nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.unavailable"), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	credentials, err := parseOperatorTokenReauthentication(r, admin.TOTPEnabled)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.reauthentication_failed"), http.StatusUnauthorized)
		return
	}
	token, err := h.operatorTokenRegenerator(r.Context(), admin, r, credentials.CurrentPassword, credentials.ServerToken, credentials.TOTPCode, credentials.ChallengeID, credentials.Assertion)
	if err != nil || token == "" {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.reauthentication_failed"), http.StatusUnauthorized)
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	var content strings.Builder
	content.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.title")) + `</h1><p role="status">` + template.HTMLEscapeString(i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.shown_once")) + `</p><pre class="break-anywhere"><code>` + template.HTMLEscapeString(token) + `</code></pre>`)
	h.adminLayout(w, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.operator_token.title"), "/security", template.HTML(content.String()), "", "")
}
