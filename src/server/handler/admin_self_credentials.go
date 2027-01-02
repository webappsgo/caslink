package handler

import (
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type adminCredentialChange struct {
	CurrentPassword string          `json:"current_password"`
	NewPassword     string          `json:"new_password"`
	ConfirmPassword json.RawMessage `json:"confirm_password"`
	ExistingToken   string          `json:"existing_token"`
	Code            string          `json:"code"`
	TOTPCode        string          `json:"totp_code"`
	RecoveryKey     string          `json:"recovery_key"`
	Name            string          `json:"name"`
}

func (h *AdminHandler) readAdminCredentialChange(w http.ResponseWriter, r *http.Request) (adminCredentialChange, error) {
	var in adminCredentialChange
	if h.isAdminAPIRequest(r) {
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in)
		return in, err
	}
	if err := r.ParseForm(); err != nil {
		return in, err
	}
	in.CurrentPassword = r.FormValue("current_password")
	in.NewPassword = r.FormValue("new_password")
	if _, present := r.Form["confirm_password"]; present {
		confirmation, err := json.Marshal(r.FormValue("confirm_password"))
		if err != nil {
			return in, err
		}
		in.ConfirmPassword = confirmation
	}
	in.ExistingToken = strings.TrimSpace(r.FormValue("existing_token"))
	in.Code = strings.TrimSpace(r.FormValue("code"))
	in.TOTPCode = strings.TrimSpace(r.FormValue("totp_code"))
	in.RecoveryKey = strings.TrimSpace(r.FormValue("recovery_key"))
	in.Name = strings.TrimSpace(r.FormValue("name"))
	return in, nil
}

func (h *AdminHandler) AdminSelfTokenExisting(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	in, err := h.readAdminCredentialChange(w, r)
	if err != nil || in.ExistingToken == "" {
		h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid credential change request")
		return
	}
	if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, in.CurrentPassword); err != nil || !h.verifyAdminCurrentFactor(admin, in.TOTPCode, "") {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_admin_token_adoption_factor")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password and enabled MFA are required")
		return
	}
	if err := h.tokenService.AdoptExistingAdminToken(r.Context(), admin.ID, in.ExistingToken); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_admin_token_adoption")
		h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "The token could not be adopted")
		return
	}
	h.recordAudit(r, &admin.ID, "admin.token_adopted", "admin:"+admin.Username, "admin_username="+admin.Username+";self_service=true")
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile?token_adopted=1", http.StatusSeeOther)
}

func (h *AdminHandler) verifyAdminCurrentFactor(admin *service.Admin, code, recoveryKey string) bool {
	if !admin.TOTPEnabled {
		return true
	}
	if h.totpService == nil {
		return false
	}
	if code != "" {
		secret, err := h.totpService.GetTOTPSecretFor("admin", admin.ID)
		if err == nil && h.totpService.VerifyTOTPCode(secret, code) {
			return true
		}
	}
	return recoveryKey != "" && h.totpService.UseRecoveryKeyFor("admin", admin.ID, recoveryKey) == nil
}

func (h *AdminHandler) renderAdminPasswordError(w http.ResponseWriter, r *http.Request, admin *service.Admin, status int, message string) {
	if h.isAdminAPIRequest(r) || h.renderer == nil {
		h.respondAdminSelfError(w, r, status, message)
		return
	}
	w.WriteHeader(status)
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.profile.title"), "profile")
	data.Flash = message
	tokens, _ := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)
	notificationEmail, _ := h.adminNotificationEmail(r.Context(), admin.ID)
	h.renderer.Render(w, "template/admin/profile.tmpl", struct {
		adminPageData
		Admin             *service.Admin
		Tokens            []adminTokenView
		NewToken          string
		NotificationEmail string
	}{data, admin, maskedAdminTokens(tokens), "", notificationEmail})
}

// AdminSelfPassword changes only the authenticated administrator's password.
func (h *AdminHandler) AdminSelfPassword(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	in, err := h.readAdminCredentialChange(w, r)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid credential change request")
		return
	}
	if (!h.isAdminAPIRequest(r) && in.ConfirmPassword == nil) || (in.ConfirmPassword != nil && !passwordConfirmationMatches(in.ConfirmPassword, in.NewPassword)) {
		h.renderAdminPasswordError(w, r, admin, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, in.CurrentPassword); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_password_change_factor")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password is incorrect")
		return
	}
	if !h.verifyAdminCurrentFactor(admin, in.Code, in.RecoveryKey) {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_password_change_mfa")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current TOTP code or recovery key is required")
		return
	}
	if message := (&SetupHandler{cfg: h.cfg}).validatePassword(in.NewPassword, i18n.LangFromContext(r.Context())); message != "" {
		h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, message)
		return
	}
	if err := h.authService.ChangeAdminPassword(r.Context(), admin.ID, in.NewPassword); err != nil {
		if errors.Is(err, service.ErrPasswordRecentlyUsed) {
			h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, i18n.Tr(r, "user_security.password_recently_used"))
			return
		}
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to change password")
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	h.recordAudit(r, &admin.ID, "admin.password_changed", "admin:"+admin.Username, "admin_username="+admin.Username+";self_service=true")
	currentSession := ""
	if cookie, err := r.Cookie(h.authService.SessionCookieName("admin")); err == nil {
		currentSession = cookie.Value
	}
	if err := h.authService.RevokeAllUserSessions(r.Context(), admin.ID, "admin", currentSession); err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Password changed, but other sessions could not be revoked")
		return
	}
	if h.emailService != nil && admin.Email != "" {
		if err := h.emailService.SendPasswordChanged(admin.Email, admin.Username, realClientIP(r), "self_service", requestTimestamp(r, time.Now())); err != nil {
			log.Printf("admin password change notice failed for admin_id=%d", admin.ID)
		}
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, map[string]bool{"changed": true})
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile?password_changed=1", http.StatusSeeOther)
}

type adminTokenView struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Masked     string `json:"masked"`
	Scope      string `json:"scope"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
}

func maskedAdminTokens(records []*service.TokenRecord) []adminTokenView {
	result := make([]adminTokenView, 0, len(records))
	for _, token := range records {
		view := adminTokenView{ID: token.ID, Name: token.Name, Prefix: token.TokenPrefix, Masked: token.Masked(), Scope: token.Scope, CreatedAt: token.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")}
		if token.LastUsedAt != nil {
			view.LastUsedAt = token.LastUsedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		result = append(result, view)
	}
	return result
}

// AdminSelfToken lists masked tokens and rotates the signed-in admin's API token.
func (h *AdminHandler) AdminSelfToken(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		records, err := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)
		if err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load API tokens")
			return
		}
		views := maskedAdminTokens(records)
		if h.isAdminAPIRequest(r) {
			respondJSON(w, http.StatusOK, map[string]any{"tokens": views})
			return
		}
		data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.profile.title"), "")
		if r.URL.Query().Get("token_adopted") == "1" {
			data.Flash = i18n.Tr(r, "admin.profile.existing_token_adopted")
		}
		notificationEmail, err := h.adminNotificationEmail(r.Context(), admin.ID)
		if err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load email settings")
			return
		}
		h.renderer.Render(w, "template/admin/profile.tmpl", struct {
			adminPageData
			Admin             *service.Admin
			Tokens            []adminTokenView
			NewToken          string
			NotificationEmail string
		}{data, admin, views, "", notificationEmail})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	in, err := h.readAdminCredentialChange(w, r)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid credential change request")
		return
	}
	if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, in.CurrentPassword); err != nil || !h.verifyAdminCurrentFactor(admin, in.Code, in.RecoveryKey) {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_admin_token_rotation_factor")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password and enabled MFA are required")
		return
	}
	oldTokens, err := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load API tokens")
		return
	}
	name := in.Name
	if name == "" {
		name = "admin-profile"
	}
	plaintext, err := h.tokenService.CreateAPIToken(r.Context(), admin.ID, "admin", name, []string{"global"}, nil)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to rotate API token")
		return
	}
	newRecord, err := h.tokenService.ValidateToken(r.Context(), plaintext)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to verify new API token")
		return
	}
	h.recordAudit(r, &admin.ID, "admin.token_regenerated", "admin:"+admin.Username, "admin_username="+admin.Username+";self_service=true")
	for _, token := range oldTokens {
		if token.ID == newRecord.ID {
			continue
		}
		if err := h.tokenService.RevokeToken(r.Context(), token.ID, "admin", admin.ID); err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "New token created, but old tokens could not all be revoked")
			return
		}
	}
	warning := i18n.T(i18n.LangFromContext(r.Context()), "pages.save_token_warning")
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusCreated, map[string]string{"token": plaintext, "warning": warning})
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.profile.title"), "")
	data.Flash = warning
	masked, _ := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)
	notificationEmail, emailErr := h.adminNotificationEmail(r.Context(), admin.ID)
	if emailErr != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load email settings")
		return
	}
	h.renderer.Render(w, "template/admin/profile.tmpl", struct {
		adminPageData
		Admin             *service.Admin
		Tokens            []adminTokenView
		NewToken          string
		NotificationEmail string
	}{data, admin, maskedAdminTokens(masked), plaintext, notificationEmail})
}

// AdminSelfRecoveryKeys replaces the signed-in administrator's TOTP recovery
// keys after verifying the password and a current second factor.
func (h *AdminHandler) AdminSelfRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.totpService == nil || !admin.TOTPEnabled {
		h.respondAdminSelfError(w, r, http.StatusConflict, "TOTP must be enabled to regenerate recovery keys")
		return
	}
	in, err := h.readAdminCredentialChange(w, r)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid recovery key request")
		return
	}
	if h.authService.VerifyAdminPassword(r.Context(), admin.ID, in.CurrentPassword) != nil || !h.verifyAdminCurrentFactor(admin, in.TOTPCode, in.RecoveryKey) {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_totp_recovery_key_rotation_factor")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password and TOTP code or recovery key are required")
		return
	}
	keys, err := h.totpService.RegenerateRecoveryKeysFor("admin", admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to regenerate recovery keys")
		return
	}
	h.recordAudit(r, &admin.ID, "admin.totp_recovery_keys_regenerated", "admin:"+admin.Username, "self_service=true")
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"recovery_keys": keys, "shown_once": true})
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "")
	var credentials []service.PasskeyCredential
	if h.webauthnService != nil {
		credentials, _ = h.webauthnService.GetCredentials(adminPasskeyUserID(admin.ID))
	}
	h.renderer.Render(w, "template/admin/security.tmpl", struct {
		adminPageData
		Admin        *service.Admin
		Credentials  []service.PasskeyCredential
		TOTPSecret   string
		TOTPQR       template.URL
		RecoveryKeys []string
	}{data, admin, credentials, "", "", keys})
}
