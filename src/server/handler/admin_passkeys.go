package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func adminPasskeyUserID(adminID int64) string { return "admin:" + strconv.FormatInt(adminID, 10) }

func (h *AdminHandler) adminMFAMethods() []string {
	if h.cfg == nil || len(h.cfg.Server.Security.MFA.Methods) == 0 {
		return []string{"totp", "passkey"}
	}
	return h.cfg.Server.Security.MFA.Methods
}

func (h *AdminHandler) adminMFAMethodAllowed(method string) bool {
	return containsString(h.adminMFAMethods(), method)
}

func (h *AdminHandler) refuseAdminMFAMethod(w http.ResponseWriter, r *http.Request) {
	message := i18n.Tr(r, "admin.security.mfa_method_not_allowed")
	if h.isAdminAPIRequest(r) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "MFA_METHOD_NOT_ALLOWED", message)
		return
	}
	h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, message)
}

func (h *AdminHandler) refuseLastAdminFactorRemoval(w http.ResponseWriter, r *http.Request) {
	message := i18n.Tr(r, "admin.security.mfa_last_factor_required")
	if h.isAdminAPIRequest(r) {
		jsonAdminErr(w, http.StatusConflict, "MFA_REQUIRED", message)
		return
	}
	h.respondAdminSelfError(w, r, http.StatusConflict, message)
}

func (h *AdminHandler) AdminPasskeySetup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	if !h.adminMFAMethodAllowed("passkey") {
		h.refuseAdminMFAMethod(w, r)
		return
	}
	var currentPassword string
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var body struct {
			CurrentPassword string `json:"current_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		currentPassword = body.CurrentPassword
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		currentPassword = r.FormValue("current_password")
	}
	if currentPassword == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, currentPassword); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_password_passkey_setup")
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	userID := adminPasskeyUserID(admin.ID)
	if h.totpService != nil {
		if err := h.totpService.DiscardPendingTOTPFor("admin", admin.ID); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
	}
	if err := h.webauthnService.DiscardPendingEnrollment(userID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	options, sessionData, err := h.webauthnService.BeginRegistration(userID, admin.Username, admin.Username)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionID, err := h.webauthnService.StoreSessionWithBindingHash(userID, sessionData, fingerprint)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if api {
		respondJSON(w, http.StatusOK, map[string]any{"options": options.Response, "challenge_id": sessionID})
		return
	}
	configuredBase := ""
	if h.cfg != nil {
		configuredBase = h.cfg.Server.BaseURL
	}
	path := config.PathWithBaseURL(r, configuredBase, h.basePath()+"/"+admin.Username+"/profile/security/passkey")
	http.SetCookie(w, &http.Cookie{Name: "admin_wa_register", Value: sessionID, Path: path, MaxAge: service.WebAuthnSessionCookieAge, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
	respondJSON(w, http.StatusOK, map[string]any{"options": options.Response, "challenge_id": sessionID})
}

func (h *AdminHandler) AdminPasskeyRegister(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	if !h.adminMFAMethodAllowed("passkey") {
		h.refuseAdminMFAMethod(w, r)
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	var challengeID, name string
	var credentialJSON []byte
	if api {
		var body struct {
			ChallengeID string          `json:"challenge_id"`
			Credential  json.RawMessage `json:"credential"`
			Name        string          `json:"name"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF || !json.Valid(body.Credential) {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		challengeID, name, credentialJSON = strings.TrimSpace(body.ChallengeID), body.Name, body.Credential
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		challengeID = strings.TrimSpace(r.FormValue("challenge_id"))
		name = r.FormValue("name")
		credentialJSON = []byte(r.FormValue("credential"))
		cookie, err := r.Cookie("admin_wa_register")
		if err != nil || challengeID == "" || cookie.Value != challengeID {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
		if !json.Valid(credentialJSON) {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionData, storedUserID, err := h.webauthnService.LoadSessionWithBindingHash(challengeID, fingerprint)
	userID := adminPasskeyUserID(admin.ID)
	if err != nil || sessionData == nil || storedUserID != userID {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(credentialJSON))
	r.Header.Set("Content-Type", "application/json")
	pendingCredentialID, err := h.webauthnService.FinishRegistrationPendingWithCredentialID(userID, name, sessionData, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "pages.passkey_register_failed"))
		return
	}
	keys, err := h.webauthnService.GenerateRecoveryKeys(userID)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	acknowledgementID, err := h.webauthnService.CreatePendingAcknowledgement(userID, pendingCredentialID)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	data := map[string]any{"registered": false, "recovery_keys": keys, "recovery_keys_saved_required": true, "acknowledgement_id": acknowledgementID}
	if api {
		respondJSON(w, http.StatusOK, data)
		return
	}
	configuredBase := ""
	if h.cfg != nil {
		configuredBase = h.cfg.Server.BaseURL
	}
	path := config.PathWithBaseURL(r, configuredBase, h.basePath()+"/"+admin.Username+"/profile/security/passkey")
	http.SetCookie(w, &http.Cookie{Name: "admin_wa_register", Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
	respondJSON(w, http.StatusOK, data)
}

// AdminAcknowledgeRecoveryKeys activates only the pending MFA credential bound
// to the administrator's one-time recovery-key acknowledgement ID.
func (h *AdminHandler) AdminAcknowledgeRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var acknowledgementID string
	var acknowledged bool
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var body struct {
			AcknowledgementID string `json:"acknowledgement_id"`
			Acknowledged      bool   `json:"acknowledged"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		acknowledgementID, acknowledged = strings.TrimSpace(body.AcknowledgementID), body.Acknowledged
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		acknowledgementID = strings.TrimSpace(r.FormValue("acknowledgement_id"))
		acknowledged = r.FormValue("acknowledged") == "true"
	}
	if acknowledgementID == "" || !acknowledged {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	userID := adminPasskeyUserID(admin.ID)
	activated := false
	mfaMethod := "totp"
	if h.totpService != nil && h.totpService.ConfirmTOTPActivationByAcknowledgement("admin", admin.ID, acknowledgementID) == nil {
		admin.TOTPEnabled = true
		activated = true
	} else if h.webauthnService != nil && h.webauthnService.ActivatePendingCredential(userID, acknowledgementID) == nil {
		activated = true
		mfaMethod = "webauthn"
	}
	if !activated {
		respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
		return
	}
	h.recordAudit(r, &admin.ID, "admin.mfa.recovery_keys_confirmed", "admin:"+admin.Username, "")
	h.recordAudit(r, &admin.ID, "admin.mfa_enabled", "admin:"+admin.Username, "admin_username="+admin.Username+";method="+mfaMethod)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]bool{"mfa_enabled": true, "recovery_keys_confirmed": true})
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile/security?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminPasskeyRemove(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	credentialID := strings.TrimSpace(chi.URLParam(r, "passkey_id"))
	if credentialID == "" {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		credentialID = strings.TrimSpace(r.FormValue("credential_id"))
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		currentPassword := r.FormValue("current_password")
		if currentPassword == "" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, currentPassword); err != nil {
			_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_password_passkey_delete")
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
	}
	if credentialID == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	requireMFA := h.cfg != nil && h.cfg.Server.Security.MFA.Enabled
	if err := h.webauthnService.DeleteCredentialWithMFA(adminPasskeyUserID(admin.ID), credentialID, requireMFA, h.adminMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
		h.refuseLastAdminFactorRemoval(w, r)
		return
	} else if errors.Is(err, service.ErrPasskeyNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	} else if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	h.recordAudit(r, &admin.ID, "admin.mfa_disabled", "admin:"+admin.Username, "admin_username="+admin.Username+";method=webauthn")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"removed": true})
		return
	}
	configuredBase := ""
	if h.cfg != nil {
		configuredBase = h.cfg.Server.BaseURL
	}
	destination := config.PathWithBaseURL(r, configuredBase, h.basePath()+"/"+admin.Username+"/profile/security?saved=1")
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func (h *AdminHandler) AdminPasskeyRename(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if (api && r.Method != http.MethodPatch) || (!api && r.Method != http.MethodPost) {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var name string
	if api {
		var body struct {
			Name string `json:"name"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		name = body.Name
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		name = r.FormValue("name")
	}
	credentialID := strings.TrimSpace(chi.URLParam(r, "passkey_id"))
	name = strings.TrimSpace(name)
	if credentialID == "" || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	credentials, err := h.webauthnService.GetCredentials(adminPasskeyUserID(admin.ID))
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	var oldName string
	for _, credential := range credentials {
		if credential.ID == credentialID {
			oldName = credential.Name
			break
		}
	}
	if oldName == "" {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := h.webauthnService.RenameCredential(adminPasskeyUserID(admin.ID), credentialID, name); errors.Is(err, service.ErrPasskeyNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, &admin.ID, "admin.passkey_renamed", "admin:"+admin.Username, "passkey_id="+credentialID+";old_name="+oldName+";new_name="+name)
	if !api {
		http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile/security?saved=1", http.StatusSeeOther)
		return
	}
	var renamed service.PasskeyCredential
	for _, credential := range credentials {
		if credential.ID == credentialID {
			renamed = credential
			renamed.Name = name
			break
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"id": credentialID, "name": name, "created_at": renamed.CreatedAt, "last_used_at": renamed.LastUsed})
}
