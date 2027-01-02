package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

const maxPasskeyRegistrationBody = 1 << 20

// APIStartPasskeyRegistration starts a password-confirmed WebAuthn ceremony.
func (h *UserSecurityHandler) APIStartPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("passkey") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}
	var body struct {
		Password string `json:"current_password"`
	}
	if err := decodePasskeyRequest(w, r, &body, 16<<10); err != nil || strings.TrimSpace(body.Password) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.current_password_required"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.Password); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "user", user.ID, realClientIP(r), r.UserAgent(), "invalid_password_passkey_setup")
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	userID := strconv.FormatInt(user.ID, 10)
	if h.totpService != nil {
		if err := h.totpService.DiscardPendingTOTPFor("user", user.ID); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
			return
		}
	}
	if err := h.webauthnService.DiscardPendingEnrollment(userID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.pending_passkey_check_failed"))
		return
	}
	options, session, err := h.webauthnService.BeginRegistration(userID, user.Username, user.Username)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	challengeID, err := h.webauthnService.StoreSessionWithBindingHash(userID, session, fingerprint)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"options": options.Response, "challenge_id": challengeID})
}

// APICompletePasskeyRegistration consumes the one-use ceremony challenge,
// stores the credential pending acknowledgement, and returns recovery keys.
func (h *UserSecurityHandler) APICompletePasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("passkey") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}
	var body struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name"`
	}
	if err := decodePasskeyRequest(w, r, &body, maxPasskeyRegistrationBody); err != nil || strings.TrimSpace(body.ChallengeID) == "" || len(body.Credential) == 0 || string(body.Credential) == "null" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.invalid_request_body"))
		return
	}
	userID := strconv.FormatInt(user.ID, 10)
	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	session, sessionUserID, err := h.webauthnService.LoadSessionWithBindingHash(strings.TrimSpace(body.ChallengeID), fingerprint)
	if err != nil || session == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.registration_session_invalid"))
		return
	}
	if sessionUserID != userID {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "user_security.registration_session_invalid"))
		return
	}
	credentialRequest := r.Clone(r.Context())
	credentialRequest.Body = io.NopCloser(bytes.NewReader(body.Credential))
	credentialRequest.ContentLength = int64(len(body.Credential))
	credentialRequest.Header = r.Header.Clone()
	credentialRequest.Header.Set("Content-Type", "application/json")
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Passkey"
	}
	credentialID, err := h.webauthnService.FinishRegistrationPendingWithCredentialID(userID, name, session, credentialRequest)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	recoveryKeys, err := h.webauthnService.GenerateRecoveryKeys(userID)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.recovery_keys_prepare_failed"))
		return
	}
	acknowledgementID, err := h.webauthnService.CreatePendingAcknowledgement(userID, credentialID)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.recovery_keys_prepare_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"recovery_keys":      recoveryKeys,
		"acknowledgement_id": acknowledgementID,
	})
}

// APIAcknowledgeRecoveryKeys activates the pending TOTP or passkey bound to
// the one-time acknowledgement ID after the user confirms saving the keys.
func (h *UserSecurityHandler) APIAcknowledgeRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.webauthnService == nil && h.totpService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}
	var body struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if err := decodePasskeyRequest(w, r, &body, 16<<10); err != nil || strings.TrimSpace(body.AcknowledgementID) == "" || !body.Acknowledged {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "pages.confirm_keys_saved"))
		return
	}
	userID := strconv.FormatInt(user.ID, 10)
	acknowledgementID := strings.TrimSpace(body.AcknowledgementID)
	if h.webauthnService != nil {
		err := h.webauthnService.ActivatePendingCredential(userID, acknowledgementID)
		if err == nil {
			respondJSON(w, http.StatusOK, map[string]string{"status": "active"})
			return
		}
		if !errors.Is(err, service.ErrPasskeyAcknowledgementInvalid) && !errors.Is(err, service.ErrPasskeyAcknowledgementExpired) {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
			return
		}
	}
	if h.totpService != nil {
		err := h.totpService.ConfirmTOTPActivationByAcknowledgement("user", user.ID, acknowledgementID)
		if err == nil {
			h.notifyRequiredUserEvent(r, user.ID, "2fa_enabled")
			if h.emailService != nil {
				sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
					return h.emailService.SendTwoFactorEnabled(address, user.Username, "TOTP", realClientIP(r), requestTimestamp(r, time.Now()))
				})
			}
			respondJSON(w, http.StatusOK, map[string]string{"status": "active"})
			return
		}
		if !errors.Is(err, service.ErrTOTPActivationAcknowledgementInvalid) && !errors.Is(err, service.ErrTOTPActivationAcknowledgementExpired) {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_activation_failed"))
			return
		}
	}
	respondError(w, http.StatusConflict, i18n.Tr(r, "user_security.no_pending_totp"))
}

func decodePasskeyRequest(w http.ResponseWriter, r *http.Request, target any, maxBytes int64) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("webauthn: request contains trailing JSON")
	}
	return nil
}
