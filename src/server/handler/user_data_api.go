package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *UserHandler) APIReauthenticate(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var body struct {
		Password     string `json:"password"`
		SecondFactor *struct {
			Type        string          `json:"type"`
			Proof       json.RawMessage `json:"proof"`
			ChallengeID string          `json:"challenge_id"`
		} `json:"second_factor"`
	}
	if !decodeUserConsentJSON(w, r, &body) || body.Password == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if h.authService == nil || h.userDataService == nil || h.authService.VerifyPassword(user.ID, body.Password) != nil {
		writeReauthenticationError(w, r)
		return
	}
	fingerprint, ok := r.Context().Value(CredentialFingerprintContextKey).(string)
	if !ok || fingerprint == "" {
		writeReauthenticationError(w, r)
		return
	}
	if body.SecondFactor != nil && ((body.SecondFactor.Type == "passkey" && body.SecondFactor.ChallengeID == "") || (body.SecondFactor.Type != "passkey" && body.SecondFactor.ChallengeID != "")) {
		writeReauthenticationError(w, r)
		return
	}
	if !h.verifyUserSecondFactorAPI(r, user, body.SecondFactor, fingerprint) {
		writeReauthenticationError(w, r)
		return
	}
	expires, err := h.userDataService.IssueReauthenticationProof(r.Context(), user.ID, fingerprint)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"verified": true, "expires_at": expires.UTC().Format("2006-01-02T15:04:05Z07:00")})
}

func (h *UserHandler) verifyUserSecondFactor(r *http.Request, user *service.User, factor *struct {
	Type  string `json:"type"`
	Proof string `json:"proof"`
}) bool {
	requiresMFA := user.TOTPEnabled
	userID := strconv.FormatInt(user.ID, 10)
	if h.webauthnService != nil {
		hasPasskeys, err := h.webauthnService.HasCredentials(userID)
		if err != nil {
			return false
		}
		requiresMFA = requiresMFA || hasPasskeys
		keyCount, err := h.webauthnService.GetRecoveryKeyCount(userID)
		if err != nil {
			return false
		}
		requiresMFA = requiresMFA || keyCount > 0
	}
	if factor == nil {
		return !requiresMFA
	}
	if factor.Proof == "" {
		return false
	}
	switch factor.Type {
	case "totp":
		if h.totpService == nil {
			return false
		}
		secret, err := h.totpService.GetTOTPSecretFor("user", user.ID)
		return err == nil && h.totpService.VerifyTOTPCode(secret, factor.Proof)
	case "recovery_key":
		if h.webauthnService == nil {
			return false
		}
		valid, err := h.webauthnService.ValidateRecoveryKey(userID, factor.Proof)
		return err == nil && valid
	case "passkey":
		return false
	default:
		return false
	}
}

func (h *UserHandler) verifyUserSecondFactorAPI(r *http.Request, user *service.User, factor *struct {
	Type        string          `json:"type"`
	Proof       json.RawMessage `json:"proof"`
	ChallengeID string          `json:"challenge_id"`
}, fingerprint string) bool {
	if factor == nil {
		return h.verifyUserSecondFactor(r, user, nil)
	}
	if factor.Type == "passkey" {
		return len(factor.Proof) > 0 && string(factor.Proof) != "null" && h.webauthnService != nil &&
			h.webauthnService.VerifyReauthentication(strconv.FormatInt(user.ID, 10), factor.ChallengeID, fingerprint, factor.Proof, r) == nil
	}
	var proof string
	if json.Unmarshal(factor.Proof, &proof) != nil {
		return false
	}
	return h.verifyUserSecondFactor(r, user, &struct {
		Type  string `json:"type"`
		Proof string `json:"proof"`
	}{Type: factor.Type, Proof: proof})
}

// APIReauthenticationPasskeyChallenge issues a short-lived assertion challenge
// bound to the currently authenticated API credential.
func (h *UserHandler) APIReauthenticationPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	fingerprint, fingerprintOK := r.Context().Value(CredentialFingerprintContextKey).(string)
	if !ok || !fingerprintOK || fingerprint == "" || h.webauthnService == nil {
		writeReauthenticationError(w, r)
		return
	}
	challengeID, options, err := h.webauthnService.BeginReauthentication(strconv.FormatInt(user.ID, 10), user.Username, fingerprint)
	if err != nil {
		writeReauthenticationError(w, r)
		return
	}
	if h.auditService != nil {
		_ = h.auditService.RecordEvent(r.Context(), &user.ID, "user", "auth.reauthentication_challenge", "account", "method=passkey", realClientIP(r), r.UserAgent())
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": options.Response})
}

func writeReauthenticationError(w http.ResponseWriter, r *http.Request) {
	_ = writeIndentedJSON(w, http.StatusUnauthorized, APIResponse{
		OK: false, Error: "REAUTHENTICATION_REQUIRED", Message: i18n.Tr(r, "errors.2fa_required"),
	})
}

func (h *UserHandler) APIRequestDataExport(w http.ResponseWriter, r *http.Request) {
	h.createUserDataRequest(w, r, "export")
}

func (h *UserHandler) APIRequestDataDeletion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeUserConsentJSON(w, r, &body) || !body.Confirm {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	h.createUserDataRequest(w, r, "deletion")
}

func (h *UserHandler) createUserDataRequest(w http.ResponseWriter, r *http.Request, kind string) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.userDataService == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if kind == "deletion" {
		ownsOrganizations, err := h.userDataService.UserOwnsOrganizations(r.Context(), user.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if ownsOrganizations {
			respondErrorCode(w, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "Transfer organization ownership before requesting account deletion")
			return
		}
	}
	fingerprint, ok := r.Context().Value(CredentialFingerprintContextKey).(string)
	if !ok || h.userDataService == nil {
		writeReauthenticationError(w, r)
		return
	}
	if err := h.userDataService.ConsumeReauthenticationProof(r.Context(), user.ID, fingerprint); err != nil {
		writeReauthenticationError(w, r)
		return
	}
	var request service.UserDataRequest
	var reused bool
	var capability string
	var err error
	if kind == "deletion" {
		request, reused, capability, err = h.userDataService.CreateDeletionRequest(r.Context(), user.ID)
	} else {
		request, reused, err = h.userDataService.CreateRequest(r.Context(), user.ID, kind)
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if kind == "deletion" {
		if err := h.endDeletionRequestSession(w, r, user.ID); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		setClearSiteDataHeader(w, clearSiteDataAccountDeletion)
	}
	statusURL := strings.TrimSuffix(h.cfg.Server.APIBasePath(), "/") + "/users/data/requests/" + request.ID
	response := map[string]any{"request_id": request.ID, "status_url": statusURL, "status": request.Status, "reused": reused}
	if capability != "" {
		response["status_capability"] = capability
	}
	respondJSON(w, http.StatusAccepted, response)
}

func (h *UserHandler) endDeletionRequestSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	if h == nil || h.authService == nil || h.cfg == nil {
		return errors.New("user session service unavailable")
	}
	cookieName := h.cfg.Server.Session.User.CookieName
	if cookieName == "" {
		cookieName = "user_session"
	}
	cookie, err := r.Cookie(cookieName)
	if errors.Is(err, http.ErrNoCookie) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read user session cookie for deletion: %w", err)
	}
	if cookie.Value == "" {
		return nil
	}
	sessionUser, sessionErr := h.authService.ValidateUserSession(r.Context(), cookie.Value)
	if sessionErr == nil {
		if sessionUser.ID != userID {
			return nil
		}
		if err := h.authService.RevokeSession(r.Context(), cookie.Value); err != nil {
			return fmt.Errorf("revoke user session after deletion request: %w", err)
		}
	} else if !errors.Is(sessionErr, service.ErrInvalidWebSession) {
		return fmt.Errorf("validate user session after deletion request: %w", sessionErr)
	}
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: httpOnly, Secure: secure, SameSite: sameSite,
	})
	return nil
}

func (h *UserHandler) APIGetUserDataRequest(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.userDataService == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	request, err := h.userDataService.GetRequest(r.Context(), user.ID, chi.URLParam(r, "request_id"))
	if errors.Is(err, service.ErrUserDataRequestNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, request)
}

func (h *UserHandler) APIDownloadUserDataExport(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.userDataService == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	requestID := chi.URLParam(r, "export_id")
	payload, err := h.userDataService.DownloadExport(r.Context(), user.ID, requestID)
	if errors.Is(err, service.ErrUserDataExportUnavailable) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+requestID+`.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (h *UserHandler) APICancelUserDataDeletion(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	fingerprint, ok := r.Context().Value(CredentialFingerprintContextKey).(string)
	if !ok || h.userDataService == nil || h.userDataService.ConsumeReauthenticationProof(r.Context(), user.ID, fingerprint) != nil {
		writeReauthenticationError(w, r)
		return
	}
	err := h.userDataService.CancelDeletion(r.Context(), user.ID, chi.URLParam(r, "request_id"))
	if errors.Is(err, service.ErrUserDataRequestNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
