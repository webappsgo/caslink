package handler

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// TwoFactorHandler handles 2FA verification during login per PART 23
type TwoFactorHandler struct {
	authService     *service.AuthService
	totpService     *service.TOTPService
	tokenService    *service.TokenService
	config          *config.ServerConfig
	webauthnService *service.WebAuthnService
	renderer        *tmpl.Renderer
	notifications   *service.NotificationService
	emailService    *service.EmailService
	loginLocation   func(string) string
	adminHandler    *AdminHandler
}

func (h *TwoFactorHandler) SetAdminHandler(adminHandler *AdminHandler) {
	h.adminHandler = adminHandler
}

func (h *TwoFactorHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notifications = notifications
}

func (h *TwoFactorHandler) SetEmailService(email *service.EmailService) {
	h.emailService = email
}

func (h *TwoFactorHandler) SetLoginLocationLookup(lookup func(string) string) {
	h.loginLocation = lookup
}

// NewTwoFactorHandler creates a new 2FA handler
func NewTwoFactorHandler(authService *service.AuthService, totpService *service.TOTPService, extras ...any) *TwoFactorHandler {
	h := &TwoFactorHandler{
		authService: authService,
		totpService: totpService,
	}
	for _, extra := range extras {
		switch value := extra.(type) {
		case *service.TokenService:
			h.tokenService = value
		case *config.ServerConfig:
			h.config = value
		case *service.WebAuthnService:
			h.webauthnService = value
		case *tmpl.Renderer:
			h.renderer = value
		}
	}
	return h
}

// VerifyPage renders the 2FA verification page per PART 23 line 20217-20229
func (h *TwoFactorHandler) VerifyPage(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("partial_session")
	if err != nil || cookie.Value == "" {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if _, _, _, err := h.authService.LookupPartialSession(r.Context(), cookie.Value); err != nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := struct {
		tmpl.Data
		PasskeysEnabled bool
		PartialToken    string
	}{
		Data:            newPageData(h.config, r, "Two-Factor Authentication", nil),
		PasskeysEnabled: h.webauthnService != nil,
		PartialToken:    cookie.Value,
	}
	h.renderer.Render(w, "template/auth/two_factor.tmpl", data)
}

// Verify handles 2FA code verification per PART 23 line 20217-20229
func (h *TwoFactorHandler) Verify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()

	var code, partialToken string
	isAPI := strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json")
	if isAPI {
		var request struct {
			Code         string `json:"code"`
			PartialToken string `json:"partial_token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		code, partialToken = request.Code, request.PartialToken
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		code = r.FormValue("code")
		partialToken = r.FormValue("partial_token")
	}
	code = strings.TrimSpace(code)
	if code == "" || len(code) != 6 {
		if isAPI {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		}
		return
	}
	if partialToken == "" {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	accountType, accountID, _, err := h.authService.LookupPartialSession(ctx, partialToken)
	if err != nil {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	sessionAuthMethod, err := h.authService.PartialSessionAuthMethod(ctx, partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.rejectLockedAccount(w, r, accountType, accountID, isAPI) {
		return
	}
	secret, err := h.totpService.GetTOTPSecretFor(accountType, accountID)
	if err != nil {
		h.failFactor(w, r, accountType, accountID, isAPI, "invalid_2fa_code")
		return
	}
	if !h.totpService.VerifyTOTPCode(secret, code) {
		h.failFactor(w, r, accountType, accountID, isAPI, "invalid_2fa_code")
		return
	}
	oidcProvider, oidcSID, oidcSub, err := h.authService.OIDCPartialSessionIdentity(ctx, partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if _, _, err := h.authService.ConsumePartialSession(ctx, partialToken); err != nil {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	h.completeLogin(w, r, accountType, accountID, isAPI, -1, "totp", sessionAuthMethod, oidcProvider, oidcSID, oidcSub, false)
}

// PasskeyChallenge starts a WebAuthn assertion for primary login or binds it
// to the account recorded in the short-lived partial session.
func (h *TwoFactorHandler) PasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	var request struct {
		PartialToken string `json:"partial_token"`
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	apiBase := ""
	if h.config != nil {
		apiBase = strings.TrimRight(h.config.Server.APIBasePath(), "/") + "/"
	}
	apiFlow := strings.HasPrefix(r.URL.Path, apiBase) && apiBase != ""
	partialToken := request.PartialToken
	if !apiFlow {
		if cookie, err := r.Cookie("partial_session"); err == nil {
			partialToken = cookie.Value
		}
	}
	if partialToken == "" {
		blocked, err := h.authService.IPBlocked(r.Context(), realClientIP(r))
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if blocked {
			respondError(w, http.StatusTooManyRequests, i18n.T(i18n.LangFromContext(r.Context()), "pages.passkey_sign_in_failed"))
			return
		}
		options, sessionData, err := h.webauthnService.BeginDiscoverableLogin()
		if err != nil {
			respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
			return
		}
		challengeID, err := h.webauthnService.StoreDiscoverableLoginSession(sessionData)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if apiFlow {
			respondJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_id": challengeID})
			return
		}
		configuredBase := ""
		if h.config != nil {
			configuredBase = h.config.Server.BaseURL
		}
		challengePath := config.PathWithBaseURL(r, configuredBase, "/server/auth/passkey")
		http.SetCookie(w, &http.Cookie{Name: "wa_partial_login", Value: challengeID, Path: challengePath, MaxAge: service.WebAuthnSessionCookieAge, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
		respondJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_id": challengeID})
		return
	}
	accountType, accountID, _, err := h.authService.LookupPartialSession(r.Context(), partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.rejectLockedAccount(w, r, accountType, accountID, true) {
		return
	}
	accountKey, username, err := h.passkeyAccount(r, accountType, accountID)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	options, sessionData, err := h.webauthnService.BeginLogin(accountKey, username)
	if err != nil {
		h.failFactor(w, r, accountType, accountID, true, "invalid_passkey_assertion")
		return
	}
	challengeID, err := h.webauthnService.StoreSession(accountKey, sessionData, partialToken)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if apiFlow {
		respondJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_id": challengeID, "partial_token": partialToken})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: "/", MaxAge: 300, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
	configuredBase := ""
	if h.config != nil {
		configuredBase = h.config.Server.BaseURL
	}
	challengePath := config.PathWithBaseURL(r, configuredBase, "/server/auth/passkey")
	http.SetCookie(w, &http.Cookie{Name: "wa_partial_login", Value: challengeID, Path: challengePath, MaxAge: service.WebAuthnSessionCookieAge, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
	respondJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_id": challengeID})
}

// PasskeyVerify validates the assertion, consumes both one-use flow values,
// and promotes the account to its normal browser session or API bearer token.
func (h *TwoFactorHandler) PasskeyVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	challengeID := strings.TrimSpace(r.Header.Get("X-Passkey-Challenge"))
	var wrapped struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	assertion := payload
	if json.Unmarshal(payload, &wrapped) == nil && len(wrapped.Credential) > 0 {
		assertion = wrapped.Credential
		if challengeID == "" {
			challengeID = strings.TrimSpace(wrapped.ChallengeID)
		}
	}
	apiBase := ""
	if h.config != nil {
		apiBase = strings.TrimRight(h.config.Server.APIBasePath(), "/") + "/"
	}
	isAPI := (apiBase != "" && strings.HasPrefix(r.URL.Path, apiBase)) ||
		(r.Header.Get("X-Partial-Token") != "" && r.Header.Get("X-Passkey-Challenge") != "")
	partialToken := strings.TrimSpace(r.Header.Get("X-Partial-Token"))
	if partialToken == "" && !isAPI {
		if cookie, err := r.Cookie("partial_session"); err == nil {
			partialToken = cookie.Value
		}
	}
	if challengeID == "" && !isAPI {
		if cookie, err := r.Cookie("wa_partial_login"); err == nil {
			challengeID = cookie.Value
		}
	}
	if challengeID == "" || len(assertion) == 0 {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(assertion)))
	r.Method = http.MethodPost
	r.Header.Set("Content-Type", "application/json")
	if partialToken == "" {
		sessionData, loadErr := h.webauthnService.LoadDiscoverableLoginSession(challengeID)
		if loadErr != nil || sessionData == nil {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
		accountType, accountID, verifyErr := h.webauthnService.FinishDiscoverableLogin(sessionData, r)
		if verifyErr != nil {
			if accountID > 0 {
				h.failFactor(w, r, accountType, accountID, true, "invalid_passkey_assertion")
				return
			}
			respondError(w, http.StatusUnauthorized, i18n.T(i18n.LangFromContext(r.Context()), "pages.passkey_sign_in_failed"))
			return
		}
		if h.rejectLockedAccount(w, r, accountType, accountID, true) {
			return
		}
		if !isAPI {
			configuredBase := ""
			if h.config != nil {
				configuredBase = h.config.Server.BaseURL
			}
			challengePath := config.PathWithBaseURL(r, configuredBase, "/server/auth/passkey")
			http.SetCookie(w, &http.Cookie{Name: "wa_partial_login", Value: "", Path: challengePath, MaxAge: -1, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
		}
		h.completeLogin(w, r, accountType, accountID, isAPI, -1, "passkey", "passkey", "", "", "", true)
		return
	}
	accountType, accountID, _, err := h.authService.LookupPartialSession(r.Context(), partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionAuthMethod, err := h.authService.PartialSessionAuthMethod(r.Context(), partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.rejectLockedAccount(w, r, accountType, accountID, true) {
		return
	}
	accountKey, _, err := h.passkeyAccount(r, accountType, accountID)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionData, storedAccount, err := h.webauthnService.LoadSession(challengeID, partialToken)
	if err != nil || sessionData == nil || storedAccount != accountKey {
		h.failFactor(w, r, accountType, accountID, true, "invalid_passkey_assertion")
		return
	}
	if err := h.webauthnService.FinishLogin(accountKey, sessionData, r); err != nil {
		h.failFactor(w, r, accountType, accountID, true, "invalid_passkey_assertion")
		return
	}
	oidcProvider, oidcSID, oidcSub, err := h.authService.OIDCPartialSessionIdentity(r.Context(), partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if _, _, err := h.authService.ConsumePartialSession(r.Context(), partialToken); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if !isAPI {
		configuredBase := ""
		if h.config != nil {
			configuredBase = h.config.Server.BaseURL
		}
		challengePath := config.PathWithBaseURL(r, configuredBase, "/server/auth/passkey")
		http.SetCookie(w, &http.Cookie{Name: "wa_partial_login", Value: "", Path: challengePath, MaxAge: -1, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode})
	}
	h.completeLogin(w, r, accountType, accountID, isAPI, -1, "passkey", sessionAuthMethod, oidcProvider, oidcSID, oidcSub, false)
}

func (h *TwoFactorHandler) rejectLockedAccount(w http.ResponseWriter, r *http.Request, userType string, userID int64, isAPI bool) bool {
	status, err := h.authService.AuthenticationLockoutForIP(r.Context(), userType, userID, realClientIP(r))
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return true
	}
	if status.Locked {
		writeLockoutError(w, status, isAPI)
		return true
	}
	return false
}

func (h *TwoFactorHandler) failFactor(w http.ResponseWriter, r *http.Request, userType string, userID int64, isAPI bool, reason string) {
	var status service.AccountLockoutStatus
	var err error
	if userType == "user" {
		status, err = h.authService.RecordUserLoginFailure(r.Context(), userID, realClientIP(r), r.UserAgent(), reason)
	} else {
		status, err = h.authService.RecordAuthenticationFailure(r.Context(), userType, userID, realClientIP(r), r.UserAgent(), reason)
	}
	if err != nil {
		log.Printf("[auth] unable to record authentication failure: %v", err)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if h.adminHandler != nil {
		identifier := ""
		if userType == "admin" {
			if admin, lookupErr := h.authService.GetAdminByID(r.Context(), userID); lookupErr == nil {
				identifier = admin.Username
			}
		}
		recordLoginFailureAudit(r, h.adminHandler.auditService, userType, identifier, reason)
	}
	if status.Locked {
		writeLockoutError(w, status, isAPI)
		return
	}
	if isAPI {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
	} else {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
	}
}

func writeLockoutError(w http.ResponseWriter, status service.AccountLockoutStatus, isAPI bool) {
	message := "Too many attempts. Try again later."
	if status.Permanent {
		message = "Too many failed attempts. Reset the password to unlock this account."
	} else {
		seconds := int64((status.RetryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	if isAPI {
		respondError(w, http.StatusTooManyRequests, message)
	} else {
		http.Error(w, message, http.StatusTooManyRequests)
	}
}

func (h *TwoFactorHandler) passkeyAccount(r *http.Request, accountType string, accountID int64) (string, string, error) {
	if accountType == "admin" {
		admin, err := h.authService.GetAdminByID(r.Context(), accountID)
		if err != nil {
			return "", "", err
		}
		return "admin:" + strconv.FormatInt(accountID, 10), admin.Username, nil
	}
	user, err := h.authService.GetUserByID(r.Context(), accountID)
	if err != nil {
		return "", "", err
	}
	return strconv.FormatInt(accountID, 10), user.Username, nil
}

func (h *TwoFactorHandler) completeLogin(w http.ResponseWriter, r *http.Request, accountType string, accountID int64, isAPI bool, remainingKeys int, mfaMethod, sessionAuthMethod, oidcProvider, oidcSID, oidcSub string, primaryPasskey bool) {
	if !isAPI {
		http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
	}
	if isAPI {
		required, err := h.authService.PasswordChangeRequired(r.Context(), accountType, accountID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if required {
			if h.tokenService == nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
			expires := time.Now().UTC().Add(24 * time.Hour)
			token, err := h.tokenService.CreateToken(r.Context(), accountID, accountType, "login", []string{"global"}, &expires)
			if err != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
			if h.adminHandler != nil {
				recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, sessionAuthMethod, mfaMethod)
			}
			data := map[string]any{"token": token, "must_change_password": true}
			if remainingKeys >= 0 {
				data["remaining_keys"] = remainingKeys
			}
			respondJSON(w, http.StatusOK, data)
			return
		}
		if h.tokenService == nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		expires := time.Now().UTC().Add(24 * time.Hour)
		token, err := h.tokenService.CreateToken(r.Context(), accountID, accountType, "login", []string{"global"}, &expires)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if h.adminHandler != nil {
			recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, sessionAuthMethod, mfaMethod)
		}
		data := map[string]any{"token": token}
		if remainingKeys >= 0 {
			data["remaining_keys"] = remainingKeys
		}
		respondJSON(w, http.StatusOK, data)
		return
	}
	if accountType == "admin" {
		sessionID, err := h.authService.CreateSessionWithAuthMethod(r.Context(), accountID, realClientIP(r), r.UserAgent(), sessionAuthMethod)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		if err := h.recordOIDCSessionIdentity(r, "admin", sessionID, oidcProvider, oidcSID, oidcSub); err != nil {
			_ = h.authService.DeleteSession(r.Context(), sessionID)
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		if h.adminHandler != nil {
			recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, sessionAuthMethod, mfaMethod)
		}
		secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
		if !writeSignedSessionCookie(w, r, h.authService, "admin", &http.Cookie{Name: h.authService.SessionCookieName("admin"), Value: sessionID, Path: "/", MaxAge: int(h.authService.SessionMaxAge("admin").Seconds()), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
			return
		}
		admin, err := h.authService.GetAdminByID(r.Context(), accountID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		adminPath := "administration"
		if h.config != nil && h.config.Server.AdminPath != "" {
			adminPath = h.config.Server.AdminPath
		}
		notifyOtherAdminsLogin(r, h.notifications, admin.ID, "/server/"+adminPath+"/"+admin.Username+"/notifications")
		destination := "/server/" + adminPath + "/" + admin.Username + "/profile/security"
		if remainingKeys >= 0 {
			destination += "?recovery=1"
		}
		configuredBase := ""
		if h.config != nil {
			configuredBase = h.config.Server.BaseURL
		}
		w.Header().Set("X-Auth-Redirect", config.PathWithBaseURL(r, configuredBase, destination))
		if primaryPasskey {
			respondJSON(w, http.StatusOK, struct {
				Redirect jsonutil.ApplicationRoute `json:"redirect"`
			}{Redirect: jsonutil.ApplicationRoute(config.PathWithBaseURL(r, configuredBase, destination))})
			return
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	sessionID, isNewLogin, err := h.authService.CreateUserSessionWithMetadata(r.Context(), accountID, false, realClientIP(r), r.UserAgent())
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if err := h.recordOIDCSessionIdentity(r, "user", sessionID, oidcProvider, oidcSID, oidcSub); err != nil {
		_ = h.authService.RevokeSession(r.Context(), sessionID)
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.adminHandler != nil {
		recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, sessionAuthMethod, mfaMethod)
	}
	if isNewLogin {
		notifyNewUserLogin(r, h.authService, h.notifications, h.emailService, h.loginLocation, accountID, realClientIP(r), r.UserAgent())
	}
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, "user", &http.Cookie{Name: h.authService.SessionCookieName("user"), Value: sessionID, Path: "/", MaxAge: int(h.authService.SessionMaxAge("user").Seconds()), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
		return
	}
	destination := "/users/security"
	if remainingKeys < 0 {
		destination = "/users/dashboard"
	} else {
		destination += "?recovery=1"
	}
	configuredBase := ""
	if h.config != nil {
		configuredBase = h.config.Server.BaseURL
	}
	w.Header().Set("X-Auth-Redirect", config.PathWithBaseURL(r, configuredBase, destination))
	if primaryPasskey {
		respondJSON(w, http.StatusOK, struct {
			Redirect jsonutil.ApplicationRoute `json:"redirect"`
		}{Redirect: jsonutil.ApplicationRoute(config.PathWithBaseURL(r, configuredBase, destination))})
		return
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func (h *TwoFactorHandler) recordOIDCSessionIdentity(r *http.Request, accountType, sessionID, provider, sid, sub string) error {
	if provider == "" {
		return nil
	}
	return h.authService.SetOIDCSessionIdentity(r.Context(), accountType, sessionID, provider, sid, sub)
}

// Recovery handles recovery key verification during the shared login flow.
func (h *TwoFactorHandler) Recovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		if isJSONRequest(r) {
			respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		}
		return
	}
	isAPI := isJSONRequest(r)
	var recoveryKey, partialToken string
	if isAPI {
		var request struct {
			RecoveryKey  string `json:"recovery_key"`
			PartialToken string `json:"partial_token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		recoveryKey, partialToken = request.RecoveryKey, request.PartialToken
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		recoveryKey = r.FormValue("recovery_key")
		partialToken = r.FormValue("partial_token")
	}
	recoveryKey = strings.TrimSpace(recoveryKey)
	if recoveryKey == "" {
		if isAPI {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.required"), http.StatusBadRequest)
		}
		return
	}
	accountType, accountID, _, err := h.authService.LookupPartialSession(r.Context(), partialToken)
	if err != nil {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	sessionAuthMethod, err := h.authService.PartialSessionAuthMethod(r.Context(), partialToken)
	if err != nil {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	if h.rejectLockedAccount(w, r, accountType, accountID, isAPI) {
		return
	}
	if err := h.totpService.UseRecoveryKeyFor(accountType, accountID, recoveryKey); err != nil {
		h.failFactor(w, r, accountType, accountID, isAPI, "invalid_recovery_key")
		return
	}
	oidcProvider, oidcSID, oidcSub, err := h.authService.OIDCPartialSessionIdentity(r.Context(), partialToken)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if _, _, err := h.authService.ConsumePartialSession(r.Context(), partialToken); err != nil {
		if isAPI {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		} else {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		}
		return
	}
	remainingKeys, _ := h.totpService.GetRemainingRecoveryKeyCountFor(accountType, accountID)
	if accountType == "user" && h.adminHandler != nil {
		recordUserEvent(r, h.adminHandler.auditService, accountID, "user.recovery_key_used", "user:"+strconv.FormatInt(accountID, 10), "keys_remaining="+strconv.Itoa(remainingKeys))
	}
	h.notifyRecoveryKeyEvents(r, accountType, accountID, remainingKeys)
	h.completeLogin(w, r, accountType, accountID, isAPI, remainingKeys, "recovery_key", sessionAuthMethod, oidcProvider, oidcSID, oidcSub, false)
}

func (h *TwoFactorHandler) notifyRecoveryKeyEvents(r *http.Request, accountType string, accountID int64, remaining int) {
	lang := i18n.LangFromContext(r.Context())
	remainingText := strconv.Itoa(remaining)
	used := i18n.Tf(lang, "notifications.recovery_key_used", "remaining", remainingText)
	securityPath := "/users/security/recovery"
	var email, username string
	switch accountType {
	case "user":
		if h.notifications != nil {
			_, _ = h.notifications.CreateUserNotification(r.Context(), accountID, "security", used, used, "")
		}
		if user, err := h.authService.GetUserByID(r.Context(), accountID); err == nil {
			email, username = user.Email, user.Username
		}
	case "admin":
		if h.notifications != nil {
			_, _ = h.notifications.CreateAdminNotification(r.Context(), accountID, "security", used, used, "")
		}
		if admin, err := h.authService.GetAdminByID(r.Context(), accountID); err == nil {
			email, username = admin.Email, admin.Username
			adminPath := h.config.Server.AdminPath
			if adminPath == "" {
				adminPath = "administration"
			}
			securityPath = "/server/" + adminPath + "/" + url.PathEscape(username) + "/profile/security"
		}
	}
	securityURL := config.PathWithBaseURL(r, h.config.Server.BaseURL, securityPath)
	if h.emailService != nil {
		if err := h.emailService.SendRecoveryKeyUsed(email, username, remaining, securityURL); err != nil {
			log.Printf("WARN required recovery security email delivery failed: event=recovery_key_used")
		}
	}
	if remaining > 3 {
		return
	}
	low := i18n.Tf(lang, "notifications.recovery_keys_low", "remaining", remainingText)
	switch accountType {
	case "user":
		if h.notifications != nil {
			_, _ = h.notifications.CreateUserNotification(r.Context(), accountID, "security", low, low, securityURL)
		}
	case "admin":
		if h.notifications != nil {
			_, _ = h.notifications.CreateAdminNotification(r.Context(), accountID, "security", low, low, securityURL)
		}
	}
	if h.emailService != nil {
		if err := h.emailService.SendRecoveryKeysLow(email, username, remaining, securityURL); err != nil {
			log.Printf("WARN required recovery security email delivery failed: event=recovery_keys_low")
		}
	}
}

func isJSONRequest(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json")
}
