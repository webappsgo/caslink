package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// UserSecurityHandler handles user security-related routes.
type UserSecurityHandler struct {
	authService         *service.AuthService
	totpService         *service.TOTPService
	qrService           *service.QRService
	emailService        *service.EmailService
	webauthnService     *service.WebAuthnService
	auditService        *service.AuditService
	notificationService *service.NotificationService
	renderer            *tmpl.Renderer
	config              *config.ServerConfig
	requireMFA          func() bool
	allowMFA            func() bool
}

func (h *UserSecurityHandler) SetMFARequirement(requireMFA func() bool) {
	h.requireMFA = requireMFA
}

func (h *UserSecurityHandler) SetMFAAllowed(allowMFA func() bool) {
	h.allowMFA = allowMFA
}

func (h *UserSecurityHandler) userMFAEnrollmentAllowed() bool {
	return h.allowMFA == nil || h.allowMFA() || h.requireMFAForUsers()
}

func (h *UserSecurityHandler) userMFAMethodAllowed(method string) bool {
	for _, allowed := range h.userMFAMethods() {
		if allowed == method {
			return true
		}
	}
	return false
}

func (h *UserSecurityHandler) userMFAMethods() []string {
	if h.config == nil {
		return nil
	}
	return h.config.Security.MFA.Methods
}

func (h *UserSecurityHandler) userMFAEnrollmentMethodAllowed(method string) bool {
	return h.userMFAEnrollmentAllowed() && h.userMFAMethodAllowed(method)
}

func (h *UserSecurityHandler) refuseUserMFAEnrollment(w http.ResponseWriter, r *http.Request) {
	message := i18n.Tr(r, "admin.security.mfa_method_not_allowed")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "MFA_METHOD_NOT_ALLOWED", "message": message})
		return
	}
	http.Error(w, message, http.StatusUnprocessableEntity)
}

func (h *UserSecurityHandler) requireMFAForUsers() bool {
	return h.requireMFA != nil && h.requireMFA()
}

func (h *UserSecurityHandler) refuseLastUserFactorRemoval(w http.ResponseWriter, r *http.Request) {
	message := i18n.Tr(r, "admin.security.mfa_last_factor_required")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "MFA_REQUIRED", "message": message})
		return
	}
	http.Error(w, message, http.StatusConflict)
}

func (h *UserSecurityHandler) SetAuditService(auditService *service.AuditService) {
	h.auditService = auditService
}

func (h *UserSecurityHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

func (h *UserSecurityHandler) pageData(r *http.Request, title string, user *service.User) tmpl.Data {
	return notificationPageData(h.config, r, title, user, h.notificationService)
}

func (h *UserSecurityHandler) apiUser(r *http.Request) (*service.User, bool) {
	if user, ok := getUserFromRequest(r); ok {
		return user, true
	}
	record, ok := getBearerFromRequest(r)
	if !ok || !strings.EqualFold(record.OwnerType, "user") {
		return nil, false
	}
	user, err := h.authService.GetUserByID(r.Context(), record.OwnerID)
	return user, err == nil
}

// NewUserSecurityHandler creates a new user security handler.
func NewUserSecurityHandler(authService *service.AuthService, totpService *service.TOTPService, qrService *service.QRService, emailService *service.EmailService, webauthnSvc *service.WebAuthnService, renderer *tmpl.Renderer, cfg *config.ServerConfig) *UserSecurityHandler {
	return &UserSecurityHandler{
		authService:     authService,
		totpService:     totpService,
		qrService:       qrService,
		emailService:    emailService,
		webauthnService: webauthnSvc,
		renderer:        renderer,
		config:          cfg,
	}
}

// Password renders the password change page and handles password updates
func (h *UserSecurityHandler) Password(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderPasswordPage(w, r, user)
	case http.MethodPost:
		h.handlePasswordChange(w, r, user)
	default:
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

// renderPasswordPage renders the password change form.
func (h *UserSecurityHandler) renderPasswordPage(w http.ResponseWriter, r *http.Request, user *service.User) {
	data := h.pageData(r, i18n.Tr(r, "pages.change_password"), user)
	h.renderer.Render(w, "template/user/security/password.tmpl", data)
}

func (h *UserSecurityHandler) renderPasswordPageError(w http.ResponseWriter, r *http.Request, user *service.User, status int, message string) {
	w.WriteHeader(status)
	data := h.pageData(r, i18n.Tr(r, "pages.change_password"), user)
	data.Flash = &tmpl.Flash{Type: "danger", Message: message}
	h.renderer.Render(w, "template/user/security/password.tmpl", data)
}

// handlePasswordChange processes password change requests
func (h *UserSecurityHandler) handlePasswordChange(w http.ResponseWriter, r *http.Request, user *service.User) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_form"), http.StatusBadRequest)
		return
	}

	currentPassword := strings.TrimSpace(r.FormValue("current_password"))
	newPassword := strings.TrimSpace(r.FormValue("new_password"))
	confirmPassword := strings.TrimSpace(r.FormValue("confirm_password"))

	// Validate input
	if currentPassword == "" || newPassword == "" || confirmPassword == "" {
		http.Error(w, i18n.Tr(r, "user_security.all_fields_required"), http.StatusBadRequest)
		return
	}

	if newPassword != confirmPassword {
		h.renderPasswordPageError(w, r, user, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}

	if message := (&SetupHandler{cfg: h.config}).validatePassword(newPassword, i18n.LangFromContext(r.Context())); message != "" {
		http.Error(w, message, http.StatusBadRequest)
		return
	}

	// Verify current password
	if err := h.authService.VerifyPassword(user.ID, currentPassword); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
		return
	}

	// Change password
	if err := h.authService.ChangePassword(user.ID, newPassword); err != nil {
		if errors.Is(err, service.ErrPasswordRecentlyUsed) {
			http.Error(w, i18n.Tr(r, "user_security.password_recently_used"), http.StatusBadRequest)
			return
		}
		log.Printf("[user_security] change password failed for user %d: %v", user.ID, err)
		http.Error(w, i18n.Tr(r, "user_security.password_change_failed"), http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	h.notifyRequiredUserEvent(r, user.ID, "password_changed")
	recordUserEvent(r, h.auditService, user.ID, "user.password_changed", "user:"+strconv.FormatInt(user.ID, 10), "method=direct")
	if h.emailService != nil {
		sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
			return h.emailService.SendPasswordChanged(address, user.Username, realClientIP(r), "direct", requestTimestamp(r, time.Now()))
		})
	}

	// Success - redirect back to security page
	http.Redirect(w, r, "/users/security?msg=password_changed", http.StatusSeeOther)
}

// Sessions renders the active sessions management page
func (h *UserSecurityHandler) Sessions(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderSessionsPage(w, r, user)
	case http.MethodPost:
		h.handleSessionRevocation(w, r, user)
	default:
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

// sessionView is the view model for a single session row.
type sessionView struct {
	ID         string
	ShortID    string
	IPAddress  string
	UserAgent  string
	CreatedAt  string
	LastActive string
	IsCurrent  bool
}

// renderSessionsPage renders the active sessions list.
func (h *UserSecurityHandler) renderSessionsPage(w http.ResponseWriter, r *http.Request, user *service.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	sessions, err := h.authService.GetUserSessions(ctx, user.ID, "user")
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.sessions_load_failed"), http.StatusInternalServerError)
		return
	}

	currentSessionCookie, _ := r.Cookie(h.authService.SessionCookieName("user"))
	currentSessionID := ""
	if currentSessionCookie != nil {
		currentSessionID, _ = h.authService.SessionIDFromCookie(r.Context(), "user", currentSessionCookie.Value)
	}

	views := make([]sessionView, 0, len(sessions))
	for _, s := range sessions {
		shortID := s.ID
		if len(shortID) > 8 {
			shortID = shortID[len(shortID)-8:]
		}
		lang := i18n.LangFromContext(r.Context())
		location := requestTimeLocation(r, user)
		lastActive := commonformat.FormatTimeWithPreferences(s.LastActive, lang, location, user.DateFormat, user.TimeFormat)
		if s.LastActive.IsZero() {
			lastActive = commonformat.FormatTimeWithPreferences(s.CreatedAt, lang, location, user.DateFormat, user.TimeFormat)
		}
		views = append(views, sessionView{
			ID:         s.ID,
			ShortID:    shortID,
			IPAddress:  s.IPAddress,
			UserAgent:  s.UserAgent,
			CreatedAt:  commonformat.FormatTimeWithPreferences(s.CreatedAt, lang, location, user.DateFormat, user.TimeFormat),
			LastActive: lastActive,
			IsCurrent:  s.ID == currentSessionID,
		})
	}

	data := struct {
		tmpl.Data
		Sessions []sessionView
	}{
		Data:     h.pageData(r, i18n.Tr(r, "pages.active_sessions"), user),
		Sessions: views,
	}
	h.renderer.Render(w, "template/user/security/sessions.tmpl", data)
}

// handleSessionRevocation revokes a specific session
func (h *UserSecurityHandler) handleSessionRevocation(w http.ResponseWriter, r *http.Request, user *service.User) {
	sessionID := strings.TrimSpace(chi.URLParam(r, "session_id"))
	if sessionID == "" {
		http.Error(w, i18n.Tr(r, "user_security.session_id_required"), http.StatusBadRequest)
		return
	}

	// AuthService.RevokeSession deletes by session ID alone with no owner
	// check, so ownership must be verified here first — otherwise any
	// authenticated user could revoke another user's session (IDOR) simply
	// by knowing or guessing its ID.
	sessions, err := h.authService.GetUserSessions(r.Context(), user.ID, "user")
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.sessions_load_failed"), http.StatusInternalServerError)
		return
	}
	owned := false
	for _, s := range sessions {
		if s.ID == sessionID {
			owned = true
			break
		}
	}
	if !owned {
		http.Error(w, i18n.Tr(r, "user_security.session_not_found"), http.StatusForbidden)
		return
	}
	currentSessionID := ""
	if cookie, err := r.Cookie(h.authService.SessionCookieName("user")); err == nil {
		currentSessionID, _ = h.authService.SessionIDFromCookie(r.Context(), "user", cookie.Value)
	}

	// Revoke the session
	if err := h.authService.RevokeSession(r.Context(), sessionID); err != nil {
		http.Error(w, i18n.Tr(r, "user_security.session_revoke_failed"), http.StatusInternalServerError)
		return
	}
	recordUserEvent(r, h.auditService, user.ID, "user.session_revoked", "user_session:"+sessionID, "method=web")
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	if currentSessionID == sessionID {
		secure, httpOnly, sameSite := sessionCookieSettings(r, h.config.Server.Session)
		http.SetCookie(w, &http.Cookie{
			Name:     h.authService.SessionCookieName("user"),
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: httpOnly,
			Secure:   secure,
			SameSite: sameSite,
		})
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}

	// Success - redirect back
	http.Redirect(w, r, "/users/security/sessions?msg=session_revoked", http.StatusSeeOther)
}

// TwoFactor renders the 2FA (TOTP) management page
func (h *UserSecurityHandler) TwoFactor(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderTwoFactorPage(w, r, user)
	case http.MethodPost:
		switch {
		case strings.HasSuffix(r.URL.Path, "/security/2fa/start"):
			h.handleTOTPEnable(w, r, user)
		case strings.HasSuffix(r.URL.Path, "/security/2fa/verify"):
			if err := r.ParseForm(); err != nil {
				http.Error(w, i18n.Tr(r, "auth.invalid_form"), http.StatusBadRequest)
				return
			}
			h.handleTOTPVerify(w, r, user)
		case strings.HasSuffix(r.URL.Path, "/security/2fa/disable"):
			if err := r.ParseForm(); err != nil {
				http.Error(w, i18n.Tr(r, "auth.invalid_form"), http.StatusBadRequest)
				return
			}
			h.handleTOTPDisable(w, r, user)
		default:
			http.NotFound(w, r)
		}
	default:
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

// APITOTPStart begins a password-confirmed TOTP setup for the authenticated user.
func (h *UserSecurityHandler) APITOTPStart(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("totp") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.totpService == nil || h.qrService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.totp_unavailable"))
		return
	}
	if h.totpService.HasTOTP(user.ID) {
		respondError(w, http.StatusConflict, i18n.Tr(r, "user_security.totp_already_enabled"))
		return
	}
	var body struct {
		Password string `json:"current_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.invalid_request_body"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.Password); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if h.webauthnService != nil {
		if err := h.webauthnService.DiscardPendingEnrollment(strconv.FormatInt(user.ID, 10)); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_setup_save_failed"))
			return
		}
	}
	if err := h.totpService.DiscardPendingTOTPFor("user", user.ID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_setup_save_failed"))
		return
	}
	secret, err := h.totpService.GenerateTOTPSecret()
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_setup_start_failed"))
		return
	}
	if err = h.totpService.StorePendingTOTPFor("user", user.ID, secret); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_setup_save_failed"))
		return
	}
	otpauth := h.totpService.GenerateQRCodeURL(secret, "Caslink", user.Username)
	qr, err := h.qrService.GenerateQRCodeForText(otpauth, 200)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_qr_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{
		"secret":  secret,
		"qr_code": base64.StdEncoding.EncodeToString(qr),
	})
}

// APITOTPVerify stages TOTP and one-time recovery keys after code verification.
func (h *UserSecurityHandler) APITOTPVerify(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("totp") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.totpService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.totp_unavailable"))
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.invalid_request_body"))
		return
	}
	secret, err := h.totpService.GetPendingTOTPFor("user", user.ID)
	if err != nil || !h.totpService.VerifyTOTPCode(secret, strings.TrimSpace(body.Code)) {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "user_security.totp_code_invalid"))
		return
	}
	keys, err := h.totpService.PrepareTOTPActivationFor("user", user.ID, secret)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_activation_failed"))
		return
	}
	acknowledgementID, err := h.totpService.CreateTOTPActivationAcknowledgement("user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_activation_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":       false,
		"recovery_keys":      keys,
		"acknowledgement_id": acknowledgementID,
		"status":             "pending_ack",
	})
}

// APIChangePassword changes the authenticated user's password.
func (h *UserSecurityHandler) APIChangePassword(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	var body struct {
		CurrentPassword string          `json:"current_password"`
		NewPassword     string          `json:"new_password"`
		ConfirmPassword json.RawMessage `json:"confirm_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.invalid_request_body"))
		return
	}
	if strings.TrimSpace(body.CurrentPassword) == "" || strings.TrimSpace(body.NewPassword) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.all_fields_required"))
		return
	}
	if body.ConfirmPassword != nil && !passwordConfirmationMatches(body.ConfirmPassword, body.NewPassword) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if message := (&SetupHandler{cfg: h.config}).validatePassword(body.NewPassword, i18n.LangFromContext(r.Context())); message != "" {
		respondError(w, http.StatusUnprocessableEntity, message)
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.CurrentPassword); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if err := h.authService.ChangePassword(user.ID, body.NewPassword); err != nil {
		if errors.Is(err, service.ErrPasswordRecentlyUsed) {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "user_security.password_recently_used"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.password_change_failed"))
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	h.notifyRequiredUserEvent(r, user.ID, "password_changed")
	recordUserEvent(r, h.auditService, user.ID, "user.password_changed", "user:"+strconv.FormatInt(user.ID, 10), "method=direct")
	if h.emailService != nil {
		sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
			return h.emailService.SendPasswordChanged(address, user.Username, realClientIP(r), "direct", requestTimestamp(r, time.Now()))
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{})
}

// APISessions lists only the authenticated user's active sessions.
func (h *UserSecurityHandler) APISessions(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodGet {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	page := 1
	if parsed, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && parsed > 0 {
		page = parsed
	}
	limit := 250
	if parsed, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && parsed > 0 && parsed < limit {
		limit = parsed
	}
	sessions, total, err := h.authService.GetUserSessionsPage(r.Context(), user.ID, page, limit)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.sessions_load_failed"))
		return
	}
	type sessionItem struct {
		SessionID  string `json:"session_id"`
		CreatedAt  string `json:"created_at"`
		LastSeenAt string `json:"last_seen_at"`
		IP         string `json:"ip"`
		UserAgent  string `json:"user_agent"`
		Source     string `json:"source"`
		Current    bool   `json:"current"`
	}
	type pagination struct {
		Page  int `json:"page"`
		Limit int `json:"limit"`
		Total int `json:"total"`
		Pages int `json:"pages"`
	}
	items := make([]sessionItem, 0, len(sessions))
	for _, session := range sessions {
		items = append(items, sessionItem{
			SessionID:  session.ID,
			CreatedAt:  session.CreatedAt.UTC().Format(time.RFC3339),
			LastSeenAt: session.LastActive.UTC().Format(time.RFC3339),
			IP:         session.IPAddress,
			UserAgent:  session.UserAgent,
			Source:     session.Source,
		})
	}
	pages := total / limit
	if total%limit != 0 {
		pages++
	}
	_ = writeIndentedJSON(w, http.StatusOK, struct {
		OK         bool          `json:"ok"`
		Data       []sessionItem `json:"data"`
		Pagination pagination    `json:"pagination"`
	}{OK: true, Data: items, Pagination: pagination{Page: page, Limit: limit, Total: total, Pages: pages}})
}

// APIRevokeSession revokes a session only after confirming it belongs to the
// authenticated user.
func (h *UserSecurityHandler) APIRevokeSession(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodDelete {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	sessionID := strings.TrimSpace(chi.URLParam(r, "session_id"))
	if sessionID == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.session_id_required"))
		return
	}
	sessions, err := h.authService.GetUserSessions(r.Context(), user.ID, "user")
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.sessions_load_failed"))
		return
	}
	owned := false
	for _, session := range sessions {
		if session.ID == sessionID {
			owned = true
			break
		}
	}
	if !owned {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "user_security.session_not_found"))
		return
	}
	if err := h.authService.RevokeSession(r.Context(), sessionID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.session_revoke_failed"))
		return
	}
	recordUserEvent(r, h.auditService, user.ID, "user.session_revoked", "user_session:"+sessionID, "method=api")
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	respondJSON(w, http.StatusOK, map[string]any{})
}

// API2FAStatus returns the user's TOTP status and remaining recovery-key count.
func (h *UserSecurityHandler) API2FAStatus(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodGet {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	enabled := h.totpService != nil && h.totpService.HasTOTP(user.ID)
	remaining := 0
	if enabled {
		var err error
		remaining, err = h.totpService.GetRemainingRecoveryKeyCountFor("user", user.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.internal_error"))
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "recovery_keys_remaining": remaining})
}

// APITOTPDisable disables TOTP after confirming the user's current password.
func (h *UserSecurityHandler) APITOTPDisable(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.totpService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.totp_unavailable"))
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
		RecoveryKey     string `json:"recovery_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || strings.TrimSpace(body.CurrentPassword) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.password_required_disable_totp"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.CurrentPassword); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if err := h.verifyTOTPDisableFactor(user.ID, body.TOTPCode, body.RecoveryKey); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if err := h.totpService.DisableTOTPForWithMFA("user", user.ID, h.requireMFAForUsers(), h.userMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
		h.refuseLastUserFactorRemoval(w, r)
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.totp_disable_failed"))
		return
	}
	h.notifyRequiredUserEvent(r, user.ID, "2fa_disabled")
	recordUserEvent(r, h.auditService, user.ID, "user.mfa_disabled", "user:"+strconv.FormatInt(user.ID, 10), "method=totp;disabled_by=self")
	if h.emailService != nil {
		sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
			return h.emailService.SendTwoFactorDisabled(address, user.Username, "password", realClientIP(r), requestTimestamp(r, time.Now()))
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{})
}

// APIRecoveryStatus returns recovery-key counts without exposing stored hashes.
func (h *UserSecurityHandler) APIRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodGet {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	enabled := h.totpService != nil && h.totpService.HasTOTP(user.ID)
	remaining := 0
	if enabled {
		var err error
		remaining, err = h.totpService.GetRemainingRecoveryKeyCountFor("user", user.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.internal_error"))
			return
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "remaining": remaining})
}

// APIRecoveryRegenerate replaces recovery keys after password confirmation.
func (h *UserSecurityHandler) APIRecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.totpService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.totp_unavailable"))
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Password) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.password_required_regenerate_keys"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.Password); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if !h.totpService.HasTOTP(user.ID) {
		respondError(w, http.StatusConflict, i18n.Tr(r, "user_security.totp_required_regenerate_keys"))
		return
	}
	keys, err := h.totpService.RegenerateRecoveryKeysFor("user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.recovery_keys_regenerate_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"recovery_keys": keys, "remaining": len(keys)})
}

// APIPasskeys handles the canonical user passkey collection endpoint.
func (h *UserSecurityHandler) APIPasskeys(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		credentials, err := h.webauthnService.GetCredentials(strconv.FormatInt(user.ID, 10))
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkeys_load_failed"))
			return
		}
		passkeys := make([]map[string]any, 0, len(credentials))
		for _, credential := range credentials {
			passkeys = append(passkeys, map[string]any{
				"id":         credential.ID,
				"name":       credential.Name,
				"created_at": credential.CreatedAt,
				"last_used":  credential.LastUsed,
			})
		}
		respondJSON(w, http.StatusOK, map[string]any{"passkeys": passkeys})
	default:
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
	}
}

// APIRevokePasskey removes a passkey belonging to the authenticated user.
func (h *UserSecurityHandler) APIRevokePasskey(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "notifications.unauthorized"))
		return
	}
	if r.Method != http.MethodDelete {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "notifications.method_not_allowed"))
		return
	}
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}
	passkeyID := strings.TrimSpace(chi.URLParam(r, "passkey_id"))
	if passkeyID == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || body.CurrentPassword == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.password_required_disable_totp"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.CurrentPassword); err != nil {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}
	if err := h.webauthnService.DeleteCredentialWithMFA(strconv.FormatInt(user.ID, 10), passkeyID, h.requireMFAForUsers(), h.userMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
		h.refuseLastUserFactorRemoval(w, r)
		return
	} else if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// renderTwoFactorPage renders the 2FA setup/management page.
func (h *UserSecurityHandler) renderTwoFactorPage(w http.ResponseWriter, r *http.Request, user *service.User) {
	has2FA := h.totpService.HasTOTP(user.ID)
	recoveryKeysRemaining := 0
	if has2FA {
		recoveryKeysRemaining, _ = h.totpService.GetRemainingRecoveryKeyCount(user.ID)
	}

	data := struct {
		tmpl.Data
		TOTPEnabled           bool
		QRDataURL             template.URL
		TOTPSecret            string
		RecoveryKeysRemaining int
		MFAEnrollmentAllowed  bool
	}{
		Data:                  h.pageData(r, i18n.Tr(r, "pages.two_factor_authentication"), user),
		TOTPEnabled:           has2FA,
		RecoveryKeysRemaining: recoveryKeysRemaining,
		MFAEnrollmentAllowed:  h.userMFAEnrollmentAllowed(),
	}
	h.renderer.Render(w, "template/user/security/2fa.tmpl", data)
}

// handleTwoFactorAction handles 2FA enable/disable/verify actions
// handleTOTPEnable generates TOTP secret and shows QR code per PART 23 line 20082-20106
func (h *UserSecurityHandler) handleTOTPEnable(w http.ResponseWriter, r *http.Request, user *service.User) {
	if !h.userMFAEnrollmentMethodAllowed("totp") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	// Step 1: Verify password (per PART 23 line 20141-20142)
	password := strings.TrimSpace(r.FormValue("current_password"))
	if password == "" {
		http.Error(w, i18n.Tr(r, "user_security.current_password_required"), http.StatusBadRequest)
		return
	}

	// Verify password
	if err := h.authService.VerifyPassword(user.ID, password); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
		return
	}
	if h.webauthnService != nil {
		if err := h.webauthnService.DiscardPendingEnrollment(strconv.FormatInt(user.ID, 10)); err != nil {
			http.Error(w, i18n.Tr(r, "user_security.totp_setup_failed"), http.StatusInternalServerError)
			return
		}
	}
	if err := h.totpService.DiscardPendingTOTPFor("user", user.ID); err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_setup_failed"), http.StatusInternalServerError)
		return
	}

	// Step 2: Generate TOTP secret per PART 23 line 20094-20106
	secret, err := h.totpService.GenerateTOTPSecret()
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_secret_failed"), http.StatusInternalServerError)
		return
	}
	if err := h.totpService.StorePendingTOTPFor("user", user.ID, secret); err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_setup_failed"), http.StatusInternalServerError)
		return
	}

	// Generate QR code URL
	issuer := "Caslink"
	accountName := user.Username
	qrURL := h.totpService.GenerateQRCodeURL(secret, issuer, accountName)

	// Show QR code and manual entry key
	h.renderTOTPSetup(w, r, user, secret, qrURL)
}

// renderTOTPSetup renders the QR code and code-entry step.
func (h *UserSecurityHandler) renderTOTPSetup(w http.ResponseWriter, r *http.Request, user *service.User, secret, qrURL string) {
	qrImage, err := h.qrService.GenerateQRCodeForText(qrURL, 200)
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_qr_failed"), http.StatusInternalServerError)
		return
	}

	// QRDataURL is a data: URI built entirely server-side from a freshly
	// generated QR code image, never from user input, so it is safe to mark
	// as pre-vetted for the URL-attribute context below.
	qrDataURL := template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(qrImage))

	data := struct {
		tmpl.Data
		TOTPEnabled           bool
		QRDataURL             template.URL
		TOTPSecret            string
		RecoveryKeysRemaining int
		MFAEnrollmentAllowed  bool
	}{
		Data:                 h.pageData(r, i18n.Tr(r, "pages.enable_two_factor"), user),
		QRDataURL:            qrDataURL,
		TOTPSecret:           secret,
		MFAEnrollmentAllowed: h.userMFAEnrollmentAllowed(),
	}
	h.renderer.Render(w, "template/user/security/2fa.tmpl", data)
}

// handleTOTPVerify verifies TOTP code and enables 2FA per PART 23 line 20140-20147
func (h *UserSecurityHandler) handleTOTPVerify(w http.ResponseWriter, r *http.Request, user *service.User) {
	code := strings.TrimSpace(r.FormValue("code"))

	if code == "" {
		http.Error(w, i18n.Tr(r, "user_security.verification_code_required"), http.StatusBadRequest)
		return
	}
	secret, err := h.totpService.GetPendingTOTPFor("user", user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_setup_unavailable"), http.StatusConflict)
		return
	}

	// Verify TOTP code
	if !h.totpService.VerifyTOTPCode(secret, code) {
		http.Error(w, i18n.Tr(r, "user_security.verification_code_invalid"), http.StatusBadRequest)
		return
	}

	// Keep TOTP disabled until the user acknowledges saving the recovery keys.
	recoveryKeys, err := h.totpService.PrepareTOTPActivationFor("user", user.ID, secret)
	if err != nil {
		log.Printf("[user_security] enable 2FA failed for user %d: %v", user.ID, err)
		http.Error(w, i18n.Tr(r, "user_security.totp_enable_failed"), http.StatusInternalServerError)
		return
	}
	acknowledgementID, err := h.totpService.CreateTOTPActivationAcknowledgement("user", user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_enable_failed"), http.StatusInternalServerError)
		return
	}
	// Show recovery keys once before activation, as required by the acknowledgment flow.
	h.renderRecoveryKeys(w, r, user, recoveryKeys, acknowledgementID)
}

// renderRecoveryKeys displays recovery keys per PART 23 line 20032-20055.
// Keys are shown exactly once; the page must not be re-rendered from a bookmark.
func (h *UserSecurityHandler) renderRecoveryKeys(w http.ResponseWriter, r *http.Request, user *service.User, keys []string, acknowledgementID string) {
	type recoveryKeysData struct {
		tmpl.Data
		Keys              []string
		AcknowledgementID string
	}
	data := recoveryKeysData{
		Data:              h.pageData(r, i18n.Tr(r, "pages.save_recovery_keys"), user),
		Keys:              keys,
		AcknowledgementID: acknowledgementID,
	}
	data.PageScripts = append(data.PageScripts, "recovery-key-download")
	h.renderer.Render(w, "template/user/security/recovery-keys.tmpl", data)
}

// handleTOTPDisable disables 2FA (requires password confirmation)
func (h *UserSecurityHandler) handleTOTPDisable(w http.ResponseWriter, r *http.Request, user *service.User) {
	password := strings.TrimSpace(r.FormValue("current_password"))
	if password == "" {
		http.Error(w, i18n.Tr(r, "user_security.password_required_disable_totp"), http.StatusBadRequest)
		return
	}

	// Verify password
	if err := h.authService.VerifyPassword(user.ID, password); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
		return
	}
	if err := h.verifyTOTPDisableFactor(user.ID, r.FormValue("totp_code"), r.FormValue("recovery_key")); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
		return
	}

	// Disable TOTP
	if err := h.totpService.DisableTOTPForWithMFA("user", user.ID, h.requireMFAForUsers(), h.userMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
		h.refuseLastUserFactorRemoval(w, r)
		return
	} else if err != nil {
		http.Error(w, i18n.Tr(r, "user_security.totp_disable_failed"), http.StatusInternalServerError)
		return
	}
	h.notifyRequiredUserEvent(r, user.ID, "2fa_disabled")
	recordUserEvent(r, h.auditService, user.ID, "user.mfa_disabled", "user:"+strconv.FormatInt(user.ID, 10), "method=totp;disabled_by=self")

	if h.emailService != nil {
		sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
			return h.emailService.SendTwoFactorDisabled(address, user.Username, "password", realClientIP(r), requestTimestamp(r, time.Now()))
		})
	}

	http.Redirect(w, r, "/users/security?msg=2fa_disabled", http.StatusSeeOther)
}

func (h *UserSecurityHandler) verifyTOTPDisableFactor(userID int64, code, recoveryKey string) error {
	code = strings.TrimSpace(code)
	recoveryKey = strings.TrimSpace(recoveryKey)
	if (code == "") == (recoveryKey == "") || h.totpService == nil {
		return errors.New("exactly one second factor is required")
	}
	if code != "" {
		secret, err := h.totpService.GetTOTPSecretFor("user", userID)
		if err != nil || !h.totpService.VerifyTOTPCode(secret, code) {
			return errors.New("invalid TOTP code")
		}
		return nil
	}
	return h.totpService.UseRecoveryKeyFor("user", userID, recoveryKey)
}

// Passkeys renders the passkey/WebAuthn management page
func (h *UserSecurityHandler) Passkeys(w http.ResponseWriter, r *http.Request) {
	user, ok := h.apiUser(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderPasskeysPage(w, r, user)
	case http.MethodPost:
		h.handlePasskeyAction(w, r, user)
	default:
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

// passkeysPageData extends the base page data with credential list.
type passkeysPageData struct {
	tmpl.Data
	Credentials          []service.PasskeyCredential
	MFAEnrollmentAllowed bool
}

// renderPasskeysPage renders the passkey management page.
func (h *UserSecurityHandler) renderPasskeysPage(w http.ResponseWriter, r *http.Request, user *service.User) {
	var creds []service.PasskeyCredential
	if h.webauthnService != nil {
		var err error
		creds, err = h.webauthnService.GetCredentials(strconv.FormatInt(user.ID, 10))
		if err != nil {
			http.Error(w, i18n.Tr(r, "user_security.passkeys_load_failed"), http.StatusInternalServerError)
			return
		}
	}

	data := passkeysPageData{
		Data:                 h.pageData(r, i18n.Tr(r, "pages.passkeys"), user),
		Credentials:          creds,
		MFAEnrollmentAllowed: h.userMFAEnrollmentAllowed(),
	}
	h.renderer.Render(w, "template/user/security/passkeys.tmpl", data)
}

// handlePasskeyAction handles passkey deletion from the management page.
// Registration is handled by the dedicated API endpoints below.
func (h *UserSecurityHandler) handlePasskeyAction(w http.ResponseWriter, r *http.Request, user *service.User) {
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "user_security.webauthn_unavailable"))
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_form"), http.StatusBadRequest)
		return
	}

	credID := strings.TrimSpace(chi.URLParam(r, "passkey_id"))
	if credID == "" {
		credID = strings.TrimSpace(r.FormValue("credential_id"))
	}
	if credID != "" {
		password := r.FormValue("current_password")
		if password == "" {
			http.Error(w, i18n.Tr(r, "user_security.password_required_disable_totp"), http.StatusBadRequest)
			return
		}
		if err := h.authService.VerifyPassword(user.ID, password); err != nil {
			http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusForbidden)
			return
		}
		if credID == "" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if err := h.webauthnService.DeleteCredentialWithMFA(strconv.FormatInt(user.ID, 10), credID, h.requireMFAForUsers(), h.userMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
			h.refuseLastUserFactorRemoval(w, r)
			return
		} else if err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.passkey_operation_failed"))
			return
		}
		http.Redirect(w, r, "/users/security/passkeys", http.StatusSeeOther)
		return
	}
	http.Error(w, i18n.Tr(r, "notifications.invalid_action"), http.StatusBadRequest)
}

// PasskeyBeginRegister handles POST /api/v1/users/passkeys/begin-register.
// Returns a WebAuthn PublicKeyCredentialCreationOptions JSON blob and sets
// a short-lived ceremony cookie.
func (h *UserSecurityHandler) PasskeyBeginRegister(w http.ResponseWriter, r *http.Request) {
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}

	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("passkey") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || strings.TrimSpace(body.CurrentPassword) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.current_password_required"))
		return
	}
	if err := h.authService.VerifyPassword(user.ID, body.CurrentPassword); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "user", user.ID, realClientIP(r), r.UserAgent(), "invalid_password_passkey_setup")
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
		return
	}

	userIDStr := strconv.FormatInt(user.ID, 10)
	if h.totpService != nil {
		if err := h.totpService.DiscardPendingTOTPFor("user", user.ID); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
			return
		}
	}
	if err := h.webauthnService.DiscardPendingEnrollment(userIDStr); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.pending_passkey_check_failed"))
		return
	}
	options, sessionData, err := h.webauthnService.BeginRegistration(userIDStr, user.Username, user.Username)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}

	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessID, err := h.webauthnService.StoreSessionWithBindingHash(userIDStr, sessionData, fingerprint)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "wa_reg_session",
		Value:    sessID,
		Path:     "/",
		MaxAge:   service.WebAuthnSessionCookieAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   config.RequestProto(r) == "https",
	})

	respondJSON(w, http.StatusOK, options)
}

// PasskeyFinishRegister handles POST /api/v1/users/passkeys/finish-register.
// Validates the authenticator response and stores the credential.
func (h *UserSecurityHandler) PasskeyFinishRegister(w http.ResponseWriter, r *http.Request) {
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}

	user, ok := h.apiUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if !h.userMFAEnrollmentMethodAllowed("passkey") {
		h.refuseUserMFAEnrollment(w, r)
		return
	}

	cookie, err := r.Cookie("wa_reg_session")
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.registration_session_missing"))
		return
	}

	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionData, storedUserID, err := h.webauthnService.LoadSessionWithBindingHash(cookie.Value, fingerprint)
	if err != nil || sessionData == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.registration_session_invalid"))
		return
	}

	if storedUserID != strconv.FormatInt(user.ID, 10) {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}

	// Parse optional credential name from query parameter or JSON body header.
	credName := r.URL.Query().Get("name")
	if credName == "" {
		credName = "Passkey"
	}

	userIDStr := strconv.FormatInt(user.ID, 10)
	pendingCredentialID, err := h.webauthnService.FinishRegistrationPendingWithCredentialID(userIDStr, credName, sessionData, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}
	recoveryKeys, err := h.webauthnService.GenerateRecoveryKeys(userIDStr)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userIDStr)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.recovery_keys_prepare_failed"))
		return
	}
	acknowledgementID, err := h.webauthnService.CreatePendingAcknowledgement(userIDStr, pendingCredentialID)
	if err != nil {
		_ = h.webauthnService.DiscardPendingEnrollment(userIDStr)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "user_security.recovery_keys_prepare_failed"))
		return
	}

	// Clear ceremony cookie.
	http.SetCookie(w, &http.Cookie{
		Name: "wa_reg_session", Value: "", Path: "/", MaxAge: -1,
	})
	respondJSON(w, http.StatusOK, map[string]any{"registered": false, "recovery_keys_saved_required": true, "recovery_keys": recoveryKeys, "acknowledgement_id": acknowledgementID})
}

// PasskeyBeginLogin handles POST /api/v1/users/passkeys/begin-login.
// Returns a WebAuthn PublicKeyCredentialRequestOptions JSON blob.
func (h *UserSecurityHandler) PasskeyBeginLogin(w http.ResponseWriter, r *http.Request) {
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	userIDStr := strconv.FormatInt(user.ID, 10)
	options, sessionData, err := h.webauthnService.BeginLogin(userIDStr, user.Username)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}

	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessID, err := h.webauthnService.StoreSessionWithBindingHash(userIDStr, sessionData, fingerprint)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "wa_login_session",
		Value:    sessID,
		Path:     "/",
		MaxAge:   service.WebAuthnSessionCookieAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   config.RequestProto(r) == "https",
	})

	respondJSON(w, http.StatusOK, options)
}

// PasskeyFinishLogin handles POST /api/v1/users/passkeys/finish-login.
// Validates the assertion and updates the credential in the database.
func (h *UserSecurityHandler) PasskeyFinishLogin(w http.ResponseWriter, r *http.Request) {
	if h.webauthnService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}

	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	cookie, err := r.Cookie("wa_login_session")
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.login_session_missing"))
		return
	}

	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	sessionData, storedUserID, err := h.webauthnService.LoadSessionWithBindingHash(cookie.Value, fingerprint)
	if err != nil || sessionData == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "user_security.login_session_invalid"))
		return
	}

	if storedUserID != strconv.FormatInt(user.ID, 10) {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}

	if err := h.webauthnService.FinishLogin(strconv.FormatInt(user.ID, 10), sessionData, r); err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "user_security.passkey_operation_failed"))
		return
	}

	// Clear ceremony cookie.
	http.SetCookie(w, &http.Cookie{
		Name: "wa_login_session", Value: "", Path: "/", MaxAge: -1,
	})
	respondJSON(w, http.StatusOK, nil)
}

// Recovery renders the recovery keys management page
func (h *UserSecurityHandler) Recovery(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderRecoveryPage(w, r, user)
	case http.MethodPost:
		h.handleRecoveryAction(w, r, user)
	default:
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

// RecoveryConfirm completes the one-time recovery-key acknowledgement step.
func (h *UserSecurityHandler) RecoveryConfirm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("acknowledged") != "true" || strings.TrimSpace(r.FormValue("acknowledgement_id")) == "" {
		http.Error(w, i18n.Tr(r, "pages.confirm_keys_saved"), http.StatusBadRequest)
		return
	}
	acknowledgementID := r.FormValue("acknowledgement_id")
	if h.totpService != nil && h.totpService.ConfirmTOTPActivationByAcknowledgement("user", user.ID, acknowledgementID) == nil {
		h.notifyRequiredUserEvent(r, user.ID, "2fa_enabled")
		recordUserEvent(r, h.auditService, user.ID, "user.mfa_enabled", "user:"+strconv.FormatInt(user.ID, 10), "method=totp")
		if h.emailService != nil {
			sendVerifiedUserAccountEmail(r, h.authService, user.ID, func(address string) error {
				return h.emailService.SendTwoFactorEnabled(address, user.Username, "TOTP", realClientIP(r), requestTimestamp(r, time.Now()))
			})
		}
		http.Redirect(w, r, "/users/security?msg=recovery_keys_saved", http.StatusSeeOther)
		return
	}
	if h.webauthnService == nil || h.webauthnService.ActivatePendingCredential(strconv.FormatInt(user.ID, 10), acknowledgementID) != nil {
		http.Error(w, i18n.Tr(r, "user_security.no_pending_totp"), http.StatusConflict)
		return
	}
	recordUserEvent(r, h.auditService, user.ID, "user.mfa_enabled", "user:"+strconv.FormatInt(user.ID, 10), "method=passkey")
	http.Redirect(w, r, "/users/security?msg=recovery_keys_saved", http.StatusSeeOther)
}

// renderRecoveryPage renders the recovery keys status page.
func (h *UserSecurityHandler) renderRecoveryPage(w http.ResponseWriter, r *http.Request, user *service.User) {
	hasMFA := h.totpService.HasTOTP(user.ID)

	type recoveryPageData struct {
		tmpl.Data
		HasMFA                bool
		RecoveryKeysRemaining int
	}

	var remaining int
	if hasMFA {
		remaining, _ = h.totpService.GetRemainingRecoveryKeyCount(user.ID)
	}

	data := recoveryPageData{
		Data:                  h.pageData(r, i18n.Tr(r, "pages.recovery_keys"), user),
		HasMFA:                hasMFA,
		RecoveryKeysRemaining: remaining,
	}
	h.renderer.Render(w, "template/user/security/recovery.tmpl", data)
}

// handleRecoveryAction handles recovery key regeneration
func (h *UserSecurityHandler) handleRecoveryAction(w http.ResponseWriter, r *http.Request, user *service.User) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "auth.invalid_form"), http.StatusBadRequest)
		return
	}

	action := strings.TrimSpace(r.FormValue("action"))

	switch action {
	case "regenerate":
		// Regenerate recovery keys (requires password confirmation)
		password := strings.TrimSpace(r.FormValue("password"))
		if password == "" {
			http.Error(w, i18n.Tr(r, "user_security.password_required_regenerate_keys"), http.StatusBadRequest)
			return
		}

		// Verify password
		if err := h.authService.VerifyPassword(user.ID, password); err != nil {
			http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
			return
		}

		// Check if user has 2FA enabled
		if !h.totpService.HasTOTP(user.ID) {
			http.Error(w, i18n.Tr(r, "user_security.totp_required_regenerate_keys"), http.StatusBadRequest)
			return
		}
		secret, err := h.totpService.GetTOTPSecretFor("user", user.ID)
		if err != nil || !h.totpService.VerifyTOTPCode(secret, strings.TrimSpace(r.FormValue("totp_code"))) {
			http.Error(w, i18n.Tr(r, "auth.invalid_credentials"), http.StatusUnauthorized)
			return
		}
		newKeys, err := h.totpService.RegenerateRecoveryKeysFor("user", user.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "user_security.recovery_keys_regenerate_failed"), http.StatusInternalServerError)
			return
		}

		// Show new recovery keys
		h.renderRecoveryKeys(w, r, user, newKeys, "")

	default:
		http.Error(w, i18n.Tr(r, "notifications.invalid_action"), http.StatusBadRequest)
	}
}
