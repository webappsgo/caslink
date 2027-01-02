package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// PasswordHandler handles password reset operations
type PasswordHandler struct {
	authService  *service.AuthService
	auditService *service.AuditService
	emailService *service.EmailService
	renderer     *tmpl.Renderer
	cfg          *config.ServerConfig
}

func passwordConfirmationMatches(raw json.RawMessage, password string) bool {
	if raw == nil {
		return true
	}
	var confirmation string
	return json.Unmarshal(raw, &confirmation) == nil && confirmation == password
}

func (h *PasswordHandler) SetAuditService(auditService *service.AuditService) {
	h.auditService = auditService
}

// NewPasswordHandler creates a new password handler
func NewPasswordHandler(
	authService *service.AuthService,
	emailService *service.EmailService,
	renderer *tmpl.Renderer,
	cfg *config.ServerConfig,
) *PasswordHandler {
	return &PasswordHandler{
		authService:  authService,
		emailService: emailService,
		renderer:     renderer,
		cfg:          cfg,
	}
}

// ForgotPasswordPage renders the password reset request page
func (h *PasswordHandler) ForgotPasswordPage(w http.ResponseWriter, r *http.Request) {
	if !h.emailService.SMTPConfigured() {
		// forgot.tmpl unconditionally references .Success and .Email, so
		// this struct must carry the same fields as the normal-path struct
		// below or template execution fails outright (500).
		data := struct {
			tmpl.Data
			Error   string
			Email   string
			Success bool
		}{
			Data:  newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_password"), nil),
			Error: i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_email_unavailable"),
		}
		h.renderer.Render(w, "template/auth/forgot.tmpl", data)
		return
	}

	data := struct {
		tmpl.Data
		Error   string
		Email   string
		Success bool
	}{
		Data: newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_password"), nil),
	}
	h.renderer.Render(w, "template/auth/forgot.tmpl", data)
}

// ForgotPassword handles password reset request (JSON and form)
func (h *PasswordHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	recordAnonymousUserEvent(r, h.auditService, "user.password_reset_requested", "password_reset", "")

	if !h.emailService.SMTPConfigured() {
		if isForm {
			http.Redirect(w, r, "/server/auth/password/forgot", http.StatusSeeOther)
			return
		}
		respondError(w, http.StatusServiceUnavailable, i18n.T(i18n.LangFromContext(r.Context()), "auth.email_unavailable"))
		return
	}
	var email string
	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_form"), http.StatusBadRequest)
			return
		}
		email = r.PostFormValue("email")
	} else {
		var req struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_request_body"))
			return
		}
		email = req.Email
	}
	token, _ := h.authService.CreatePasswordResetToken(ctx, email, "user")
	if token != "" {
		resetLink := requestBaseURL(r, h.cfg) + "/server/auth/password/reset/" + url.PathEscape(token)
		clientIP := realClientIP(r)
		_ = h.emailService.SendPasswordReset(email, resetLink, clientIP, requestTimestamp(r, time.Now()))
	}

	if isForm {
		data := struct {
			tmpl.Data
			Error   string
			Email   string
			Success bool
		}{
			Data:    newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_password"), nil),
			Email:   email,
			Success: true,
		}
		h.renderer.Render(w, "template/auth/forgot.tmpl", data)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{
		"message": i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_requested"),
	})
}

// ForgotUsernamePage renders the username reminder request form.
func (h *PasswordHandler) ForgotUsernamePage(w http.ResponseWriter, r *http.Request) {
	data := struct {
		tmpl.Data
		Email   string
		Success bool
	}{Data: newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.forgot_username"), nil)}
	h.renderer.Render(w, "template/auth/username_forgot.tmpl", data)
}

// ForgotUsername accepts a username reminder request without revealing whether
// the submitted email belongs to a verified account.
func (h *PasswordHandler) ForgotUsername(w http.ResponseWriter, r *http.Request) {
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	var email string
	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_form"), http.StatusBadRequest)
			return
		}
		email = strings.TrimSpace(r.PostFormValue("email"))
	} else {
		var req struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_request_body"))
			return
		}
		email = strings.TrimSpace(req.Email)
	}
	if email != "" {
		user, err := h.authService.GetUserByIdentifier(r.Context(), email)
		if err == nil && user.EmailVerified && strings.EqualFold(user.Email, email) && h.emailService.SMTPConfigured() {
			_ = h.emailService.SendUsernameReminder(user.Email, user.Username, requestTimestamp(r, time.Now()))
		}
	}
	message := i18n.T(i18n.LangFromContext(r.Context()), "auth.username_reminder_requested")
	if isForm {
		data := struct {
			tmpl.Data
			Email   string
			Success bool
		}{Data: newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.forgot_username"), nil), Email: email, Success: true}
		h.renderer.Render(w, "template/auth/username_forgot.tmpl", data)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = jsonutil.Write(w, map[string]string{"message": message})
}

// ResetPasswordPage renders the password reset form
func (h *PasswordHandler) ResetPasswordPage(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")

	_, _, tokenErr := h.authService.ValidatePasswordResetToken(r.Context(), token)

	data := struct {
		tmpl.Data
		Error        string
		Token        string
		InvalidToken bool
	}{
		Data:         newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.set_new_password"), nil),
		Token:        token,
		InvalidToken: tokenErr != nil,
	}
	h.renderer.Render(w, "template/auth/reset.tmpl", data)
}

// ResetPassword handles password reset with token (JSON and form)
func (h *PasswordHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	ctx := r.Context()
	token := chi.URLParam(r, "token")
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")

	var password, passwordConfirm string
	confirmationProvided := isForm
	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_form"), http.StatusBadRequest)
			return
		}
		password = r.PostFormValue("password")
		passwordConfirm = r.PostFormValue("confirm_password")
	} else {
		var req struct {
			Token           string          `json:"token"`
			Password        string          `json:"password"`
			ConfirmPassword json.RawMessage `json:"confirm_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_request_body"))
			return
		}
		if token == "" {
			token = req.Token
		}
		password = req.Password
		if req.ConfirmPassword != nil {
			confirmationProvided = true
			passwordConfirm = ""
			if passwordConfirmationMatches(req.ConfirmPassword, password) {
				passwordConfirm = password
			}
		}
	}

	renderErr := func(msg string, invalidToken bool) {
		data := struct {
			tmpl.Data
			Error        string
			Token        string
			InvalidToken bool
		}{
			Data:         newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.set_new_password"), nil),
			Error:        msg,
			Token:        token,
			InvalidToken: invalidToken,
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderer.Render(w, "template/auth/reset.tmpl", data)
	}

	if confirmationProvided && password != passwordConfirm {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.password_mismatch"), false)
			return
		}
		respondError(w, http.StatusUnprocessableEntity, i18n.T(i18n.LangFromContext(r.Context()), "auth.password_mismatch"))
		return
	}
	if len(password) < 8 {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.password_min_length"), false)
			return
		}
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.password_min_length"))
		return
	}

	userID, _, err := h.authService.ValidatePasswordResetToken(ctx, token)
	if err != nil {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_link_invalid_form"), true)
			return
		}
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_token_invalid"))
		return
	}
	if err := h.authService.ResetPassword(ctx, token, password); err != nil {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_link_invalid_form"), true)
			return
		}
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.reset_token_invalid"))
		return
	}
	recordUserEvent(r, h.auditService, userID, "user.password_reset_completed", "user:"+strconv.FormatInt(userID, 10), "")
	recordUserEvent(r, h.auditService, userID, "user.password_changed", "user:"+strconv.FormatInt(userID, 10), "method=reset_link")

	if isForm {
		http.Redirect(w, r, "/server/auth/login?reset=1", http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": i18n.T(i18n.LangFromContext(r.Context()), "auth.password_reset_success"),
	})
}
