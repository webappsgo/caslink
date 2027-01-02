package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userActivationPageData struct {
	tmpl.Data
	Token       string
	Action      string
	Error       string
	PasswordMin int
}

// UserActivationPage validates a direct-user activation token without using it.
func (h *AuthUserHandler) UserActivationPage(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if err := h.authService.ValidateUserActivationToken(r.Context(), token); err != nil {
		http.NotFound(w, r)
		return
	}
	policy := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	minLength := policy.MinLength
	if minLength < 1 {
		minLength = 8
	}
	data := userActivationPageData{
		Data:  newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.set_new_password"), nil),
		Token: token, Action: "/server/auth/activate/" + token, PasswordMin: minLength,
	}
	data.CSRFToken = csrfTokenFromRequest(r)
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "auth.activation_renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	h.renderer.Render(w, "template/auth/activate_user.tmpl", data)
}

// CompleteUserActivationWeb sets the password and consumes the activation
// token atomically. The token remains valid when password policy rejects input.
func (h *AuthUserHandler) CompleteUserActivationWeb(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "auth.activation_invalid"), http.StatusBadRequest)
		return
	}
	for key, values := range r.PostForm {
		if key != "password" && key != "confirm_password" && key != "csrf_token" || len(values) != 1 {
			h.renderActivationPage(w, r, token, i18n.Tr(r, "auth.activation_invalid"), http.StatusBadRequest)
			return
		}
	}
	password := r.PostFormValue("password")
	if password != r.PostFormValue("confirm_password") {
		h.renderActivationPage(w, r, token, i18n.T(i18n.LangFromContext(r.Context()), "auth.password_mismatch"), http.StatusUnprocessableEntity)
		return
	}
	if reason := NewSetupHandler(h.authService, h.cfg, "").validatePassword(password, i18n.LangFromContext(r.Context())); reason != "" {
		h.renderActivationPage(w, r, token, reason, http.StatusUnprocessableEntity)
		return
	}
	err := h.authService.ActivateUser(r.Context(), token, password)
	if errors.Is(err, service.ErrInvalidActivation) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "auth.activation_failed"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func (h *AuthUserHandler) renderActivationPage(w http.ResponseWriter, r *http.Request, token, message string, status int) {
	if err := h.authService.ValidateUserActivationToken(r.Context(), token); err != nil {
		http.NotFound(w, r)
		return
	}
	policy := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	minLength := policy.MinLength
	if minLength < 1 {
		minLength = 8
	}
	data := userActivationPageData{
		Data:  newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.set_new_password"), nil),
		Token: token, Action: "/server/auth/activate/" + token, Error: message, PasswordMin: minLength,
	}
	data.CSRFToken = csrfTokenFromRequest(r)
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "auth.activation_renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	h.renderer.Render(w, "template/auth/activate_user.tmpl", data)
}

// APIValidateUserActivation validates a direct activation token without
// consuming it and returns the same generic 404 for invalid tokens.
func (h *AuthUserHandler) APIValidateUserActivation(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	if err := h.authService.ValidateUserActivationToken(r.Context(), chi.URLParam(r, "token")); err != nil {
		respondErrorCode(w, http.StatusNotFound, "INVALID_ACTIVATION", i18n.Tr(r, "auth.activation_invalid"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"valid": true})
}

// APIActivateUser sets the account password and consumes its token atomically.
func (h *AuthUserHandler) APIActivateUser(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Password        string          `json:"password"`
		ConfirmPassword json.RawMessage `json:"confirm_password"`
	}
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.activation_invalid"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.activation_invalid"))
		return
	}
	if request.ConfirmPassword != nil && !passwordConfirmationMatches(request.ConfirmPassword, request.Password) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "auth.password_mismatch"))
		return
	}
	if reason := NewSetupHandler(h.authService, h.cfg, "").validatePassword(request.Password, i18n.LangFromContext(r.Context())); reason != "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "auth.activation_invalid"))
		return
	}
	err := h.authService.ActivateUser(r.Context(), chi.URLParam(r, "token"), request.Password)
	if errors.Is(err, service.ErrInvalidActivation) {
		respondErrorCode(w, http.StatusNotFound, "INVALID_ACTIVATION", i18n.Tr(r, "auth.activation_invalid"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "auth.activation_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "active"})
}
