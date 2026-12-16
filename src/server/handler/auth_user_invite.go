package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userInvitePageData struct {
	tmpl.Data
	Username string
	Token    string
	Action   string
	Error    string
}

type adminInvitePageData struct {
	tmpl.Data
	Token       string
	Action      string
	Username    string
	Email       string
	Error       string
	PasswordMin int
}

// UserInvitePage renders the password setup form for a valid username-bound invite.
func (h *AuthUserHandler) UserInvitePage(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if !h.cfg.Server.Users.Registration.InviteAcceptanceAllowed() || h.inviteService == nil {
		http.NotFound(w, r)
		return
	}
	invite, err := h.inviteService.ValidateInvite(r.Context(), token, service.InviteKindUserRegistration)
	if err != nil || invite.Username == "" {
		http.NotFound(w, r)
		return
	}
	h.renderUserInvitePage(w, r, invite.Username, token, "")
}

func (h *AuthUserHandler) renderUserInvitePage(w http.ResponseWriter, r *http.Request, username, token, message string) {
	data := userInvitePageData{
		Data:     newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil),
		Username: username, Token: token,
		Action: "/server/auth/invite/user/" + token, Error: message,
	}
	h.renderer.Render(w, "template/auth/invite_user.tmpl", data)
}

// CompleteUserInviteWeb completes a username-bound invite without JavaScript.
func (h *AuthUserHandler) CompleteUserInviteWeb(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if !h.cfg.Server.Users.Registration.InviteAcceptanceAllowed() {
		http.NotFound(w, r)
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	user, pending, err := h.completeUserInvite(r, token, email, password)
	if err != nil {
		h.renderUserInvitePage(w, r, "", token, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	if pending {
		http.Redirect(w, r, "/server/auth/login?verification=pending", http.StatusSeeOther)
		return
	}
	_ = user
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

// APIValidateUserInvite validates a user invite token and exposes its fixed username.
func (h *AuthUserHandler) APIValidateUserInvite(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if !h.cfg.Server.Users.Registration.InviteAcceptanceAllowed() || h.inviteService == nil {
		respondError(w, http.StatusNotFound, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	invite, err := h.inviteService.ValidateInvite(r.Context(), token, service.InviteKindUserRegistration)
	if err != nil || invite.Username == "" {
		respondError(w, http.StatusNotFound, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt})
}

// APIValidateAdminInvite reports whether a Server Admin invitation can be used.
func (h *AuthUserHandler) APIValidateAdminInvite(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if h.inviteService == nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	invite, err := h.inviteService.ValidateInvite(r.Context(), token, service.InviteKindAdminRegistration)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"valid": true, "expires_at": invite.ExpiresAt.UTC()})
}

// AdminInvitePage accepts a valid Server Admin invite without JavaScript.
func (h *AuthUserHandler) AdminInvitePage(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if h.inviteService == nil {
		http.NotFound(w, r)
		return
	}
	if _, err := h.inviteService.ValidateInvite(r.Context(), token, service.InviteKindAdminRegistration); err != nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		h.renderAdminInvitePage(w, r, token, "", "", "")
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.renderAdminInvitePage(w, r, token, "", "", i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	lang := i18n.LangFromContext(r.Context())
	if reason := NewSetupHandler(h.authService, h.cfg, "").validatePassword(password, lang); reason != "" {
		h.renderAdminInvitePage(w, r, token, username, email, reason)
		return
	}
	admin, err := h.authService.CompleteAdminInvite(r.Context(), h.inviteService, token, username, email, password)
	if err != nil {
		h.renderAdminInvitePage(w, r, token, username, email, i18n.T(lang, "auth.registration_failed"))
		return
	}
	if h.adminHandler != nil {
		h.recordCreatedAdmin(r, admin)
		h.adminHandler.recordAudit(r, nil, "audit.admin_invite_token_consumed", "admin:"+fmt.Sprint(admin.ID), "")
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func (h *AuthUserHandler) recordCreatedAdmin(r *http.Request, admin *service.Admin) {
	if h.adminHandler == nil || admin == nil {
		return
	}
	var actorID *int64
	createdBy := "system"
	if admin.InvitedByAdminID > 0 {
		actorID = &admin.InvitedByAdminID
		createdBy = h.adminHandler.auditAdminUsername(r, actorID)
	}
	details := "admin_username=" + admin.Username + ";created_by=" + createdBy
	h.adminHandler.recordAudit(r, actorID, "admin.created", "admin:"+fmt.Sprint(admin.ID), details)
}

func (h *AuthUserHandler) renderAdminInvitePage(w http.ResponseWriter, r *http.Request, token, username, email, message string) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	policy := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	minLength := policy.MinLength
	if minLength < 1 {
		minLength = 8
	}
	data := adminInvitePageData{
		Data:  newPageData(h.cfg, r, i18n.T(lang, "admin.admins.invite_title"), nil),
		Token: token, Action: "/server/auth/invite/server/" + token,
		Username: username, Email: email, Error: message, PasswordMin: minLength,
	}
	h.renderer.Render(w, "template/auth/invite_admin.tmpl", data)
}

// APICompleteAdminInvite completes a Server Admin invitation without issuing
// or returning an API token; the new admin can create one after login.
func (h *AuthUserHandler) APICompleteAdminInvite(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	lang := i18n.LangFromContext(r.Context())
	if reason := NewSetupHandler(h.authService, h.cfg, "").validatePassword(request.Password, lang); reason != "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	admin, err := h.authService.CompleteAdminInvite(r.Context(), h.inviteService, chi.URLParam(r, "token"), request.Username, request.Email, request.Password)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInviteInvalid), errors.Is(err, service.ErrInviteKindMismatch):
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		case errors.Is(err, service.ErrInviteExpired), errors.Is(err, service.ErrInviteUsed), errors.Is(err, service.ErrInviteRevoked), errors.Is(err, service.ErrAdminInviteConflict):
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
		default:
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		}
		return
	}
	if h.adminHandler != nil {
		h.recordCreatedAdmin(r, admin)
		h.adminHandler.recordAudit(r, nil, "audit.admin_invite_token_consumed", "admin:"+fmt.Sprint(admin.ID), "")
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"admin":  map[string]string{"username": admin.Username, "email": maskInviteEmail(admin.Email)},
		"status": "active",
	})
}

// APICompleteUserInvite completes an invite using email and password.
func (h *AuthUserHandler) APICompleteUserInvite(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	var request struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	user, pending, err := h.completeUserInvite(r, chi.URLParam(r, "token"), request.Email, request.Password)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	status := "active"
	if pending {
		status = "pending_verification"
	}
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id": fmt.Sprintf("%d", user.ID), "username": user.Username,
		"email": maskInviteEmail(user.Email), "status": status,
	})
}

// APIVerifyUserEmail consumes an email verification token sent by the server.
func (h *AuthUserHandler) APIVerifyUserEmail(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var request struct {
		Token string `json:"token"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if strings.TrimSpace(request.Token) == "" {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", i18n.Tr(r, "errors.token_invalid"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	userID, err := h.authService.VerifyUserEmail(r.Context(), request.Token)
	if err != nil {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", i18n.Tr(r, "errors.token_invalid"))
		return
	}
	h.recordVerifiedUserEmail(r, userID)
	if h.adminHandler != nil {
		h.adminHandler.recordAudit(r, nil, "audit.email_verification_token_consumed", "user:"+fmt.Sprint(userID), "kind=registration")
	}
	respondJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func (h *AuthUserHandler) completeUserInvite(r *http.Request, token, email, password string) (*service.User, bool, error) {
	if !h.cfg.Server.Users.Registration.InviteAcceptanceAllowed() {
		return nil, false, service.ErrInviteInvalid
	}
	pending := h.cfg.Server.Users.Registration.RequireEmailVerification && h.emailService != nil && h.emailService.SMTPConfigured()
	user, err := h.authService.CompleteUserInvite(r.Context(), h.inviteService, token, email, password, pending)
	if err != nil {
		return nil, false, err
	}
	if h.adminHandler != nil {
		recordUserEvent(r, h.adminHandler.auditService, user.ID, "user.registered", "user:"+fmt.Sprint(user.ID), "registration_method=invite")
	}
	if pending {
		verificationToken, _, err := h.authService.CreateUserEmailVerification(r.Context(), user.ID, user.Email, 48*time.Hour)
		if err != nil {
			return nil, true, err
		}
		if h.adminHandler != nil {
			h.adminHandler.recordAudit(r, nil, "audit.email_verification_token_issued", "user:"+fmt.Sprint(user.ID), "kind=registration")
		}
		link := requestBaseURL(r, h.cfg) + "/server/auth/verify/" + verificationToken
		if err := h.emailService.SendEmailVerification(user.Email, link, requestTimestamp(r, time.Now())); err != nil {
			if activateErr := h.authService.ActivateUserAfterVerificationDeliveryFailure(r.Context(), user.ID); activateErr != nil {
				return nil, true, activateErr
			}
			log.Printf("[auth] email verification delivery failed for invited user id %d; account activated", user.ID)
			pending = false
		}
	}
	if h.adminHandler != nil {
		h.adminHandler.recordAudit(r, nil, "audit.user_invite_token_consumed", "user:"+fmt.Sprint(user.ID), "")
	}
	return user, pending, nil
}

func maskInviteEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" {
		return "***"
	}
	local := []rune(parts[0])
	return string(local[0]) + "***@" + parts[1]
}

// VerifyUserEmail consumes a user email verification link.
func (h *AuthUserHandler) VerifyUserEmail(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	token := chi.URLParam(r, "token")
	if !h.cfg.Server.Users.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		invalid := h.authService.ValidateUserEmailVerification(r.Context(), token) != nil
		data := struct {
			tmpl.Data
			Action, CSRFToken string
			InvalidToken      bool
		}{
			Data:   newPageData(h.cfg, r, i18n.Tr(r, "auth.email_verification_title"), nil),
			Action: "/server/auth/verify/" + token, CSRFToken: csrfTokenFromRequest(r), InvalidToken: invalid,
		}
		h.renderer.Render(w, "template/auth/verify_email.tmpl", data)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	userID, err := h.authService.VerifyUserEmail(r.Context(), token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.recordVerifiedUserEmail(r, userID)
	if h.adminHandler != nil {
		h.adminHandler.recordAudit(r, nil, "audit.email_verification_token_consumed", "user:"+fmt.Sprint(userID), "kind=registration")
	}
	http.Redirect(w, r, "/server/auth/login?verification=complete", http.StatusSeeOther)
}

func (h *AuthUserHandler) recordVerifiedUserEmail(r *http.Request, userID int64) {
	if h.adminHandler == nil {
		return
	}
	user, err := h.authService.GetUserByID(r.Context(), userID)
	if err != nil {
		log.Printf("[audit] unable to resolve verified user email: %v", err)
		return
	}
	recordUserEvent(r, h.adminHandler.auditService, userID, "user.email_verified", "user:"+fmt.Sprint(userID), "email="+maskInviteEmail(user.Email))
}
