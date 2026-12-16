package handler

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userEmailPageData struct {
	tmpl.Data
	AccountEmail         string
	AccountVerified      bool
	AccountPending       *string
	HasNotificationEmail bool
	NotificationEmail    string
	NotificationVerified bool
	NotificationPending  *string
	TwoFactorEnabled     bool
	CSRFToken            string
	Flash                tmpl.Flash
	UseAccountEmail      bool
}

func (h *UserHandler) EmailSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	settings, err := h.authService.GetUserEmailSettings(r.Context(), user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := userEmailPageData{Data: h.userPageData(r, i18n.Tr(r, "users.email_settings.title"), user), AccountEmail: settings.AccountEmail,
		AccountVerified: settings.AccountVerified, AccountPending: settings.PendingAccountEmail, NotificationVerified: settings.NotificationVerified,
		NotificationPending: settings.PendingNotificationEmail, TwoFactorEnabled: user.TOTPEnabled, UseAccountEmail: settings.UseAccountEmail}
	if settings.NotificationEmail != nil {
		data.HasNotificationEmail = true
		data.NotificationEmail = *settings.NotificationEmail
	}
	data.CSRFToken = csrfTokenFromRequest(r)
	h.renderer.Render(w, "template/user/email.tmpl", data)
}

func (h *UserHandler) ChangeAccountEmail(w http.ResponseWriter, r *http.Request) {
	h.changeUserEmail(w, r, "account")
}

func (h *UserHandler) ChangeNotificationEmail(w http.ResponseWriter, r *http.Request) {
	h.changeUserEmail(w, r, "notification")
}

func (h *UserHandler) changeUserEmail(w http.ResponseWriter, r *http.Request, purpose string) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if h.authService.VerifyPassword(user.ID, r.PostFormValue("current_password")) != nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if purpose == "account" && user.TOTPEnabled {
		secret, err := h.totpService.GetTOTPSecretFor("user", user.ID)
		if err != nil || !h.totpService.VerifyTOTPCode(secret, strings.TrimSpace(r.PostFormValue("totp_code"))) {
			http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
			return
		}
	}
	verified := h.cfg.Server.Users.Registration.RequireEmailVerification && h.emailService != nil && h.emailService.SMTPConfigured()
	token, err := h.authService.RequestUserEmailChange(r.Context(), user.ID, purpose, r.PostFormValue("email"), verified)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.invalid_email"), http.StatusUnprocessableEntity)
		return
	}
	if verified {
		link := strings.TrimRight(config.RequestBaseURL(r, h.cfg.Server.BaseURL), "/") + "/server/auth/verify/" + url.PathEscape(token)
		address := strings.TrimSpace(r.PostFormValue("email"))
		if err := h.emailService.SendEmailVerification(address, link, requestTimestamp(r, time.Now())); err != nil {
			http.Error(w, i18n.Tr(r, "errors.maintenance_mode"), http.StatusServiceUnavailable)
			return
		}
	}
	http.Redirect(w, r, "/users/settings/email", http.StatusSeeOther)
}

func (h *UserHandler) RemoveNotificationEmail(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := h.authService.RemoveUserNotificationEmail(r.Context(), user.ID); err != nil && !errors.Is(err, service.ErrUserEmailNotFound) {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/settings/email", http.StatusSeeOther)
}

func (h *UserHandler) UseAccountEmail(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if err := h.authService.SetUseAccountEmail(r.Context(), user.ID, r.PostFormValue("use_account_email") == "on"); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/settings/email", http.StatusSeeOther)
}
