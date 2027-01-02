package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type adminEmailRequest struct {
	Kind            string `json:"kind"`
	Email           string `json:"email"`
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
	RecoveryKey     string `json:"recovery_key"`
}

func (h *AdminHandler) AdminSelfEmail(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if !h.isAdminAPIRequest(r) {
			http.Redirect(w, r, h.basePath()+"/"+url.PathEscape(admin.Username)+"/profile", http.StatusSeeOther)
			return
		}
		notificationEmail, err := h.adminNotificationEmail(r.Context(), admin.ID)
		if err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"account_email": admin.Email, "notification_email": notificationEmail})
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	var in adminEmailRequest
	if h.isAdminAPIRequest(r) {
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	} else if r.ParseForm() != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	} else {
		in.Kind, in.Email = r.FormValue("kind"), r.FormValue("email")
		in.CurrentPassword, in.Code, in.RecoveryKey = r.FormValue("current_password"), r.FormValue("code"), r.FormValue("recovery_key")
	}
	in.Kind, in.Email = strings.TrimSpace(in.Kind), strings.TrimSpace(in.Email)
	if in.Email != "" || in.Kind == "account" {
		parsed, err := mail.ParseAddress(in.Email)
		if err != nil || parsed.Address != in.Email || len(in.Email) > 254 {
			h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.invalid_email"))
			return
		}
	}
	switch in.Kind {
	case "account":
		if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, in.CurrentPassword); err != nil || !h.verifyAdminCurrentFactor(admin, in.Code, in.RecoveryKey) {
			h.respondAdminSelfError(w, r, http.StatusUnauthorized, i18n.Tr(r, "auth.invalid_credentials"))
			return
		}
		requiresVerification := h.requiresAdminEmailVerification()
		if requiresVerification {
			if h.emailService == nil || !h.emailService.SMTPConfigured() {
				h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, i18n.Tr(r, "auth.email_unavailable"))
				return
			}
			if err := h.startAdminEmailVerification(r, admin.ID, in.Email, "account"); err != nil {
				if errors.Is(err, errAdminEmailTaken) {
					h.respondAdminSelfError(w, r, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
				} else {
					h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				}
				return
			}
		} else if err := h.updateAdminEmail(r.Context(), admin.ID, in.Email); err != nil {
			h.respondAdminSelfError(w, r, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		h.recordAudit(r, &admin.ID, "admin_email_change_requested", "admin:"+admin.Username, "account_email")
	case "notification":
		if in.Email == "" {
			if err := h.setAdminNotificationEmail(r.Context(), admin.ID, ""); err != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
		} else if h.requiresAdminEmailVerification() {
			if err := h.startAdminEmailVerification(r, admin.ID, in.Email, "notification"); err != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
		} else if err := h.setAdminNotificationEmail(r.Context(), admin.ID, in.Email); err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		h.recordAudit(r, &admin.ID, "admin_notification_email_changed", "admin:"+admin.Username, "self_service=true")
	default:
		h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"updated": true, "verification_required": h.requiresAdminEmailVerification()})
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+url.PathEscape(admin.Username)+"/profile?saved=1", http.StatusSeeOther)
}

var errAdminEmailTaken = errors.New("admin email already in use")

func (h *AdminHandler) startAdminEmailVerification(r *http.Request, adminID int64, email, kind string) error {
	token, err := h.authService.RequestAdminEmailChange(r.Context(), adminID, kind, email, true)
	if err != nil {
		if errors.Is(err, service.ErrUserEmailConflict) {
			return errAdminEmailTaken
		}
		return err
	}
	link := requestBaseURL(r, h.cfg) + "/server/auth/verify/" + url.PathEscape(token)
	if err := h.emailService.SendEmailVerification(email, link, requestTimestamp(r, time.Now())); err != nil {
		if cleanupErr := h.authService.CancelEmailVerification(r.Context(), token); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return err
	}
	h.recordAudit(r, &adminID, "audit.email_verification_token_issued", "admin_email", "kind="+kind)
	return nil
}

func (h *AdminHandler) requiresAdminEmailVerification() bool {
	return h.cfg != nil && h.cfg.Server.Users.Registration.RequireEmailVerification && h.emailService != nil && h.emailService.SMTPConfigured()
}

func (h *AdminHandler) updateAdminEmail(ctx context.Context, adminID int64, email string) error {
	_, err := h.authService.RequestAdminEmailChange(ctx, adminID, "account", email, false)
	return err
}

func (h *AdminHandler) adminNotificationEmail(ctx context.Context, adminID int64) (string, error) {
	var email string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := h.store.UsersDB.QueryRowContext(queryCtx, `SELECT COALESCE(notification_email,'') FROM admins WHERE id=?`, adminID).Scan(&email)
	return email, err
}

func (h *AdminHandler) setAdminNotificationEmail(ctx context.Context, adminID int64, email string) error {
	if email == "" {
		return h.authService.ClearAdminNotificationEmail(ctx, adminID)
	}
	_, err := h.authService.RequestAdminEmailChange(ctx, adminID, "notification", email, false)
	return err
}
