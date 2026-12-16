package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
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
	if _, err := h.store.UsersDB.ExecContext(r.Context(), `CREATE TABLE IF NOT EXISTS admin_email_changes (admin_id INTEGER NOT NULL, kind TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(admin_id,kind))`); err != nil {
		return err
	}
	if kind == "account" {
		var count int
		if err := h.store.UsersDB.QueryRowContext(r.Context(), `SELECT COUNT(1) FROM admins WHERE lower(email)=lower(?) AND id<>?`, email, adminID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return errAdminEmailTaken
		}
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(tokenBytes[:])
	hash := sha256.Sum256([]byte(token))
	_, err := h.store.UsersDB.ExecContext(r.Context(), `INSERT INTO admin_email_changes (admin_id,kind,token_hash,email,expires_at) VALUES (?,?,?,?,?) ON CONFLICT(admin_id,kind) DO UPDATE SET token_hash=excluded.token_hash,email=excluded.email,expires_at=excluded.expires_at`, adminID, kind, hex.EncodeToString(hash[:]), email, time.Now().Add(48*time.Hour).Unix())
	if err != nil {
		return err
	}
	link := requestBaseURL(r, h.cfg) + "/server/auth/admin-email/verify?token=" + url.QueryEscape(token)
	if err := h.emailService.SendEmailVerification(email, link, requestTimestamp(r, time.Now())); err != nil {
		_, _ = h.store.UsersDB.ExecContext(r.Context(), `DELETE FROM admin_email_changes WHERE admin_id=? AND kind=? AND token_hash=?`, adminID, kind, hex.EncodeToString(hash[:]))
		return err
	}
	h.recordAudit(r, &adminID, "audit.email_verification_token_issued", "admin_email", "kind="+kind)
	return nil
}

func (h *AdminHandler) VerifyAdminEmail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if _, err := h.store.UsersDB.ExecContext(r.Context(), `CREATE TABLE IF NOT EXISTS admin_email_changes (admin_id INTEGER NOT NULL, kind TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(admin_id,kind))`); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if len(token) != 64 {
		http.Error(w, i18n.Tr(r, "auth.email_verification_invalid"), http.StatusBadRequest)
		return
	}
	hash := sha256.Sum256([]byte(token))
	var adminID int64
	var kind, email string
	invalidLink := errors.New("invalid email verification link")
	invalidKind := errors.New("invalid email verification kind")
	duplicateEmail := errors.New("email address is already in use")
	writeErr := h.store.WriteUsers(r.Context(), func(tx *sql.Tx) error {
		var expires int64
		if err := tx.QueryRowContext(r.Context(), `SELECT admin_id,kind,email,expires_at FROM admin_email_changes WHERE token_hash=?`, hex.EncodeToString(hash[:])).Scan(&adminID, &kind, &email, &expires); err != nil || expires < time.Now().Unix() {
			return invalidLink
		}
		switch kind {
		case "account":
			if _, err := tx.ExecContext(r.Context(), `UPDATE admins SET email=? WHERE id=?`, email, adminID); err != nil {
				return duplicateEmail
			}
		case "notification":
			if _, err := tx.ExecContext(r.Context(), `CREATE TABLE IF NOT EXISTS admin_notification_emails (admin_id INTEGER PRIMARY KEY, email TEXT NOT NULL DEFAULT '')`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), `INSERT INTO admin_notification_emails (admin_id,email) VALUES (?,?) ON CONFLICT(admin_id) DO UPDATE SET email=excluded.email`, adminID, email); err != nil {
				return err
			}
		default:
			return invalidKind
		}
		_, err := tx.ExecContext(r.Context(), `DELETE FROM admin_email_changes WHERE admin_id=? AND kind=?`, adminID, kind)
		return err
	})
	if writeErr != nil {
		if errors.Is(writeErr, invalidLink) {
			http.Error(w, i18n.Tr(r, "auth.email_verification_invalid"), http.StatusBadRequest)
		} else if errors.Is(writeErr, invalidKind) {
			http.Error(w, i18n.Tr(r, "auth.email_verification_invalid"), http.StatusBadRequest)
		} else if errors.Is(writeErr, duplicateEmail) {
			http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
		} else {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		}
		return
	}
	h.recordAudit(r, &adminID, "audit.email_verification_token_consumed", "admin_email", "kind="+kind)
	h.recordAudit(r, &adminID, "admin_email_changed", "admin", "verified=true")
	path := "/server/auth/login?email_verified=1"
	if h.cfg != nil {
		path = config.PathWithBaseURL(r, h.cfg.Server.BaseURL, path)
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (h *AdminHandler) requiresAdminEmailVerification() bool {
	return h.cfg != nil && h.cfg.Server.Users.Registration.RequireEmailVerification && h.emailService != nil && h.emailService.SMTPConfigured()
}

func (h *AdminHandler) updateAdminEmail(ctx context.Context, adminID int64, email string) error {
	_, err := h.store.UsersDB.ExecContext(ctx, `UPDATE admins SET email=? WHERE id=?`, email, adminID)
	return err
}

func (h *AdminHandler) adminNotificationEmail(ctx context.Context, adminID int64) (string, error) {
	if _, err := h.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS admin_notification_emails (admin_id INTEGER PRIMARY KEY, email TEXT NOT NULL DEFAULT '')`); err != nil {
		return "", err
	}
	var email string
	err := h.store.UsersDB.QueryRowContext(ctx, `SELECT email FROM admin_notification_emails WHERE admin_id=?`, adminID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return email, err
}

func (h *AdminHandler) setAdminNotificationEmail(ctx context.Context, adminID int64, email string) error {
	if _, err := h.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS admin_notification_emails (admin_id INTEGER PRIMARY KEY, email TEXT NOT NULL DEFAULT '')`); err != nil {
		return err
	}
	_, err := h.store.UsersDB.ExecContext(ctx, `INSERT INTO admin_notification_emails (admin_id,email) VALUES (?,?) ON CONFLICT(admin_id) DO UPDATE SET email=excluded.email`, adminID, email)
	return err
}
