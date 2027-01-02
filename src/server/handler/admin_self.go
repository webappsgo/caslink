package handler

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/validate"
)

var adminNotificationKeys = []string{"ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "update_available", "disk_low", "backup_complete", "backup_failed", "scheduler_error", "scheduler_manual_run", "admin_login", "admin_logout"}

type adminNotificationRow struct {
	Key      string
	LabelKey string
	WebUI    bool
	Email    bool
}

func adminNotificationRows(prefs service.AdminNotificationPreferences) []adminNotificationRow {
	labels := map[string]string{
		"ssl_expiring": "notifications.ssl_expiring", "ssl_renewed": "notifications.ssl_renewed", "ssl_renewal_failed": "notifications.ssl_renewal_failed", "update_available": "notifications.update_available",
		"disk_low": "notifications.disk_space_low", "backup_complete": "notifications.backup_completed", "backup_failed": "notifications.backup_failed",
		"scheduler_error": "notifications.task_failed", "scheduler_manual_run": "notifications.task_triggered", "admin_login": "notifications.admin_logged_in", "admin_logout": "notifications.admin_logged_out",
	}
	rows := make([]adminNotificationRow, 0, len(labels))
	for _, key := range adminNotificationKeys {
		if label, ok := labels[key]; ok {
			rows = append(rows, adminNotificationRow{Key: key, LabelKey: label, WebUI: prefs.WebUI[key], Email: prefs.Email[key]})
		}
	}
	return rows
}

func (h *AdminHandler) isAdminAPIRequest(r *http.Request) bool {
	apiBase := "/api/v1"
	if h.cfg != nil {
		apiBase = h.cfg.Server.APIBasePath()
	}
	return strings.HasPrefix(r.URL.Path, apiBase+"/")
}

func (h *AdminHandler) selfAdmin(w http.ResponseWriter, r *http.Request) (*service.Admin, bool) {
	want := strings.TrimSpace(chi.URLParam(r, "admin_username"))
	if want == "" {
		want = strings.TrimSpace(chi.URLParam(r, "username"))
	}
	if admin := h.getAdminFromSession(r); admin != nil {
		if strings.EqualFold(admin.Username, want) {
			return admin, true
		}
		http.NotFound(w, r)
		return nil, false
	}
	rec, ok := getBearerFromRequest(r)
	if !ok || rec == nil || !strings.EqualFold(rec.OwnerType, "admin") {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return nil, false
	}
	var admin service.Admin
	var last sql.NullTime
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	err := h.store.UsersDB.QueryRowContext(ctx, `SELECT id, username, email, is_primary, CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type='admin' AND t.user_id=admins.id AND t.state='active') THEN 1 ELSE 0 END, created_at, last_login FROM admins WHERE id = ?`, rec.OwnerID).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.IsPrimary, &admin.TOTPEnabled, &admin.CreatedAt, &last)
	if err != nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return nil, false
	}
	if last.Valid {
		admin.LastLogin = &last.Time
	}
	if !strings.EqualFold(admin.Username, want) {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return nil, false
	}
	return &admin, true
}

// AdminSelfReauthenticationPasskeyChallenge issues a short-lived assertion
// challenge bound to the signed-in admin and the current session or API token.
func (h *AdminHandler) AdminSelfReauthenticationPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	fingerprint, fingerprintOK := r.Context().Value(CredentialFingerprintContextKey).(string)
	if !ok || !fingerprintOK || fingerprint == "" || h.webauthnService == nil {
		writeReauthenticationError(w, r)
		return
	}
	challengeID, options, err := h.webauthnService.BeginReauthentication(adminPasskeyUserID(admin.ID), admin.Username, fingerprint)
	if err != nil {
		writeReauthenticationError(w, r)
		return
	}
	if h.auditService != nil {
		_ = h.auditService.RecordEvent(r.Context(), &admin.ID, "admin", "auth.reauthentication_challenge", "account", "method=passkey", realClientIP(r), r.UserAgent())
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": options.Response})
}

func (h *AdminHandler) AdminSelfProfile(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPatch || r.Method == http.MethodPost {
		var username, email, notificationEmail, currentPassword, totpCode string
		var usernameSet, emailSet, notificationEmailSet bool
		if h.isAdminAPIRequest(r) {
			var update struct {
				Username          *string `json:"username"`
				Email             *string `json:"email"`
				NotificationEmail *string `json:"notification_email"`
				CurrentPassword   string  `json:"current_password"`
				TOTPCode          string  `json:"totp_code"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&update) != nil {
				respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
				return
			}
			if update.Username != nil {
				username, usernameSet = strings.TrimSpace(*update.Username), true
			}
			if update.Email != nil {
				email, emailSet = strings.TrimSpace(*update.Email), true
			}
			if update.NotificationEmail != nil {
				notificationEmail, notificationEmailSet = strings.TrimSpace(*update.NotificationEmail), true
			}
			currentPassword, totpCode = update.CurrentPassword, strings.TrimSpace(update.TOTPCode)
		} else {
			if err := r.ParseForm(); err != nil {
				http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
				return
			}
			_, usernameSet = r.Form["username"]
			_, emailSet = r.Form["email"]
			_, notificationEmailSet = r.Form["notification_email"]
			username = strings.TrimSpace(r.FormValue("username"))
			email = strings.TrimSpace(r.FormValue("email"))
			notificationEmail = strings.TrimSpace(r.FormValue("notification_email"))
			currentPassword, totpCode = r.FormValue("current_password"), strings.TrimSpace(r.FormValue("totp_code"))
		}
		if !usernameSet && !emailSet && !notificationEmailSet {
			h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "At least one profile field is required")
			return
		}
		if usernameSet {
			username = validate.NormalizeNameCandidate(username)
			if username == "" {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "Username is required")
				return
			}
			if err := validate.ValidateUsername(username, true); err != nil {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, err.Error())
				return
			}
			if err := validate.ValidateAdminRouteUsername(username); err != nil {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, err.Error())
				return
			}
			var count int
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admins WHERE lower(username)=lower(?) AND id<>?`, username, admin.ID).Scan(&count); err != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to validate username")
				return
			}
			if count > 0 {
				h.respondAdminSelfError(w, r, http.StatusConflict, "Username is unavailable")
				return
			}
		}
		var notificationCurrent string
		if notificationEmailSet {
			var err error
			notificationCurrent, err = h.adminNotificationEmail(r.Context(), admin.ID)
			if err != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load email settings")
				return
			}
		}
		accountChanged := emailSet && email != admin.Email
		notificationChanged := notificationEmailSet && notificationEmail != notificationCurrent
		if accountChanged || notificationChanged {
			if err := h.authService.VerifyAdminPassword(r.Context(), admin.ID, currentPassword); err != nil {
				h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password is required when changing an email address")
				return
			}
		}
		if accountChanged && admin.TOTPEnabled && !h.verifyAdminCurrentFactor(admin, totpCode, "") {
			h.respondAdminSelfError(w, r, http.StatusUnauthorized, "A valid TOTP code is required")
			return
		}
		if accountChanged {
			if _, err := mail.ParseAddress(email); err != nil || len(email) > 254 {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "A valid account email address is required")
				return
			}
			if h.requiresAdminEmailVerification() {
				if h.emailService == nil || !h.emailService.SMTPConfigured() {
					h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "Email verification requires working SMTP")
					return
				}
				if err := h.startAdminEmailVerification(r, admin.ID, email, "account"); err != nil {
					if errors.Is(err, errAdminEmailTaken) {
						h.respondAdminSelfError(w, r, http.StatusConflict, "Email address is already in use")
					} else {
						h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to start email verification")
					}
					return
				}
			} else if err := h.updateAdminEmail(r.Context(), admin.ID, email); err != nil {
				h.respondAdminSelfError(w, r, http.StatusConflict, "Email address is already in use")
				return
			} else {
				admin.Email = email
			}
			h.recordAudit(r, &admin.ID, "admin_email_change_requested", "admin:"+admin.Username, "account_email")
		}
		if notificationChanged {
			if notificationEmail != "" {
				if _, err := mail.ParseAddress(notificationEmail); err != nil || len(notificationEmail) > 254 {
					h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "A valid notification email address is required")
					return
				}
			}
			if notificationEmail == "" {
				if err := h.setAdminNotificationEmail(r.Context(), admin.ID, ""); err != nil {
					h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save notification email")
					return
				}
			} else if h.requiresAdminEmailVerification() {
				if h.emailService == nil || !h.emailService.SMTPConfigured() {
					h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "Email verification requires working SMTP")
					return
				}
				if err := h.startAdminEmailVerification(r, admin.ID, notificationEmail, "notification"); err != nil {
					h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to start email verification")
					return
				}
			} else if err := h.setAdminNotificationEmail(r.Context(), admin.ID, notificationEmail); err != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save notification email")
				return
			}
			h.recordAudit(r, &admin.ID, "admin_notification_email_changed", "admin:"+admin.Username, "self_service=true")
		}
		if usernameSet && username != admin.Username {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			if _, err := h.store.UsersDB.ExecContext(ctx, `UPDATE admins SET username = ? WHERE id = ?`, username, admin.ID); err != nil {
				h.respondAdminSelfError(w, r, http.StatusConflict, "Username is unavailable")
				return
			}
			h.recordAudit(r, &admin.ID, "admin_profile_updated", "admin:"+username, "username changed")
			admin.Username = username
		}
		if h.isAdminAPIRequest(r) {
			currentNotificationEmail, err := h.adminNotificationEmail(r.Context(), admin.ID)
			if err != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
			respondJSON(w, http.StatusOK, map[string]any{"username": admin.Username, "email": admin.Email, "notification_email": currentNotificationEmail})
			return
		}
		http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"username": admin.Username, "email": admin.Email, "primary": admin.IsPrimary, "totp_enabled": admin.TOTPEnabled})
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.profile.title"), "")
	tokens, err := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load API tokens")
		return
	}
	if r.URL.Query().Get("password_changed") == "1" {
		data.Flash = i18n.T(i18n.LangFromContext(r.Context()), "admin.profile.password_changed")
	}
	notificationEmail, err := h.adminNotificationEmail(r.Context(), admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load email settings")
		return
	}
	h.renderer.Render(w, "template/admin/profile.tmpl", struct {
		adminPageData
		Admin             *service.Admin
		Tokens            []adminTokenView
		NewToken          string
		NotificationEmail string
	}{data, admin, maskedAdminTokens(tokens), "", notificationEmail})
}

func (h *AdminHandler) AdminSelfSecurity(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		var publicKey string
		if h.isAdminAPIRequest(r) {
			var update struct {
				PublicKey string `json:"public_key"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&update) != nil {
				respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
				return
			}
			publicKey = strings.TrimSpace(update.PublicKey)
		} else {
			if err := r.ParseForm(); err != nil {
				h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid OpenPGP key update")
				return
			}
			publicKey = strings.TrimSpace(r.FormValue("public_key"))
		}
		if len([]rune(publicKey)) > 16384 {
			h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "OpenPGP public key exceeds the size limit")
			return
		}
		if publicKey != "" {
			if _, err := securitykey.EncryptForRecipient(r.Context(), publicKey, []byte("caslink security report key validation")); err != nil {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "A valid OpenPGP public key or HTTPS key URL is required")
				return
			}
		}
		if err := h.store.SetAdminSecurityPublicKey(r.Context(), admin.ID, publicKey); err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save OpenPGP key")
			return
		}
		keyDigest := sha256.Sum256([]byte(publicKey))
		digestPrefix := "removed"
		if publicKey != "" {
			digestPrefix = hex.EncodeToString(keyDigest[:6])
		}
		h.recordAudit(r, &admin.ID, "admin_security_pubkey_updated", "admin:"+admin.Username, "key_digest_prefix="+digestPrefix)
		if h.isAdminAPIRequest(r) {
			respondJSON(w, http.StatusOK, map[string]bool{"configured": publicKey != ""})
			return
		}
		http.Redirect(w, r, h.basePath()+"/"+url.PathEscape(admin.Username)+"/profile/security?pgp_saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	var credentials []service.PasskeyCredential
	if h.webauthnService != nil {
		var err error
		credentials, err = h.webauthnService.GetCredentials(adminPasskeyUserID(admin.ID))
		if err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load passkeys")
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		publicKey, keyErr := h.store.GetAdminSecurityPublicKey(r.Context(), admin.ID)
		if keyErr != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load OpenPGP key")
			return
		}
		remaining := 0
		if h.webauthnService != nil {
			var countErr error
			remaining, countErr = h.webauthnService.GetRecoveryKeyCount(adminPasskeyUserID(admin.ID))
			if countErr != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load recovery key status")
				return
			}
		}
		totpRemaining := 0
		if h.totpService != nil && admin.TOTPEnabled {
			var countErr error
			totpRemaining, countErr = h.totpService.GetRemainingRecoveryKeyCountFor("admin", admin.ID)
			if countErr != nil {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load TOTP recovery key status")
				return
			}
		}
		respondJSON(w, http.StatusOK, map[string]any{"totp_enabled": admin.TOTPEnabled, "passkeys": credentials, "passkey_recovery_keys_remaining": remaining, "totp_recovery_keys_remaining": totpRemaining, "recovery_keys_remaining": totpRemaining, "security_public_key": publicKey})
		return
	}
	publicKey, keyErr := h.store.GetAdminSecurityPublicKey(r.Context(), admin.ID)
	if keyErr != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load OpenPGP key")
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "")
	sessions, sessionErr := h.authService.GetUserSessions(r.Context(), admin.ID, "admin")
	if sessionErr != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load active sessions")
		return
	}
	currentSessionID := currentAdminSessionID(h.authService, r)
	sessionViews := make([]adminSessionView, 0, len(sessions))
	for _, session := range sessions {
		sessionViews = append(sessionViews, viewAdminSession(r, session, currentSessionID))
	}
	if r.URL.Query().Get("pgp_saved") == "1" {
		data.Flash = i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.personal_key_saved")
	} else if r.URL.Query().Get("saved") == "1" {
		data.Flash = i18n.T(i18n.LangFromContext(r.Context()), "pages.passkey_registered")
	}
	h.renderer.Render(w, "template/admin/security.tmpl", struct {
		adminPageData
		Admin                    *service.Admin
		Credentials              []service.PasskeyCredential
		Sessions                 []adminSessionView
		TOTPSecret               string
		TOTPQR                   template.URL
		RecoveryKeys             []string
		SecurityPublicKey        string
		TOTPEnrollmentAllowed    bool
		PasskeyEnrollmentAllowed bool
	}{data, admin, credentials, sessionViews, "", "", nil, publicKey, h.adminMFAMethodAllowed("totp"), h.adminMFAMethodAllowed("passkey")})
}

type adminSessionView struct {
	ID              string `json:"id"`
	CreatedAt       string `json:"created_at"`
	LastSeenAt      string `json:"last_seen_at"`
	CreatedDisplay  string `json:"-"`
	LastSeenDisplay string `json:"-"`
	IPAddress       string `json:"ip"`
	UserAgent       string `json:"user_agent"`
	Current         bool   `json:"current"`
}

func viewAdminSession(r *http.Request, session service.Session, currentSessionID string) adminSessionView {
	return adminSessionView{
		ID: session.ID, CreatedAt: session.CreatedAt.UTC().Format(time.RFC3339),
		LastSeenAt: session.LastActive.UTC().Format(time.RFC3339), IPAddress: session.IPAddress,
		CreatedDisplay: requestTimestamp(r, session.CreatedAt), LastSeenDisplay: requestTimestamp(r, session.LastActive),
		UserAgent: session.UserAgent, Current: session.ID == currentSessionID,
	}
}

func currentAdminSessionID(auth *service.AuthService, r *http.Request) string {
	if auth == nil || r == nil {
		return ""
	}
	cookie, err := r.Cookie(auth.SessionCookieName("admin"))
	if err != nil || cookie.Value == "" {
		return ""
	}
	if sessionID, verifyErr := auth.VerifySessionCookie(r.Context(), "admin", cookie.Value); verifyErr == nil {
		return sessionID
	}
	return cookie.Value
}

// AdminSelfSessions returns only the signed-in administrator's active sessions.
func (h *AdminHandler) AdminSelfSessions(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	sessions, err := h.authService.GetUserSessions(r.Context(), admin.ID, "admin")
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load active sessions")
		return
	}
	currentSessionID := currentAdminSessionID(h.authService, r)
	result := make([]adminSessionView, 0, len(sessions))
	for _, session := range sessions {
		result = append(result, viewAdminSession(r, session, currentSessionID))
	}
	respondJSON(w, http.StatusOK, map[string]any{"sessions": result})
}

// AdminSelfRevokeSession ends another active session belonging to this admin.
func (h *AdminHandler) AdminSelfRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	api := h.isAdminAPIRequest(r)
	wantMethod := http.MethodPost
	if api {
		wantMethod = http.MethodDelete
	} else if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.respondAdminSelfError(w, r, http.StatusBadRequest, "Invalid session revocation form")
			return
		}
		for key := range r.Form {
			if key != "csrf_token" {
				h.respondAdminSelfError(w, r, http.StatusBadRequest, "Session revocation form must not contain fields")
				return
			}
		}
	}
	if r.Method != wantMethod {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	currentSessionID := currentAdminSessionID(h.authService, r)
	sessionID := chi.URLParam(r, "id")
	if sessionID == currentSessionID {
		h.respondAdminSelfError(w, r, http.StatusConflict, "The current session cannot be revoked")
		return
	}
	revoked, err := h.authService.RevokeAdminSessionForOwner(r.Context(), admin.ID, sessionID, currentSessionID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to revoke session")
		return
	}
	if !revoked {
		h.respondAdminSelfError(w, r, http.StatusNotFound, "Session not found")
		return
	}
	h.recordAudit(r, &admin.ID, "admin.session_revoked", "admin_session", "revoked_by="+admin.Username)
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	if api {
		respondJSON(w, http.StatusOK, map[string]bool{"revoked": true})
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+url.PathEscape(admin.Username)+"/profile/security?sessions=revoked", http.StatusSeeOther)
}

func (h *AdminHandler) AdminTOTPSetup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.adminMFAMethodAllowed("totp") {
		h.refuseAdminMFAMethod(w, r)
		return
	}
	if h.totpService == nil {
		h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "TOTP is unavailable")
		return
	}
	if admin.TOTPEnabled {
		h.respondAdminSelfError(w, r, http.StatusConflict, "TOTP is already enabled")
		return
	}
	if !isSetupTOTPRequest(r.Context()) {
		password, err := adminSecurityInput(r, "current_password")
		if err != nil || h.authService.VerifyAdminPassword(r.Context(), admin.ID, password) != nil {
			_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_password_totp_setup")
			h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password is incorrect")
			return
		}
	}
	if h.webauthnService != nil {
		if err := h.webauthnService.DiscardPendingEnrollment(adminPasskeyUserID(admin.ID)); err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to replace pending MFA setup")
			return
		}
	}
	if err := h.totpService.DiscardPendingTOTPFor("admin", admin.ID); err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to replace pending TOTP setup")
		return
	}
	secret, err := h.totpService.GenerateTOTPSecret()
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to start TOTP setup")
		return
	}
	if err = h.totpService.StorePendingTOTPFor("admin", admin.ID, secret); err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save TOTP setup")
		return
	}
	otpauth := h.totpService.GenerateQRCodeURL(secret, "Caslink", admin.Username)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]string{"secret": secret, "qr_payload": otpauth})
		return
	}
	qr, err := h.qrService.GenerateQRCodeForText(otpauth, 200)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to create TOTP QR code")
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "")
	var credentials []service.PasskeyCredential
	if h.webauthnService != nil {
		credentials, _ = h.webauthnService.GetCredentials(adminPasskeyUserID(admin.ID))
	}
	h.renderer.Render(w, "template/admin/security.tmpl", struct {
		adminPageData
		Admin             *service.Admin
		Credentials       []service.PasskeyCredential
		TOTPSecret        string
		TOTPQR            template.URL
		RecoveryKeys      []string
		AcknowledgementID string
	}{data, admin, credentials, secret, template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(qr)), nil, ""})
}

func (h *AdminHandler) AdminTOTPVerify(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.adminMFAMethodAllowed("totp") {
		h.refuseAdminMFAMethod(w, r)
		return
	}
	if h.totpService == nil {
		h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "TOTP is unavailable")
		return
	}
	var code string
	if strings.HasPrefix(r.URL.Path, "/api/") {
		var body struct {
			Code string `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		code = strings.TrimSpace(body.Code)
	} else {
		if r.ParseForm() != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		code = strings.TrimSpace(r.FormValue("code"))
	}
	if code == "" {
		h.respondAdminSelfError(w, r, http.StatusBadRequest, "Verification code is required")
		return
	}
	secret, err := h.totpService.GetPendingTOTPFor("admin", admin.ID)
	if err != nil || !h.totpService.VerifyTOTPCode(secret, code) {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_totp_enrollment_code")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Invalid verification code")
		return
	}
	keys, err := h.totpService.PrepareTOTPActivationFor("admin", admin.ID, secret)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to prepare TOTP activation")
		return
	}
	acknowledgementID, err := h.totpService.CreateTOTPActivationAcknowledgement("admin", admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to prepare TOTP activation")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"totp_enabled": false, "recovery_keys_saved_required": true, "recovery_keys": keys, "acknowledgement_id": acknowledgementID})
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "")
	var credentials []service.PasskeyCredential
	if h.webauthnService != nil {
		credentials, _ = h.webauthnService.GetCredentials(adminPasskeyUserID(admin.ID))
	}
	h.renderer.Render(w, "template/admin/security.tmpl", struct {
		adminPageData
		Admin             *service.Admin
		Credentials       []service.PasskeyCredential
		TOTPSecret        string
		TOTPQR            template.URL
		RecoveryKeys      []string
		AcknowledgementID string
	}{data, admin, credentials, "", "", keys, acknowledgementID})
}

func (h *AdminHandler) AdminTOTPDisable(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.totpService == nil {
		h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "TOTP is unavailable")
		return
	}
	var currentPassword, code, recovery string
	if strings.HasPrefix(r.URL.Path, "/api/") {
		var body struct {
			CurrentPassword string `json:"current_password"`
			TOTPCode        string `json:"totp_code"`
			RecoveryKey     string `json:"recovery_key"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		currentPassword = body.CurrentPassword
		code = strings.TrimSpace(body.TOTPCode)
		recovery = strings.TrimSpace(body.RecoveryKey)
	} else {
		if r.ParseForm() != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		currentPassword = r.FormValue("current_password")
		code = strings.TrimSpace(r.FormValue("totp_code"))
		recovery = strings.TrimSpace(r.FormValue("recovery_key"))
	}
	if h.authService.VerifyAdminPassword(r.Context(), admin.ID, currentPassword) != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_totp_disable_password")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current password is required")
		return
	}
	if (code == "") == (recovery == "") {
		h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "Provide exactly one TOTP code or recovery key")
		return
	}
	valid := false
	if code != "" {
		secret, e := h.totpService.GetTOTPSecretFor("admin", admin.ID)
		valid = e == nil && h.totpService.VerifyTOTPCode(secret, code)
	}
	if !valid && recovery != "" {
		valid = h.totpService.UseRecoveryKeyFor("admin", admin.ID, recovery) == nil
	}
	if !valid {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "invalid_totp_disable_factor")
		h.respondAdminSelfError(w, r, http.StatusUnauthorized, "Current TOTP code or recovery key is required")
		return
	}
	if err := h.totpService.DisableTOTPForWithMFA("admin", admin.ID, h.cfg != nil && h.cfg.Server.Security.MFA.Enabled, h.adminMFAMethods()); errors.Is(err, service.ErrLastMFAFactor) {
		h.refuseLastAdminFactorRemoval(w, r)
		return
	} else if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to disable TOTP")
		return
	}
	h.recordAudit(r, &admin.ID, "admin.mfa_disabled", "admin:"+admin.Username, "method=totp")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/profile/security?saved=1", http.StatusSeeOther)
}

func adminSecurityInput(r *http.Request, key string) (string, error) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		var body map[string]string
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
			return "", err
		}
		return strings.TrimSpace(body[key]), nil
	}
	if err := r.ParseForm(); err != nil {
		return "", err
	}
	return strings.TrimSpace(r.FormValue(key)), nil
}

func (h *AdminHandler) AdminSelfPreferences(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	prefsSvc := service.NewAdminPreferenceService(h.store)
	if r.Method == http.MethodGet {
		prefs, err := prefsSvc.Get(r.Context(), admin.ID)
		if err != nil {
			h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load preferences")
			return
		}
		if h.isAdminAPIRequest(r) {
			respondJSON(w, http.StatusOK, prefs)
			return
		}
		data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.preferences.title"), "")
		data.Theme = prefs.Theme
		if r.URL.Query().Get("saved") == "1" {
			data.Flash = i18n.T(i18n.LangFromContext(r.Context()), "preferences.saved")
		}
		h.renderer.Render(w, "template/admin/preferences.tmpl", struct {
			adminPageData
			Preferences service.AdminPreferences
		}{data, prefs})
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	prefs, err := prefsSvc.Get(r.Context(), admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load preferences")
		return
	}
	if h.isAdminAPIRequest(r) {
		var update map[string]json.RawMessage
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&update) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if err := applyAdminPreferenceUpdate(&prefs, update); err != nil {
			respondError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		update := map[string]json.RawMessage{}
		for key, value := range map[string]string{"theme": r.FormValue("theme"), "font_size": r.FormValue("font_size"), "date_format": r.FormValue("date_format"), "time_format": r.FormValue("time_format")} {
			b, _ := json.Marshal(value)
			update[key] = b
		}
		b, _ := json.Marshal(r.FormValue("reduce_motion") == "on")
		update["reduce_motion"] = b
		if err := applyAdminPreferenceUpdate(&prefs, update); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	if err := prefsSvc.Save(r.Context(), admin.ID, prefs); err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save preferences")
		return
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, prefs)
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/preferences?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminSelfNotifications(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	prefsSvc := service.NewAdminPreferenceService(h.store)
	prefs, err := prefsSvc.Get(r.Context(), admin.ID)
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to load notification preferences")
		return
	}
	if r.Method == http.MethodGet {
		if h.isAdminAPIRequest(r) {
			respondJSON(w, http.StatusOK, prefs.Notifications)
			return
		}
		data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.title"), "")
		if r.URL.Query().Get("saved") == "1" {
			data.Flash = i18n.T(i18n.LangFromContext(r.Context()), "preferences.saved")
		}
		h.renderer.Render(w, "template/admin/notifications.tmpl", struct {
			adminPageData
			Rows           []adminNotificationRow
			SMTPConfigured bool
		}{data, adminNotificationRows(prefs.Notifications), h.emailService != nil && h.emailService.SMTPConfigured()})
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	updates := service.AdminNotificationPreferences{}
	if h.isAdminAPIRequest(r) {
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&updates) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		updates.WebUI = map[string]bool{}
		if h.emailService != nil && h.emailService.SMTPConfigured() {
			updates.Email = map[string]bool{}
		}
		for _, key := range adminNotificationKeys {
			updates.WebUI[key] = r.FormValue("webui."+key) == "on"
			if updates.Email != nil {
				updates.Email[key] = r.FormValue("email."+key) == "on"
			}
		}
	}
	for channel, values := range map[string]map[string]bool{"webui": updates.WebUI, "email": updates.Email} {
		for key := range values {
			if !containsString(adminNotificationKeys, key) {
				h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "Unknown notification preference")
				return
			}
			if channel == "email" && values[key] && (h.emailService == nil || !h.emailService.SMTPConfigured()) {
				h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, "Email notifications require working SMTP")
				return
			}
		}
	}
	for key, value := range updates.WebUI {
		prefs.Notifications.WebUI[key] = value
	}
	for key, value := range updates.Email {
		prefs.Notifications.Email[key] = value
	}
	if prefs.Notifications.WebUI == nil || prefs.Notifications.Email == nil {
		h.respondAdminSelfError(w, r, http.StatusUnprocessableEntity, "Notification preferences are invalid")
		return
	}
	if err := prefsSvc.Save(r.Context(), admin.ID, prefs); err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, "Unable to save notification preferences")
		return
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, prefs.Notifications)
		return
	}
	http.Redirect(w, r, h.basePath()+"/"+admin.Username+"/notifications/preferences?saved=1", http.StatusSeeOther)
}

func applyAdminPreferenceUpdate(p *service.AdminPreferences, fields map[string]json.RawMessage) error {
	for key, raw := range fields {
		switch key {
		case "theme":
			if json.Unmarshal(raw, &p.Theme) != nil || (p.Theme != "dark" && p.Theme != "light" && p.Theme != "auto") {
				return errInvalidAdminPreference
			}
		case "font_size":
			if json.Unmarshal(raw, &p.FontSize) != nil || (p.FontSize != "small" && p.FontSize != "medium" && p.FontSize != "large") {
				return errInvalidAdminPreference
			}
		case "reduce_motion":
			if json.Unmarshal(raw, &p.ReduceMotion) != nil {
				return errInvalidAdminPreference
			}
		case "date_format":
			if json.Unmarshal(raw, &p.DateFormat) != nil || (p.DateFormat != "YYYY-MM-DD" && p.DateFormat != "MM/DD/YYYY" && p.DateFormat != "DD/MM/YYYY") {
				return errInvalidAdminPreference
			}
		case "time_format":
			if json.Unmarshal(raw, &p.TimeFormat) != nil || (p.TimeFormat != "12h" && p.TimeFormat != "24h") {
				return errInvalidAdminPreference
			}
		default:
			return errInvalidAdminPreference
		}
	}
	return nil
}

var errInvalidAdminPreference = &adminPreferenceError{}

type adminPreferenceError struct{}

func (*adminPreferenceError) Error() string { return "Invalid preference value" }
func (h *AdminHandler) respondAdminSelfError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if h.isAdminAPIRequest(r) {
		respondError(w, status, message)
		return
	}
	http.Error(w, message, status)
}
func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
