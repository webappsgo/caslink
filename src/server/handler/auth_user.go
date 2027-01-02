package handler

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"github.com/webappsgo/caslink/src/server/validate"
)

func writeSignedSessionCookie(w http.ResponseWriter, r *http.Request, authService *service.AuthService, accountType string, cookie *http.Cookie) bool {
	signed, err := authService.SignSessionCookie(r.Context(), accountType, cookie.Value)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return false
	}
	cookie.Value = signed
	http.SetCookie(w, cookie)
	return true
}

// AuthUserHandler handles user authentication and registration
type AuthUserHandler struct {
	authService             *service.AuthService
	tokenService            *service.TokenService
	adminHandler            *AdminHandler
	inviteService           *service.InviteService
	notifications           *service.NotificationService
	emailService            *service.EmailService
	loginLocation           func(string) string
	renderer                *tmpl.Renderer
	cfg                     *config.ServerConfig
	passkeysEnabled         bool
	operatorTokenHashSource func() []byte
	oidcRPLogout            func(context.Context, *http.Request, string, string) string
}

func sharedLoginProviderLinks(cfg *config.ServerConfig) []oidcProviderLink {
	links := oidcProviderLinks(cfg)
	if cfg == nil {
		return links
	}
	ldapEnabled := cfg.Server.Auth.LDAP.Enabled
	if ldapEnabled {
		ldapEnabled = false
		for _, provider := range cfg.Server.Auth.LDAP.Providers {
			if _, ok := resolveLDAPProvider(cfg, provider); ok {
				ldapEnabled = true
				break
			}
		}
	}
	if ldapEnabled {
		links = append(links, oidcProviderLink{DisplayName: "LDAP", URL: "/server/auth/ldap"})
	}
	if cfg.Server.Auth.SAML.Enabled {
		for _, provider := range cfg.Server.Auth.SAML.Providers {
			if provider.IsEnabled() {
				links = append(links, oidcProviderLink{DisplayName: "SAML", URL: "/server/auth/saml"})
				break
			}
		}
	}
	return links
}

// SetOIDCRPLogout installs the OIDC redirect callback used after local logout.
func (h *AuthUserHandler) SetOIDCRPLogout(callback func(context.Context, *http.Request, string, string) string) {
	h.oidcRPLogout = callback
}

func (h *AuthUserHandler) SetPasskeysEnabled(enabled bool) {
	h.passkeysEnabled = enabled
}

func (h *AuthUserHandler) SetTokenService(tokenService *service.TokenService) {
	h.tokenService = tokenService
}

func (h *AuthUserHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notifications = notifications
}

func (h *AuthUserHandler) SetEmailService(email *service.EmailService) {
	h.emailService = email
}

func (h *AuthUserHandler) SetLoginLocationLookup(lookup func(string) string) {
	h.loginLocation = lookup
}

func (h *AuthUserHandler) SetAdminHandler(adminHandler *AdminHandler) {
	h.adminHandler = adminHandler
}

func (h *AuthUserHandler) SetOperatorTokenHashSource(source func() []byte) {
	h.operatorTokenHashSource = source
}

func recordLoginAudit(r *http.Request, authService *service.AuthService, auditService *service.AuditService, accountType string, accountID int64, authMethod, mfaMethod string) {
	if auditService == nil || (accountType != "admin" && accountType != "user") {
		return
	}
	userID := accountID
	details := "auth_method=" + authMethod + ";mfa_used=" + strconv.FormatBool(mfaMethod != "")
	if mfaMethod != "" {
		details += ";mfa_method=" + mfaMethod
	}
	resource := "user:" + strconv.FormatInt(accountID, 10)
	if accountType == "admin" {
		admin, err := authService.GetAdminByID(r.Context(), accountID)
		if err != nil {
			log.Printf("[audit] unable to resolve administrator login name: %v", err)
		} else {
			details += ";admin_username=" + admin.Username
			resource = "admin:" + admin.Username
		}
	} else {
		details += ";user_id=" + strconv.FormatInt(accountID, 10)
	}
	if err := auditService.RecordEvent(r.Context(), &userID, accountType, accountType+".login", resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record login event: %v", err)
	}
}

func recordLoginFailureAudit(r *http.Request, auditService *service.AuditService, accountType, identifier, reason string) {
	if auditService == nil {
		return
	}
	if reason == "" {
		reason = "invalid_credentials"
	}
	action, resource, details := "auth.login_failed", "login", "reason="+reason
	switch accountType {
	case "admin":
		action = "admin.login_failed"
		resource = "admin:" + identifier
		details = "attempted_username=" + identifier + ";reason=" + reason
	case "user":
		action = "user.login_failed"
	}
	if err := auditService.RecordEvent(r.Context(), nil, "anonymous", action, resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record login failure: %v", err)
	}
}

func recordSessionLogoutAudit(r *http.Request, authService *service.AuthService, auditService *service.AuditService, accountType, sessionID string) {
	if auditService == nil || (accountType != "admin" && accountType != "user") {
		return
	}
	startedAt, err := authService.SessionCreatedAt(r.Context(), accountType, sessionID)
	if err != nil {
		log.Printf("[audit] unable to read %s session start time: %v", accountType, err)
		return
	}
	duration := int64(time.Since(startedAt).Seconds())
	if duration < 0 {
		duration = 0
	}
	var userID int64
	resource := ""
	details := "session_duration_seconds=" + strconv.FormatInt(duration, 10)
	if accountType == "admin" {
		admin, err := authService.ValidateSession(r.Context(), sessionID)
		if err != nil {
			log.Printf("[audit] unable to resolve administrator logout identity: %v", err)
			return
		}
		userID = admin.ID
		resource = "admin:" + admin.Username
		details = "admin_username=" + admin.Username + ";" + details
	} else {
		user, err := authService.ValidateUserSession(r.Context(), sessionID)
		if err != nil {
			log.Printf("[audit] unable to resolve user logout identity: %v", err)
			return
		}
		userID = user.ID
		details = "user_id=" + strconv.FormatInt(user.ID, 10) + ";" + details
	}
	if err := auditService.RecordEvent(r.Context(), &userID, accountType, accountType+".logout", resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record logout event: %v", err)
	}
}

func recordUserEvent(r *http.Request, auditService *service.AuditService, userID int64, action, resource, details string) {
	if auditService == nil {
		return
	}
	if err := auditService.RecordEvent(r.Context(), &userID, "user", action, resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record %s event: %v", action, err)
	}
}

func recordAnonymousUserEvent(r *http.Request, auditService *service.AuditService, action, resource, details string) {
	if auditService == nil {
		return
	}
	if err := auditService.RecordEvent(r.Context(), nil, "anonymous", action, resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record %s event: %v", action, err)
	}
}

// NewAuthUserHandler creates a new user auth handler
func NewAuthUserHandler(authService *service.AuthService, inviteService *service.InviteService, renderer *tmpl.Renderer, cfg *config.ServerConfig) *AuthUserHandler {
	return &AuthUserHandler{
		authService:   authService,
		inviteService: inviteService,
		renderer:      renderer,
		cfg:           cfg,
	}
}

// registrationClosedMessage explains why public self-registration is
// unavailable under the current registration mode (PART 34).
func (h *AuthUserHandler) registrationClosedMessage(r *http.Request) string {
	lang := i18n.LangFromContext(r.Context())
	return i18n.T(lang, "auth.registration_closed")
}

func registrationEmailDomainAllowed(email string, allowed, blocked []string) bool {
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}
	normalize := func(value string) string {
		return strings.ToLower(strings.TrimSpace(strings.TrimPrefix(value, "@")))
	}
	for _, candidate := range blocked {
		if domain == normalize(candidate) {
			return false
		}
	}
	if len(allowed) == 0 {
		return true
	}
	for _, candidate := range allowed {
		if domain == normalize(candidate) {
			return true
		}
	}
	return false
}

// RegisterPage renders the registration page
func (h *AuthUserHandler) RegisterPage(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Users.Registration.PublicSelfRegistrationAllowed() {
		http.NotFound(w, r)
		return
	}

	data := struct {
		tmpl.Data
		Error    string
		Username string
		Email    string
	}{
		Data: newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil),
	}
	h.renderer.Render(w, "template/auth/register.tmpl", data)
}

// Register handles user registration (JSON and form)
func (h *AuthUserHandler) Register(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")

	var username, email, password, confirmPassword string
	confirmationProvided := isForm

	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_form"), http.StatusBadRequest)
			return
		}
		username = r.PostFormValue("username")
		email = r.PostFormValue("email")
		password = r.PostFormValue("password")
		confirmPassword = r.PostFormValue("confirm_password")
	} else {
		var req model.RegisterUserRequest
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_request_body"), http.StatusBadRequest)
			return
		}
		username = req.Username
		email = req.Email
		password = req.Password
	}

	if !h.cfg.Server.Users.Registration.PublicSelfRegistrationAllowed() {
		if isForm {
			data := struct {
				tmpl.Data
				Error    string
				Username string
				Email    string
			}{
				Data:  newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil),
				Error: h.registrationClosedMessage(r),
			}
			w.WriteHeader(http.StatusForbidden)
			h.renderer.Render(w, "template/auth/register.tmpl", data)
			return
		}
		respondError(w, http.StatusForbidden, h.registrationClosedMessage(r))
		return
	}
	if confirmationProvided && password != confirmPassword {
		message := i18n.T(i18n.LangFromContext(r.Context()), "auth.password_mismatch")
		if isForm {
			data := struct {
				tmpl.Data
				Error, Username, Email string
			}{
				Data:  newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil),
				Error: message, Username: username, Email: email,
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
			h.renderer.Render(w, "template/auth/register.tmpl", data)
			return
		}
		respondError(w, http.StatusUnprocessableEntity, message)
		return
	}

	renderErr := func(msg, savedUser, savedEmail string) {
		data := struct {
			tmpl.Data
			Error    string
			Username string
			Email    string
		}{
			Data:     newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.register"), nil),
			Error:    msg,
			Username: savedUser,
			Email:    savedEmail,
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderer.Render(w, "template/auth/register.tmpl", data)
	}

	if err := validate.ValidateUsernameWithCustomNames(username, false, h.cfg.Server.Users.ReservedNames); err != nil {
		if isForm {
			renderErr(localizedRegistrationValidationError(r, err), username, email)
			return
		}
		respondError(w, http.StatusBadRequest, localizedRegistrationValidationError(r, err))
		return
	}
	if err := validate.ValidateEmail(email); err != nil {
		if isForm {
			renderErr(localizedRegistrationValidationError(r, err), username, email)
			return
		}
		respondError(w, http.StatusBadRequest, localizedRegistrationValidationError(r, err))
		return
	}
	if !registrationEmailDomainAllowed(email, h.cfg.Server.Users.Registration.AllowedEmailDomains, h.cfg.Server.Users.Registration.BlockedEmailDomains) {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"), username, email)
			return
		}
		respondError(w, http.StatusUnprocessableEntity, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	if len(password) < 8 {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.password_min_length"), username, email)
			return
		}
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.password_min_length"))
		return
	}

	user, err := h.authService.RegisterUser(ctx, username, email, password)
	if err != nil {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"), username, email)
			return
		}
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed"))
		return
	}
	if h.adminHandler != nil {
		recordUserEvent(r, h.adminHandler.auditService, user.ID, "user.registered", "user:"+strconv.FormatInt(user.ID, 10), "registration_method=form")
	}

	sessionID, _, err := h.authService.CreateUserSessionWithMetadata(ctx, user.ID, false, realClientIP(r), r.UserAgent())
	if err != nil {
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_session_failed"), username, email)
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_session_failed"))
		return
	}

	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, "user", &http.Cookie{
		Name:     h.authService.SessionCookieName("user"),
		Value:    sessionID,
		Path:     "/",
		MaxAge:   int(h.authService.SessionMaxAge("user").Seconds()),
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: sameSite,
	}) {
		return
	}

	if isForm {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"success": true,
		"user":    user,
	})
}

// LoginPage renders the login page
func (h *AuthUserHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	mustChange := false
	if cookie, err := r.Cookie(h.authService.SessionCookieName("user")); err == nil {
		var sessionErr error
		if r.Method == http.MethodHead {
			_, sessionErr = h.authService.ValidateUserSessionReadOnly(r.Context(), cookie.Value)
		} else {
			_, sessionErr = h.authService.ValidateUserSession(r.Context(), cookie.Value)
		}
		if sessionErr == nil {
			mustChange, _ = h.authService.SessionMustChangePassword(r.Context(), "user", cookie.Value)
		}
	}
	if cookie, err := r.Cookie(h.authService.SessionCookieName("admin")); err == nil {
		var sessionErr error
		if r.Method == http.MethodHead {
			_, sessionErr = h.authService.ValidateSessionReadOnly(r.Context(), cookie.Value)
		} else {
			_, sessionErr = h.authService.ValidateSession(r.Context(), cookie.Value)
		}
		if sessionErr == nil {
			mustChange, _ = h.authService.SessionMustChangePassword(r.Context(), "admin", cookie.Value)
		}
	}
	data := struct {
		tmpl.Data
		Error           string
		Identifier      string
		OIDCProviders   []oidcProviderLink
		MustChange      bool
		PasskeysEnabled bool
	}{
		Data:            newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.login"), nil),
		OIDCProviders:   sharedLoginProviderLinks(h.cfg),
		MustChange:      mustChange,
		PasskeysEnabled: h.passkeysEnabled,
	}
	h.renderer.Render(w, "template/auth/login.tmpl", data)
}

func (h *AuthUserHandler) renderForcedPasswordChange(w http.ResponseWriter, r *http.Request, message string) {
	data := struct {
		tmpl.Data
		Error           string
		Identifier      string
		OIDCProviders   []oidcProviderLink
		MustChange      bool
		PasskeysEnabled bool
	}{
		Data:            newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.login"), nil),
		Error:           message,
		OIDCProviders:   nil,
		MustChange:      true,
		PasskeysEnabled: h.passkeysEnabled,
	}
	h.renderer.Render(w, "template/auth/login.tmpl", data)
}

// ChangeRequiredPasswordPage renders the forced password form only for a
// validated browser session that is restricted to changing its password.
func (h *AuthUserHandler) ChangeRequiredPasswordPage(w http.ResponseWriter, r *http.Request) {
	for _, kind := range []string{"admin", "user"} {
		cookie, err := r.Cookie(h.authService.SessionCookieName(kind))
		if err != nil || cookie.Value == "" {
			continue
		}
		if kind == "admin" {
			var err error
			if r.Method == http.MethodHead {
				_, err = h.authService.ValidateSessionReadOnly(r.Context(), cookie.Value)
			} else {
				_, err = h.authService.ValidateSession(r.Context(), cookie.Value)
			}
			if err != nil {
				continue
			}
		} else {
			var err error
			if r.Method == http.MethodHead {
				_, err = h.authService.ValidateUserSessionReadOnly(r.Context(), cookie.Value)
			} else {
				_, err = h.authService.ValidateUserSession(r.Context(), cookie.Value)
			}
			if err != nil {
				continue
			}
		}
		required, err := h.authService.SessionMustChangePassword(r.Context(), kind, cookie.Value)
		if err == nil && required {
			h.renderForcedPasswordChange(w, r, "")
			return
		}
	}
	http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
}

// ChangeRequiredPassword updates an account using its restricted browser
// session or API bearer token.
func (h *AuthUserHandler) ChangeRequiredPassword(w http.ResponseWriter, r *http.Request) {
	var newPassword string
	api := strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		newPassword = r.PostFormValue("new_password")
	} else {
		var body struct {
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		newPassword = body.NewPassword
	}
	accountKind, accountID := "", int64(0)
	var sessionID string
	bearer, hasBearer := getBearerFromRequest(r)
	bearerFlow := api && hasBearer && bearer != nil && (bearer.OwnerType == "admin" || bearer.OwnerType == "user")
	if bearerFlow {
		accountKind, accountID = bearer.OwnerType, bearer.OwnerID
	}
	for _, kind := range []string{"admin", "user"} {
		if bearerFlow {
			break
		}
		cookie, err := r.Cookie(h.authService.SessionCookieName(kind))
		if err != nil || cookie.Value == "" {
			continue
		}
		if kind == "admin" {
			admin, err := h.authService.ValidateSession(r.Context(), cookie.Value)
			if err == nil {
				accountKind, accountID, sessionID = kind, admin.ID, cookie.Value
				break
			}
		} else {
			user, err := h.authService.ValidateUserSession(r.Context(), cookie.Value)
			if err == nil {
				accountKind, accountID, sessionID = kind, user.ID, cookie.Value
				break
			}
		}
	}
	if accountKind == "" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	required := false
	var err error
	if bearerFlow {
		required, err = h.authService.PasswordChangeRequired(r.Context(), accountKind, accountID)
	} else {
		required, err = h.authService.SessionMustChangePassword(r.Context(), accountKind, sessionID)
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if !required {
		if bearerFlow {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}
	if message := (&SetupHandler{cfg: h.cfg}).validatePassword(newPassword, i18n.LangFromContext(r.Context())); message != "" {
		if api {
			respondError(w, http.StatusUnprocessableEntity, message)
		} else {
			h.renderForcedPasswordChange(w, r, message)
		}
		return
	}
	if accountKind == "admin" {
		err = h.authService.ChangeAdminPassword(r.Context(), accountID, newPassword)
	} else {
		err = h.authService.ChangePassword(accountID, newPassword)
	}
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, service.ErrPasswordRecentlyUsed) {
			status = http.StatusUnprocessableEntity
		}
		if api {
			respondError(w, status, i18n.Tr(r, "errors.bad_request"))
		} else {
			h.renderForcedPasswordChange(w, r, i18n.Tr(r, "errors.bad_request"))
		}
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	if accountKind == "user" && h.adminHandler != nil {
		recordUserEvent(r, h.adminHandler.auditService, accountID, "user.password_changed", "user:"+strconv.FormatInt(accountID, 10), "method=direct")
	}
	if !bearerFlow {
		rotated, err := h.authService.CompletePasswordChangeSession(r.Context(), accountKind, sessionID)
		if err != nil {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
		secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
		if !writeSignedSessionCookie(w, r, h.authService, accountKind, &http.Cookie{Name: h.authService.SessionCookieName(accountKind), Value: rotated.Token, Path: "/", MaxAge: int(h.authService.SessionMaxAge(accountKind).Seconds()), HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
			return
		}
	}
	if api {
		respondJSON(w, http.StatusOK, map[string]bool{"changed": true})
		return
	}
	destination := "/users/dashboard"
	if accountKind == "admin" && h.adminHandler != nil {
		destination = h.adminHandler.basePath()
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

// Login handles user login (JSON and form)
func (h *AuthUserHandler) Login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")

	var identifier, password, serverToken string

	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_form"), http.StatusBadRequest)
			return
		}
		identifier = r.PostFormValue("identifier")
		password = r.PostFormValue("password")
		serverToken = r.PostFormValue("server_token")
	} else {
		var req model.LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_request_body"), http.StatusBadRequest)
			return
		}
		identifier = req.Identifier
		password = req.Password
	}

	renderErr := func(msg, savedID string) {
		data := struct {
			tmpl.Data
			Error           string
			Identifier      string
			OIDCProviders   []oidcProviderLink
			MustChange      bool
			PasskeysEnabled bool
		}{
			Data:            newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.login"), nil),
			Error:           msg,
			Identifier:      savedID,
			OIDCProviders:   sharedLoginProviderLinks(h.cfg),
			PasskeysEnabled: h.passkeysEnabled,
		}
		w.WriteHeader(http.StatusUnauthorized)
		h.renderer.Render(w, "template/auth/login.tmpl", data)
	}

	var accountType string
	var accountID int64
	var requires2FA bool
	var lockout service.AccountLockoutStatus
	var err error
	loginAuthMethod := "password"
	if serverToken != "" {
		if identifier != "" || password != "" || !config.ValidOperatorToken(serverToken) || h.operatorTokenHashSource == nil {
			err = service.ErrInvalidWebSession
		} else {
			hash := sha256.Sum256([]byte(serverToken))
			if subtle.ConstantTimeCompare(hash[:], h.operatorTokenHashSource()) != 1 {
				err = service.ErrInvalidWebSession
			} else {
				var primaryID int64
				primaryID, err = h.authService.PrimaryAdminID(ctx)
				if err == nil {
					var admin *service.Admin
					admin, err = h.authService.GetAdminByID(ctx, primaryID)
					if err == nil && admin.Disabled {
						err = service.ErrInvalidWebSession
					}
					if err == nil {
						accountType, accountID, requires2FA, lockout = "admin", admin.ID, admin.TOTPEnabled, service.AccountLockoutStatus{}
						loginAuthMethod = "server_token"
					}
				}
			}
		}
		if err == nil {
			lockout, err = h.authService.AuthenticationLockoutForIP(ctx, accountType, accountID, realClientIP(r))
		}
		if err == nil && lockout.Locked {
			err = service.ErrInvalidWebSession
		}
		if err == nil {
			if hasPasskey, passkeyErr := h.authService.HasPasskeyCredentials(ctx, accountType, accountID); passkeyErr != nil || hasPasskey {
				requires2FA = true
			}
		}
	} else {
		accountType, accountID, requires2FA, lockout, err = h.authService.AuthenticateSharedLogin(ctx, identifier, password, realClientIP(r), r.UserAgent())
	}
	if err != nil {
		reason := "invalid_credentials"
		if lockout.Locked {
			reason = "account_locked"
		}
		if h.adminHandler != nil {
			recordLoginFailureAudit(r, h.adminHandler.auditService, accountType, identifier, reason)
		}
		if lockout.Locked {
			message := i18n.T(i18n.LangFromContext(r.Context()), "auth.login_locked_permanent")
			if !lockout.Permanent {
				message = i18n.T(i18n.LangFromContext(r.Context()), "auth.login_locked_temporary")
				w.Header().Set("Retry-After", strconv.FormatInt(int64((lockout.RetryAfter+time.Second-1)/time.Second), 10))
			}
			if isForm {
				data := struct {
					tmpl.Data
					Error, Identifier string
					OIDCProviders     []oidcProviderLink
					MustChange        bool
					PasskeysEnabled   bool
				}{Data: newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "auth.login"), nil), Error: message, Identifier: identifier, OIDCProviders: sharedLoginProviderLinks(h.cfg), PasskeysEnabled: h.passkeysEnabled}
				w.WriteHeader(http.StatusTooManyRequests)
				h.renderer.Render(w, "template/auth/login.tmpl", data)
				return
			}
			respondError(w, http.StatusTooManyRequests, message)
			return
		}
		if isForm {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_credentials"), identifier)
			return
		}
		respondError(w, http.StatusUnauthorized, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_credentials"))
		return
	}
	hasPasskey, passkeyErr := h.authService.HasPasskeyCredentials(ctx, accountType, accountID)
	if passkeyErr != nil {
		requires2FA = true
	} else {
		requires2FA = requires2FA || hasPasskey
	}

	if requires2FA {
		partialToken, err := h.authService.IssuePartialSessionWithAuthMethod(ctx, accountType, accountID, loginAuthMethod)
		if err != nil {
			if isForm {
				renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.two_factor_session_failed"), identifier)
				return
			}
			respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.two_factor_session_failed"))
			return
		}

		if isForm {
			http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: "/", MaxAge: 300, HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
			return
		}
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"requires_2fa":  true,
			"partial_token": partialToken,
		})
		return
	}
	passwordChangeRequired, err := h.authService.PasswordChangeRequired(ctx, accountType, accountID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if passwordChangeRequired {
		if isForm {
			if err := h.createBrowserSessionWithAuthMethod(w, r, accountType, accountID, loginAuthMethod); err != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
			h.renderForcedPasswordChange(w, r, i18n.T(i18n.LangFromContext(r.Context()), "user_security.password_change_required"))
			return
		}
		if h.tokenService == nil {
			respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.login_token_failed"))
			return
		}
		expiresAt := time.Now().UTC().Add(24 * time.Hour)
		token, err := h.tokenService.CreateToken(ctx, accountID, accountType, "login", []string{"global"}, &expiresAt)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.login_token_failed"))
			return
		}
		if h.adminHandler != nil {
			recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, loginAuthMethod, "")
		}
		respondJSON(w, http.StatusOK, map[string]any{"token": token, "must_change_password": true})
		return
	}
	if isForm {
		if err := h.createBrowserSessionWithAuthMethod(w, r, accountType, accountID, loginAuthMethod); err != nil {
			renderErr(i18n.T(i18n.LangFromContext(r.Context()), "auth.login_session_failed"), identifier)
			return
		}
		destination := "/users/dashboard"
		if accountType == "admin" && h.adminHandler != nil {
			destination = h.adminHandler.basePath()
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	if h.tokenService == nil {
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.login_token_failed"))
		return
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	token, err := h.tokenService.CreateToken(ctx, accountID, accountType, "login", []string{"global"}, &expiresAt)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "auth.login_token_failed"))
		return
	}
	if h.adminHandler != nil {
		recordLoginAudit(r, h.authService, h.adminHandler.auditService, accountType, accountID, "password", "")
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"token": token,
	})
}

func (h *AuthUserHandler) createBrowserSession(w http.ResponseWriter, r *http.Request, accountType string, accountID int64) error {
	return h.createBrowserSessionWithAuthMethod(w, r, accountType, accountID, "password")
}

func (h *AuthUserHandler) createBrowserSessionWithAuthMethod(w http.ResponseWriter, r *http.Request, accountType string, accountID int64, authMethod string) error {
	if accountType == "admin" {
		admin, err := h.authService.GetAdminByID(r.Context(), accountID)
		if err != nil {
			return err
		}
		if h.adminHandler == nil {
			return fmt.Errorf("admin session handler unavailable")
		}
		return h.adminHandler.createAdminSessionWithAuthMethod(w, r, admin, authMethod, "")
	}
	sessionID, isNewLogin, err := h.authService.CreateUserSessionWithMetadata(r.Context(), accountID, false, realClientIP(r), r.UserAgent())
	if err != nil {
		return err
	}
	if isNewLogin {
		notifyNewUserLogin(r, h.authService, h.notifications, h.emailService, h.loginLocation, accountID, realClientIP(r), r.UserAgent())
	}
	if h.adminHandler != nil {
		recordLoginAudit(r, h.authService, h.adminHandler.auditService, "user", accountID, "password", "")
	}
	maxAge := int(h.authService.SessionMaxAge("user").Seconds())
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, "user", &http.Cookie{Name: h.authService.SessionCookieName("user"), Value: sessionID, Path: "/", MaxAge: maxAge, HttpOnly: httpOnly, Secure: secure, SameSite: sameSite}) {
		return errors.New("unable to sign user session cookie")
	}
	return nil
}

// Logout handles user logout
func (h *AuthUserHandler) Logout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	adminCookieName := h.authService.SessionCookieName("admin")
	userCookieName := h.authService.SessionCookieName("user")
	adminCookie, adminErr := r.Cookie(adminCookieName)
	userCookie, userErr := r.Cookie(userCookieName)
	var idpLogoutURL string
	var revokeErr error
	if h.oidcRPLogout != nil {
		if adminErr == nil && adminCookie.Value != "" {
			idpLogoutURL = h.oidcRPLogout(ctx, r, "admin", adminCookie.Value)
		}
		if idpLogoutURL == "" && userErr == nil && userCookie.Value != "" {
			idpLogoutURL = h.oidcRPLogout(ctx, r, "user", userCookie.Value)
		}
	}
	if adminErr == nil && adminCookie.Value != "" {
		if h.adminHandler != nil {
			recordSessionLogoutAudit(r, h.authService, h.adminHandler.auditService, "admin", adminCookie.Value)
		}
		if err := h.authService.DeleteSession(ctx, adminCookie.Value); err != nil {
			revokeErr = err
		}
	}
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	http.SetCookie(w, &http.Cookie{Name: adminCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: httpOnly, Secure: secure, SameSite: sameSite})

	if userErr == nil && userCookie.Value != "" {
		if h.adminHandler != nil {
			recordSessionLogoutAudit(r, h.authService, h.adminHandler.auditService, "user", userCookie.Value)
		}
		// cookie.Value is a user_sessions row (created via
		// CreateUserSession), not an admin_sessions row, so RevokeSession
		// (not DeleteSession, which only targets admin_sessions) is
		// required to actually invalidate it on logout.
		if err := h.authService.RevokeSession(ctx, userCookie.Value); err != nil && revokeErr == nil {
			revokeErr = err
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     userCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: sameSite,
	})
	if revokeErr != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)

	if r.Header.Get("Accept") == "application/json" {
		respondJSON(w, http.StatusOK, map[string]bool{"success": true})
	} else if idpLogoutURL != "" {
		http.Redirect(w, r, idpLogoutURL, http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// APILogout revokes the bearer token used for this authenticated API request.
func (h *AuthUserHandler) APILogout(w http.ResponseWriter, r *http.Request) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || (record.OwnerType != "admin" && record.OwnerType != "user") {
		respondError(w, http.StatusUnauthorized, i18n.T(i18n.LangFromContext(r.Context()), "errors.unauthorized"))
		return
	}
	if h.tokenService == nil {
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "user_security.internal_error"))
		return
	}
	if err := h.tokenService.RevokeToken(r.Context(), record.ID, record.OwnerType, record.OwnerID); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "user_security.internal_error"))
		return
	}
	setClearSiteDataHeader(w, clearSiteDataTokenRevocation)
	respondJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// APIRefreshSession rotates a cookie-backed web session and extends its idle expiry.
func (h *AuthUserHandler) APIRefreshSession(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	respondSessionError := func(err error) {
		if errors.Is(err, service.ErrInvalidWebSession) {
			respondError(w, http.StatusUnauthorized, i18n.T(lang, "errors.unauthorized"))
			return
		}
		log.Printf("[auth] unable to refresh web session: %v", err)
		respondError(w, http.StatusInternalServerError, i18n.T(lang, "user_security.internal_error"))
	}
	if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) > 0 && strings.EqualFold(fields[0], "Bearer") {
		respondError(w, http.StatusBadRequest, i18n.T(lang, "errors.bad_request"))
		return
	}
	adminCookieName := h.cfg.Server.Session.Admin.CookieName
	if adminCookieName == "" {
		adminCookieName = "admin_session"
	}
	userCookieName := h.cfg.Server.Session.User.CookieName
	if userCookieName == "" {
		userCookieName = "user_session"
	}
	adminCookie, adminErr := r.Cookie(adminCookieName)
	userCookie, userErr := r.Cookie(userCookieName)
	hasAdmin := adminErr == nil && adminCookie.Value != ""
	hasUser := userErr == nil && userCookie.Value != ""
	if hasAdmin == hasUser {
		if hasAdmin {
			respondError(w, http.StatusBadRequest, i18n.T(lang, "errors.bad_request"))
		} else {
			respondError(w, http.StatusUnauthorized, i18n.T(lang, "errors.unauthorized"))
		}
		return
	}
	userType, oldID := "user", ""
	if hasAdmin {
		userType, oldID = "admin", adminCookie.Value
		if _, err := h.authService.ValidateSession(r.Context(), oldID); err != nil {
			respondSessionError(err)
			return
		}
	} else {
		oldID = userCookie.Value
		if _, err := h.authService.ValidateUserSession(r.Context(), oldID); err != nil {
			respondSessionError(err)
			return
		}
	}
	refreshed, err := h.authService.RefreshWebSession(r.Context(), userType, oldID)
	if err != nil {
		respondSessionError(err)
		return
	}
	cookieName := h.cfg.Server.Session.User.CookieName
	if userType == "admin" {
		cookieName = h.cfg.Server.Session.Admin.CookieName
	}
	if cookieName == "" {
		cookieName = userType + "_session"
	}
	maxAge := int(time.Until(refreshed.AbsoluteExpiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, userType, &http.Cookie{
		Name:     cookieName,
		Value:    refreshed.Token,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  refreshed.AbsoluteExpiresAt,
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: sameSite,
	}) {
		return
	}
	respondJSON(w, http.StatusOK, map[string]time.Time{"expires_at": refreshed.ExpiresAt})
}

func localizedRegistrationValidationError(r *http.Request, err error) string {
	lang := i18n.LangFromContext(r.Context())
	message := err.Error()
	switch {
	case message == "username must be at least 2 characters":
		return i18n.T(lang, "auth.username_min_length")
	case message == "username cannot exceed 39 characters":
		return i18n.T(lang, "auth.username_max_length")
	case message == "username must contain only lowercase letters, numbers, and hyphens, and start and end with a letter or number":
		return i18n.T(lang, "auth.username_format")
	case message == "username cannot contain consecutive hyphens":
		return i18n.T(lang, "auth.username_consecutive_hyphens")
	case strings.HasPrefix(message, "username contains blocked word:"):
		return i18n.T(lang, "auth.username_unavailable")
	case message == "email is required":
		return i18n.T(lang, "auth.email_required")
	case message == "please enter a valid email address":
		return i18n.T(lang, "auth.email_invalid")
	default:
		return i18n.T(lang, "auth.registration_failed")
	}
}
