package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// UserHandler handles user profile and settings pages
type UserHandler struct {
	authService         *service.AuthService
	tokenService        *service.TokenService
	urlService          *service.URLService
	billingService      *service.BillingService
	notificationService *service.NotificationService
	consentService      *service.UserConsentService
	userDataService     *service.UserDataService
	totpService         *service.TOTPService
	webauthnService     *service.WebAuthnService
	auditService        *service.AuditService
	orgService          *service.OrgService
	emailService        *service.EmailService
	renderer            *tmpl.Renderer
	cfg                 *config.ServerConfig
	notificationSockets *notificationSocketRegistry
}

type publicProfilePageData struct {
	tmpl.Data
	Username      string
	DisplayName   string
	Bio           string
	AvatarURL     string
	Email         string
	Verified      bool
	CreatedAt     time.Time
	Organizations []*service.OrgSummary
}

// SetBillingService attaches optional user-owned billing operations.
func (h *UserHandler) SetBillingService(billing *service.BillingService) { h.billingService = billing }

// SetNotificationService attaches the persistent regular-user notification center.
func (h *UserHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

// SetConsentServices attaches append-only consent history and its audit log.
func (h *UserHandler) SetConsentServices(consents *service.UserConsentService, audit *service.AuditService) {
	h.consentService = consents
	h.auditService = audit
}

func (h *UserHandler) SetUserDataServices(data *service.UserDataService, totp *service.TOTPService, webauthn *service.WebAuthnService) {
	h.userDataService = data
	h.totpService = totp
	h.webauthnService = webauthn
}

// SetOrgService enables billing authorization against existing org membership.
func (h *UserHandler) SetOrgService(orgs *service.OrgService) { h.orgService = orgs }

// SetEmailService attaches verification delivery for user email changes.
func (h *UserHandler) SetEmailService(email *service.EmailService) { h.emailService = email }

// NewUserHandler creates a new user handler
func NewUserHandler(
	authService *service.AuthService,
	tokenService *service.TokenService,
	urlService *service.URLService,
	renderer *tmpl.Renderer,
	cfg *config.ServerConfig,
) *UserHandler {
	return &UserHandler{
		authService:         authService,
		tokenService:        tokenService,
		urlService:          urlService,
		renderer:            renderer,
		cfg:                 cfg,
		notificationSockets: &notificationSocketRegistry{},
	}
}

// Profile renders the user profile page
func (h *UserHandler) Profile(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	data := struct {
		tmpl.Data
	}{
		Data: h.userPageData(r, "Profile", user),
	}
	h.renderer.Render(w, "template/user/profile.tmpl", data)
}

// PublicProfile renders a user's public profile only when it is public.
func (h *UserHandler) PublicProfile(w http.ResponseWriter, r *http.Request) {
	user, err := h.authService.GetUserByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil || user.Visibility != "public" {
		http.NotFound(w, r)
		return
	}
	data := publicProfilePageData{
		Data: h.userPageData(r, "Profile", nil), Username: user.Username,
		Verified: user.EmailVerified, CreatedAt: user.CreatedAt,
	}
	if user.DisplayName != nil {
		data.DisplayName = *user.DisplayName
	}
	if user.Bio != nil {
		data.Bio = *user.Bio
	}
	if user.ShowEmail {
		data.Email = user.Email
	}
	if user.ShowOrgs && h.orgService != nil {
		data.Organizations, err = h.orgService.GetUserPublicOrganizations(r.Context(), user.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	data.AvatarURL = avatarURLsForRequest(r, service.AvatarSettings{Type: user.AvatarType, URL: user.AvatarURL}, user.Email, "user", user.ID)["256"]
	h.renderer.Render(w, "template/user/public_profile.tmpl", data)
}

// APIPublicProfile returns only the fields allowed by the user's public profile settings.
func (h *UserHandler) APIPublicProfile(w http.ResponseWriter, r *http.Request) {
	user, err := h.authService.GetUserByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil || user.Visibility != "public" {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	profile := map[string]any{
		"username": user.Username, "avatar": map[string]string{"256": avatarURLsForRequest(r, service.AvatarSettings{Type: user.AvatarType, URL: user.AvatarURL}, user.Email, "user", user.ID)["256"]},
		"verified": user.EmailVerified, "created_at": user.CreatedAt,
	}
	if user.DisplayName != nil {
		profile["display_name"] = *user.DisplayName
	}
	if user.Bio != nil {
		profile["bio"] = *user.Bio
	}
	if user.ShowEmail {
		profile["email"] = user.Email
	}
	if user.ShowOrgs && h.orgService != nil {
		orgs, err := h.orgService.GetUserPublicOrganizations(r.Context(), user.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		publicOrgs := make([]map[string]string, 0, len(orgs))
		for _, org := range orgs {
			publicOrgs = append(publicOrgs, map[string]string{"name": org.Name, "slug": org.Slug})
		}
		profile["organizations"] = publicOrgs
	}
	respondJSON(w, http.StatusOK, profile)
}

// Settings renders the user settings page
func (h *UserHandler) Settings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	var flash *tmpl.Flash
	if r.URL.Query().Get("saved") == "1" {
		flash = &tmpl.Flash{Type: "success", Message: "Settings saved."}
	}
	if r.Method == http.MethodPost {
		if err := parseAvatarSettingsForm(w, r); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		if r.PostFormValue("avatar_action") != "" {
			if err := h.updateUserAvatarFromForm(w, r, user); err != nil {
				flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.profile.avatar_save_failed")}
			} else {
				http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
				return
			}
		} else {
			displayName, bio := r.PostFormValue("display_name"), r.PostFormValue("bio")
			location, website, timezone := r.PostFormValue("location"), r.PostFormValue("website"), r.PostFormValue("timezone")
			profile, err := h.authService.UpdateUserAccountSettings(r.Context(), user.ID, service.UserAccountSettingsUpdate{
				DisplayName: &displayName, Bio: &bio, Location: &location, Website: &website, Timezone: &timezone,
			})
			if err != nil {
				flash = &tmpl.Flash{Type: "danger", Message: "Could not save profile settings."}
			} else {
				user.DisplayName, user.Bio = profile.DisplayName, profile.Bio
				http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
				return
			}
		}
	}
	data := struct {
		tmpl.Data
		AvatarType    string
		AvatarURL     string
		AvatarPreview string
		AllowAvatar   bool
		DisplayName   string
		Bio           string
		Location      string
		Website       string
		Timezone      string
	}{
		Data:        h.userPageData(r, "Settings", user),
		AllowAvatar: h.cfg != nil && h.cfg.Server.Users.Profile.AllowAvatar,
	}
	data.Flash = flash
	if settings, email, err := h.authService.GetUserAvatar(r.Context(), user.ID); err == nil {
		data.AvatarType = settings.Type
		if settings.URL != nil {
			data.AvatarURL = *settings.URL
		}
		data.AvatarPreview = avatarURLsForRequest(r, settings, email, "user", user.ID)["128"]
	} else if flash == nil {
		data.Flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.profile.avatar_load_failed")}
	}
	if user.DisplayName != nil {
		data.DisplayName = *user.DisplayName
	}
	if user.Bio != nil {
		data.Bio = *user.Bio
	}
	if account, err := h.authService.GetUserAccountSettings(r.Context(), user.ID); err == nil {
		if account.DisplayName != nil {
			data.DisplayName = *account.DisplayName
		}
		if account.Bio != nil {
			data.Bio = *account.Bio
		}
		data.Location, data.Website = account.Location, account.Website
		if account.Timezone != nil {
			data.Timezone = *account.Timezone
		}
	}
	h.renderer.Render(w, "template/user/settings.tmpl", data)
}

// PrivacySettings renders and updates the current user's profile visibility preferences.
func (h *UserHandler) PrivacySettings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	var flash *tmpl.Flash
	if r.URL.Query().Get("saved") == "1" {
		flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.settings_privacy.saved")}
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "users.settings_privacy.invalid_form"), http.StatusBadRequest)
			return
		}
		formFlag := func(name string) bool {
			for _, value := range r.PostForm[name] {
				if value == "1" {
					return true
				}
			}
			return false
		}
		visibility := r.PostFormValue("visibility")
		if visibility != "public" && visibility != "private" {
			flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.settings_privacy.invalid_visibility")}
		} else {
			orgVisibility := formFlag("org_visibility")
			showEmail := formFlag("show_email")
			showOrgs := formFlag("show_orgs")
			_, err := h.authService.UpdateUserPrivacy(r.Context(), user.ID, service.UserPrivacyUpdate{
				Visibility: &visibility, OrgVisibility: &orgVisibility, ShowEmail: &showEmail,
				ShowOrgs: &showOrgs,
			})
			if err != nil {
				flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.settings_privacy.save_failed")}
			} else {
				http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
				return
			}
		}
	}

	data := struct {
		tmpl.Data
		Visibility    string
		OrgVisibility bool
		ShowEmail     bool
		ShowOrgs      bool
	}{
		Data:          h.userPageData(r, "Privacy Settings", user),
		Visibility:    user.Visibility,
		OrgVisibility: user.OrgVisibility,
		ShowEmail:     user.ShowEmail,
		ShowOrgs:      user.ShowOrgs,
	}
	data.Flash = flash
	h.renderer.Render(w, "template/user/privacy_settings.tmpl", data)
}

func (h *UserHandler) AppearanceSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	prefs, err := h.authService.GetUserAppearancePreferences(r.Context(), user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	user.Theme, user.FontSize, user.ReduceMotion = prefs.Theme, prefs.FontSize, prefs.ReduceMotion
	user.DateFormat, user.TimeFormat = prefs.DateFormat, prefs.TimeFormat
	flash := (*tmpl.Flash)(nil)
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		prefs = service.UserAppearancePreferences{
			Theme: r.PostFormValue("theme"), FontSize: r.PostFormValue("font_size"),
			ReduceMotion: r.PostFormValue("reduce_motion") == "on",
			DateFormat:   r.PostFormValue("date_format"), TimeFormat: r.PostFormValue("time_format"),
		}
		if err := h.authService.SaveUserAppearancePreferences(r.Context(), user.ID, prefs); err != nil {
			flash = &tmpl.Flash{Type: "danger", Message: i18n.Tr(r, "admin_config.invalid_request")}
		} else {
			user.Theme, user.FontSize, user.ReduceMotion = prefs.Theme, prefs.FontSize, prefs.ReduceMotion
			user.DateFormat, user.TimeFormat = prefs.DateFormat, prefs.TimeFormat
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "preferences.saved")}
	}
	data := struct {
		tmpl.Data
		Theme        string
		FontSize     string
		ReduceMotion bool
		DateFormat   string
		TimeFormat   string
	}{Data: h.userPageData(r, i18n.Tr(r, "preferences.title"), user), Theme: user.Theme, FontSize: user.FontSize, ReduceMotion: user.ReduceMotion, DateFormat: user.DateFormat, TimeFormat: user.TimeFormat}
	data.Flash = flash
	h.renderer.Render(w, "template/user/appearance.tmpl", data)
}

// Tokens renders the API tokens management page (GET) and handles create/revoke (POST)
func (h *UserHandler) Tokens(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	ctx := r.Context()

	type pageData struct {
		tmpl.Data
		Tokens    []*service.TokenRecord
		NewToken  string
		Scope     string
		Flash     *tmpl.Flash
		TokenPath string
		BackPath  string
		BackLabel string
	}

	tokenPath := "/users/tokens"
	backPath := "/users/dashboard"
	backLabel := i18n.T(i18n.LangFromContext(r.Context()), "pages.back_dashboard")
	scope := "global"
	if strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/server/preferences/tokens") {
		tokenPath = "/server/preferences/tokens"
		backPath = "/server/preferences"
		backLabel = i18n.T(i18n.LangFromContext(r.Context()), "preferences.title")
	}
	renderPage := func(newToken string, flash *tmpl.Flash) {
		tokens, _ := h.tokenService.ListTokens(ctx, "user", user.ID)
		base := h.userPageData(r, "API Tokens", user)
		base.Flash = flash
		d := pageData{
			Data:      base,
			Tokens:    tokens,
			NewToken:  newToken,
			Scope:     scope,
			TokenPath: tokenPath,
			BackPath:  backPath,
			BackLabel: backLabel,
		}
		h.renderer.Render(w, "template/user/tokens.tmpl", d)
	}

	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		action := r.PostFormValue("action")
		switch action {
		case "create":
			name := strings.TrimSpace(r.PostFormValue("token_name"))
			scope = strings.TrimSpace(r.PostFormValue("scope"))
			if scope == "" {
				scope = "global"
			}
			if name == "" {
				renderPage("", &tmpl.Flash{Type: "danger", Message: "Token name is required."})
				return
			}
			if !validUserAPITokenScope(scope) {
				renderPage("", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_scope")})
				return
			}
			choice := r.PostFormValue("expires_in")
			var expiresAt *time.Time
			if choice != "" && choice != "default" && choice != "0" {
				days, parseErr := strconv.Atoi(choice)
				if parseErr != nil || days < 1 {
					renderPage("", &tmpl.Flash{Type: "danger", Message: "Invalid token expiry."})
					return
				}
				expiry := time.Now().UTC().AddDate(0, 0, days)
				expiresAt = &expiry
			}
			var plain string
			var err error
			scopes := []string{scope}
			if choice == "0" {
				plain, err = h.tokenService.CreateToken(ctx, user.ID, "user", name, scopes, nil)
			} else {
				plain, err = h.tokenService.CreateAPIToken(ctx, user.ID, "user", name, scopes, expiresAt)
			}
			if err != nil {
				if errors.Is(err, service.ErrTokenExpiryTooLong) {
					renderPage("", &tmpl.Flash{Type: "danger", Message: "Token expiry exceeds the configured maximum."})
					return
				}
				renderPage("", &tmpl.Flash{Type: "danger", Message: "Failed to create token."})
				return
			}
			h.notifyUserPreferenceEvent(r, user.ID, "api_token_created")
			renderPage(plain, &tmpl.Flash{Type: "success", Message: "Token created. Copy it now — it will not be shown again."})
			return

		case "revoke":
			idStr := r.PostFormValue("token_id")
			tokenID, err := strconv.ParseInt(idStr, 10, 64)
			if err != nil {
				renderPage("", &tmpl.Flash{Type: "danger", Message: "Invalid token ID."})
				return
			}
			if err := h.tokenService.RevokeToken(ctx, tokenID, "user", user.ID); err != nil {
				renderPage("", &tmpl.Flash{Type: "danger", Message: "Failed to revoke token."})
				return
			}
			h.notifyUserPreferenceEvent(r, user.ID, "api_token_revoked")
			baseURL := strings.TrimRight(config.RequestBaseURL(r, h.cfg.Server.BaseURL), "/")
			http.Redirect(w, r, baseURL+tokenPath, http.StatusSeeOther)
			return
		}
	}

	oneTimeToken := ""
	if r.Method == http.MethodGet {
		oneTimeToken = consumeOneTimeTokenCookie(w, r, tokenPath)
	}
	renderPage(oneTimeToken, nil)
}

func (h *UserHandler) RotateTokenPageAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		http.NotFound(w, r)
		return
	}
	plaintext, token, err := h.tokenService.RotateToken(r.Context(), tokenID, "user", user.ID)
	if errors.Is(err, service.ErrTokenNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.auditService != nil {
		if err := h.auditService.RecordEvent(r.Context(), &user.ID, "user", "token.rotated", "token:"+strconv.FormatInt(token.ID, 10), "", realClientIP(r), r.UserAgent()); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	setOneTimeTokenCookie(w, r, "/users/tokens", plaintext)
	h.notifyUserPreferenceEvent(r, user.ID, "api_token_rotated")
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

// DeleteTokenPageAction handles the CSRF-protected no-JavaScript token delete route.
func (h *UserHandler) DeleteTokenPageAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		http.NotFound(w, r)
		return
	}
	if err := h.tokenService.RevokeToken(r.Context(), tokenID, "user", user.ID); err != nil {
		http.NotFound(w, r)
		return
	}
	h.notifyUserPreferenceEvent(r, user.ID, "api_token_revoked")
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

// Security renders the security settings page
func (h *UserHandler) Security(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	data := struct {
		tmpl.Data
		TOTPEnabled      bool
		RecoveryKeyCount int
	}{
		Data:        h.userPageData(r, "Security Settings", user),
		TOTPEnabled: user.TOTPEnabled,
	}
	h.renderer.Render(w, "template/user/security.tmpl", data)
}

// currentAPIUser resolves the caller of a /api/v1/users/* request. These
// routes only run BearerAuthMiddleware (see server.go), which attaches a
// *service.TokenRecord, not a session *service.User — so falling back to
// getUserFromRequest alone would 401 every Bearer-authenticated call.
// Session-authenticated callers (if any reach these routes) are still
// honored first; Bearer "user" tokens are resolved to their full User via
// authService.GetUserByID. Admin/org tokens are rejected — PART 14 scopes
// /users/* to the current user's own resources.
func (h *UserHandler) currentAPIUser(r *http.Request) (*service.User, bool) {
	if user, ok := getUserFromRequest(r); ok {
		return user, true
	}
	rec, ok := getBearerFromRequest(r)
	if !ok || !strings.EqualFold(rec.OwnerType, "user") {
		return nil, false
	}
	user, err := h.authService.GetUserByID(r.Context(), rec.OwnerID)
	if err != nil {
		return nil, false
	}
	return user, true
}

// APIProfile returns the current user's profile as JSON for GET /api/v1/users.
func (h *UserHandler) APIProfile(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, 401, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	type profileData struct {
		ID          int64   `json:"id"`
		Username    string  `json:"username"`
		Email       string  `json:"email"`
		DisplayName *string `json:"display_name"`
		Timezone    string  `json:"timezone"`
		Avatar      any     `json:"avatar"`
	}
	avatarSettings := service.AvatarSettings{Type: user.AvatarType, URL: user.AvatarURL}
	respondJSON(w, 200, profileData{
		ID:          user.ID,
		Username:    user.Username,
		Email:       user.Email,
		DisplayName: user.DisplayName,
		Timezone:    user.Timezone,
		Avatar:      map[string]any{"type": avatarSettings.Type, "urls": avatarURLsForRequest(r, avatarSettings, user.Email, "user", user.ID)},
	})
}

// updateProfileRequest is the partial-update body for PATCH /api/v1/users.
// Pointer fields distinguish "not sent" (nil) from "sent empty" so callers
// can clear display_name/bio without also touching email.
type updateProfileRequest struct {
	DisplayName *string `json:"display_name"`
	Bio         *string `json:"bio"`
	Email       *string `json:"email"`
	Timezone    *string `json:"timezone"`
}

// APIUpdateProfile handles PATCH /api/v1/users — partial update of the
// current Bearer-authenticated user's profile per AI.md PART 14.
func (h *UserHandler) APIUpdateProfile(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	var req updateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if req.Email == nil && req.DisplayName == nil && req.Bio == nil && req.Timezone == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		if _, err := time.LoadLocation(strings.TrimSpace(*req.Timezone)); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}

	updated, err := h.authService.UpdateUserProfile(r.Context(), user.ID, req.DisplayName, req.Bio, req.Email)
	if err != nil {
		if err == service.ErrEmailAlreadyInUse {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if req.Timezone != nil {
		if err := h.authService.UpdateUserTimezone(r.Context(), user.ID, *req.Timezone); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		updated.Timezone = strings.TrimSpace(*req.Timezone)
	}
	h.notifyUserPreferenceEvent(r, user.ID, "profile_updated")

	type profileData struct {
		ID          int64   `json:"id"`
		Username    string  `json:"username"`
		Email       string  `json:"email"`
		DisplayName *string `json:"display_name"`
		Bio         *string `json:"bio"`
		Timezone    string  `json:"timezone"`
		Avatar      any     `json:"avatar"`
	}
	avatarSettings := service.AvatarSettings{Type: updated.AvatarType, URL: updated.AvatarURL}
	respondJSON(w, http.StatusOK, profileData{
		ID:          updated.ID,
		Username:    updated.Username,
		Email:       updated.Email,
		DisplayName: updated.DisplayName,
		Bio:         updated.Bio,
		Timezone:    updated.Timezone,
		Avatar:      map[string]any{"type": avatarSettings.Type, "urls": avatarURLsForRequest(r, avatarSettings, updated.Email, "user", updated.ID)},
	})
}

// createTokenRequest is the body for POST /api/v1/users/tokens.
type createTokenRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	ExpiresIn *int   `json:"expires_in_days"`
}

// APICreateToken handles POST /api/v1/users/tokens — creates a new API
// token for the current Bearer-authenticated user. The plaintext token is
// only ever returned in this response; it is never stored or shown again.
func (h *UserHandler) APICreateToken(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	var req createTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "global"
	}
	if !validUserAPITokenScope(scope) {
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_scope"))
		return
	}
	var expiresAt *time.Time
	if req.ExpiresIn != nil {
		if *req.ExpiresIn < 0 {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if *req.ExpiresIn > 0 {
			expiry := time.Now().UTC().AddDate(0, 0, *req.ExpiresIn)
			expiresAt = &expiry
		}
	}
	var plain string
	var err error
	scopes := []string{scope}
	if req.ExpiresIn != nil && *req.ExpiresIn == 0 {
		plain, err = h.tokenService.CreateToken(r.Context(), user.ID, "user", name, scopes, nil)
	} else {
		plain, err = h.tokenService.CreateAPIToken(r.Context(), user.ID, "user", name, scopes, expiresAt)
	}
	if err != nil {
		if errors.Is(err, service.ErrTokenExpiryTooLong) {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.notifyUserPreferenceEvent(r, user.ID, "api_token_created")

	type tokenCreatedData struct {
		Token string `json:"token"`
		Scope string `json:"scope"`
	}
	respondJSON(w, http.StatusCreated, tokenCreatedData{Token: plain, Scope: scope})
}

func validUserAPITokenScope(scope string) bool {
	return scope == "global" || scope == "read-write" || scope == "read"
}

// APIRevokeToken handles DELETE /api/v1/users/tokens/{id} — revokes one of
// the current user's own API tokens. RevokeToken itself scopes the delete
// to ownerID so a caller cannot revoke another user's token.
func (h *UserHandler) APIRevokeToken(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	idStr := chi.URLParam(r, "token_id")
	if idStr == "" {
		idStr = chi.URLParam(r, "id")
	}
	tokenID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.tokenService.RevokeToken(r.Context(), tokenID, "user", user.ID); err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	h.notifyUserPreferenceEvent(r, user.ID, "api_token_revoked")
	w.WriteHeader(http.StatusNoContent)
}

// APIRotateToken rotates one of the caller's own tokens and returns its
// plaintext once. RotateToken scopes the update to the authenticated owner.
func (h *UserHandler) APIRotateToken(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	plaintext, token, err := h.tokenService.RotateToken(r.Context(), tokenID, "user", user.ID)
	if errors.Is(err, service.ErrTokenNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.auditService != nil {
		if err := h.auditService.RecordEvent(r.Context(), &user.ID, "user", "token.rotated", "token:"+strconv.FormatInt(token.ID, 10), "", realClientIP(r), r.UserAgent()); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
	}
	h.notifyUserPreferenceEvent(r, user.ID, "api_token_rotated")
	respondJSON(w, http.StatusOK, map[string]any{"id": token.ID, "token": plaintext})
}

// APITokens returns the current user's API tokens as JSON for GET /api/v1/users/tokens.
func (h *UserHandler) APITokens(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, 401, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	tokens, err := h.tokenService.ListTokens(r.Context(), "user", user.ID)
	if err != nil {
		respondError(w, 500, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, 200, tokens)
}

// APIGetToken returns safe metadata for one of the current user's API tokens.
func (h *UserHandler) APIGetToken(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	tokens, err := h.tokenService.ListTokens(r.Context(), "user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	for _, token := range tokens {
		if token.ID == tokenID {
			respondJSON(w, http.StatusOK, map[string]any{
				"id": token.ID, "name": token.Name, "prefix": token.TokenPrefix, "masked": token.Masked(),
				"scope": token.Scope, "expires_at": token.ExpiresAt,
				"created_at": token.CreatedAt, "last_used_at": token.LastUsedAt,
			})
			return
		}
	}
	respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
}

// APISettings returns the current user's settings as JSON for GET /api/v1/users/settings.
func (h *UserHandler) APISettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	settings, err := h.authService.GetUserAccountSettings(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, settings)
}

// APIUpdateSettings updates the authenticated user's account settings.
func (h *UserHandler) APIUpdateSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var fields map[string]json.RawMessage
	if err := decodeSettingsObject(w, r, &fields); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	allowed := map[string]bool{"display_name": true, "bio": true, "location": true, "website": true, "timezone": true}
	if !validateSettingsKeys(fields, allowed) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	update := service.UserAccountSettingsUpdate{}
	for key, raw := range fields {
		value := ""
		if key == "timezone" && strings.TrimSpace(string(raw)) == "null" {
			update.Timezone = &value
			continue
		}
		if err := json.Unmarshal(raw, &value); err != nil {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
			return
		}
		switch key {
		case "display_name":
			update.DisplayName = &value
		case "bio":
			update.Bio = &value
		case "location":
			update.Location = &value
		case "website":
			update.Website = &value
		case "timezone":
			update.Timezone = &value
		}
	}
	if len(fields) == 0 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	settings, err := h.authService.UpdateUserAccountSettings(r.Context(), user.ID, update)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	respondJSON(w, http.StatusOK, settings)
}

// APIAppearanceSettings returns the authenticated user's appearance settings.
func (h *UserHandler) APIAppearanceSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	prefs, err := h.authService.GetUserAppearancePreferences(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, prefs)
}

// APIUpdateAppearanceSettings updates only the caller's appearance settings.
func (h *UserHandler) APIUpdateAppearanceSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var fields map[string]json.RawMessage
	if err := decodeSettingsObject(w, r, &fields); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	allowed := map[string]bool{"theme": true, "font_size": true, "date_format": true, "time_format": true, "reduce_motion": true}
	if !validateSettingsKeys(fields, allowed) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if len(fields) == 0 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	prefs, err := h.authService.GetUserAppearancePreferences(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := mergeSettingsFields(fields, &prefs); err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.authService.SaveUserAppearancePreferences(r.Context(), user.ID, prefs); err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	respondJSON(w, http.StatusOK, prefs)
}

// APIPrivacySettings returns the authenticated user's privacy settings.
func (h *UserHandler) APIPrivacySettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	respondJSON(w, http.StatusOK, userPrivacySettings(user))
}

// APIUpdatePrivacySettings updates only the caller's privacy settings.
func (h *UserHandler) APIUpdatePrivacySettings(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var fields map[string]json.RawMessage
	if err := decodeSettingsObject(w, r, &fields); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	allowed := map[string]bool{"visibility": true, "org_visibility": true, "show_email": true, "show_orgs": true}
	if !validateSettingsKeys(fields, allowed) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var update service.UserPrivacyUpdate
	if err := mergeSettingsFields(fields, &update); err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if len(fields) == 0 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	updated, err := h.authService.UpdateUserPrivacy(r.Context(), user.ID, update)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	respondJSON(w, http.StatusOK, userPrivacySettings(updated))
}

func userPrivacySettings(user *service.User) map[string]any {
	return map[string]any{"visibility": user.Visibility, "show_email": user.ShowEmail, "show_orgs": user.ShowOrgs, "org_visibility": user.OrgVisibility}
}

func decodeSettingsObject(w http.ResponseWriter, r *http.Request, target *map[string]json.RawMessage) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(target); err != nil || *target == nil {
		return errors.New("invalid settings object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing settings data")
	}
	return nil
}

func validateSettingsKeys(fields map[string]json.RawMessage, allowed map[string]bool) bool {
	for key := range fields {
		if !allowed[key] {
			return false
		}
	}
	return true
}

func mergeSettingsFields(fields map[string]json.RawMessage, target any) error {
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

// APISecurity returns the current user's security settings as JSON for GET /api/v1/users/security.
func (h *UserHandler) APISecurity(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, 401, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	type securityData struct {
		TOTPEnabled bool `json:"totp_enabled"`
	}
	respondJSON(w, 200, securityData{
		TOTPEnabled: user.TOTPEnabled,
	})
}

// Dashboard renders the user dashboard with their URLs
func (h *UserHandler) Dashboard(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusFound)
		return
	}
	ctx := r.Context()

	urls, _ := h.urlService.ListByUser(ctx, user.ID, 50)

	base := h.userPageData(r, "Dashboard", user)
	// Surface feedback from the WebCreateURL/WebURLManage PRG redirects
	// (works without JavaScript per AI.md PART 16).
	if code := r.URL.Query().Get("created"); code != "" {
		base.Flash = &tmpl.Flash{Type: "success", Message: "Short link created: /" + code}
	} else if code := r.URL.Query().Get("deleted"); code != "" {
		base.Flash = &tmpl.Flash{Type: "success", Message: "Link deleted: " + code}
	}

	data := struct {
		tmpl.Data
		URLs interface{}
	}{
		Data: base,
		URLs: urls,
	}
	h.renderer.Render(w, "template/page/dashboard.tmpl", data)
}

// Bulk renders the bulk import/export page — links to CSV/JSON export and a
// file-upload import form. Reuses the existing BulkHandler.Export/Import
// (session-authenticated, registered alongside this route in server.go).
func (h *UserHandler) Bulk(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusFound)
		return
	}
	base := h.userPageData(r, "Bulk Import/Export", user)
	q := r.URL.Query()
	switch {
	case q.Get("import_error") != "":
		base.Flash = &tmpl.Flash{Type: "danger", Message: q.Get("import_error")}
	case q.Get("imported") != "":
		errCount := q.Get("errors")
		msg := "Imported " + q.Get("success") + " link(s)."
		if errCount != "" && errCount != "0" {
			msg += " " + errCount + " row(s) failed."
		}
		base.Flash = &tmpl.Flash{Type: "success", Message: msg}
	}
	data := struct {
		tmpl.Data
	}{
		Data: base,
	}
	h.renderer.Render(w, "template/page/url_bulk.tmpl", data)
}
