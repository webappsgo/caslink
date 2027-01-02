package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httputil"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/server/requestprivacy"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
	servertracking "github.com/webappsgo/caslink/src/server/tracking"
)

type torCircuitContextKey struct{}

type offlineVariantContextKey struct{}

const (
	platformRepositoryURL = "https://github.com/webappsgo/caslink"
	projectDocsURL        = "https://github.com/webappsgo/caslink/tree/main/docs"
)

func WithOfflineVariant(r *http.Request, variant string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), offlineVariantContextKey{}, variant))
}

func OfflineVariantFromRequest(r *http.Request) string {
	variant, _ := r.Context().Value(offlineVariantContextKey{}).(string)
	return variant
}

func writeIndentedJSON(w http.ResponseWriter, status int, value any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return jsonutil.Write(w, value)
}

func sessionCookieSettings(r *http.Request, settings config.SessionConfig) (bool, bool, http.SameSite) {
	secure := config.RequestProto(r) == "https"
	switch settings.Secure {
	case "true":
		secure = true
	case "false":
		secure = false
	}
	httpOnly := settings.HTTPOnly
	sameSite := http.SameSiteStrictMode
	switch strings.ToLower(strings.TrimSpace(settings.SameSite)) {
	case "lax":
		sameSite = http.SameSiteLaxMode
	case "none":
		sameSite = http.SameSiteNoneMode
	}
	return secure, httpOnly, sameSite
}

// WithTorCircuitID marks a request accepted by the dedicated Tor PROXY listener.
func WithTorCircuitID(r *http.Request, circuitID string) *http.Request {
	identity := "tor"
	if circuitID != "" {
		identity += ":" + circuitID
	}
	return r.WithContext(context.WithValue(r.Context(), torCircuitContextKey{}, identity))
}

// TorClientIdentity returns the privacy-safe identity attached by the Tor listener.
func TorClientIdentity(r *http.Request) (string, bool) {
	identity, ok := r.Context().Value(torCircuitContextKey{}).(string)
	return identity, ok
}

// realClientIP returns the normalized address resolved by the server's
// trusted-proxy middleware.
func realClientIP(r *http.Request) string {
	if identity, ok := TorClientIdentity(r); ok {
		return identity
	}
	return config.NormalizeClientIP(config.PeerIP(r.RemoteAddr))
}

// isTextBrowser identifies interactive browsers that cannot execute JavaScript.
func isTextBrowser(r *http.Request) bool {
	return httputil.IsTextBrowser(r)
}

// apiActorID returns the bearer token owner's ID for audit-log attribution
// on Bearer-authenticated API requests, or nil if unauthenticated.
func apiActorID(r *http.Request) *int64 {
	rec, ok := getBearerFromRequest(r)
	if !ok || rec == nil {
		return nil
	}
	id := rec.OwnerID
	return &id
}

// splitFormList splits a comma-separated form field (tags, geo_countries)
// into a trimmed, non-empty slice.
func splitFormList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// APIResponse is the canonical envelope for all JSON responses per
// AI.md PART 9 ("Response Format") and IDEA.md "API surface".
//
// Success (single):  {"ok": true, "data": {...}}
// Success (list):    {"ok": true, "data": [...], "pagination": {...}}
// Error:             {"ok": false, "error": "CODE", "message": "..."}
type APIResponse struct {
	OK         bool        `json:"ok"`
	Data       interface{} `json:"data,omitempty"`
	Pagination *Pagination `json:"pagination,omitempty"`
	Error      string      `json:"error,omitempty"`
	Message    string      `json:"message,omitempty"`
	Details    interface{} `json:"details,omitempty"`
}

// Pagination holds list pagination metadata per AI.md PART 9.
type Pagination struct {
	Page    int    `json:"page,omitempty"`
	Limit   int    `json:"limit"`
	Total   int    `json:"total,omitempty"`
	Pages   int    `json:"pages,omitempty"`
	Cursor  string `json:"cursor,omitempty"`
	HasMore *bool  `json:"has_more,omitempty"`
}

// NewPagination builds a Pagination value and clamps limit to sane bounds.
func NewPagination(page, limit, total int) *Pagination {
	if limit <= 0 {
		limit = 250
	}
	if limit > 250 {
		limit = 250
	}
	if page <= 0 {
		page = 1
	}
	pages := total / limit
	if total%limit != 0 {
		pages++
	}
	return &Pagination{Page: page, Limit: limit, Total: total, Pages: pages}
}

// respondJSON sends a canonical success envelope: {"ok":true,"data":data}.
// Pass http.StatusOK / StatusCreated etc.; the status is written before the
// body. The shape never varies — callers MUST NOT pre-wrap data themselves.
func respondJSON(w http.ResponseWriter, status int, data interface{}) {
	if err := writeIndentedJSON(w, status, APIResponse{OK: true, Data: data}); err != nil {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
	}
}

// respondError sends a canonical error envelope:
// {"ok":false,"error":"CODE","message":"..."}.
//
// The HTTP status determines the error code via errCodeFromStatus so that
// existing call sites (which historically passed only an HTTP status + a
// message) keep working unchanged while emitting the canonical shape.
func respondError(w http.ResponseWriter, status int, message string) {
	respondErrorWithData(w, status, message, nil)
}

func respondErrorCode(w http.ResponseWriter, status int, code, message string) {
	if err := writeIndentedJSON(w, status, APIResponse{OK: false, Error: code, Message: message}); err != nil {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
	}
}

func respondErrorWithDetails(w http.ResponseWriter, status int, code, message string, details interface{}) {
	if err := writeIndentedJSON(w, status, APIResponse{OK: false, Error: code, Message: message, Details: details}); err != nil {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
	}
}

func respondErrorWithData(w http.ResponseWriter, status int, message string, data interface{}) {
	if err := writeIndentedJSON(w, status, APIResponse{
		OK:      false,
		Data:    data,
		Error:   errCodeFromStatus(status),
		Message: message,
	}); err != nil {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
	}
}

// errCodeFromStatus maps an HTTP status code to the canonical error code
// listed in AI.md PART 9 → "Error Codes".
func errCodeFromStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusGone:
		return "GONE"
	case http.StatusUnprocessableEntity:
		return "VALIDATION_FAILED"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED"
	case http.StatusServiceUnavailable:
		return "MAINTENANCE"
	default:
		if status >= 500 {
			return "SERVER_ERROR"
		}
		return "ERROR"
	}
}

// ContextKey is the typed key used to attach values to request contexts.
// It MUST match the key used by the server.UserAuthMiddleware so that
// handlers see the value the middleware stored.
type ContextKey string

const (
	// UserContextKey is the context key for the authenticated *service.User.
	UserContextKey ContextKey = "user"
	// AdminContextKey is the context key for the authenticated *service.Admin.
	AdminContextKey ContextKey = "admin"
	// BearerContextKey is the context key for the *service.TokenRecord
	// attached by server.BearerAuthMiddleware on Bearer-authenticated API
	// requests.
	BearerContextKey ContextKey = "bearer_user"
	// CredentialFingerprintContextKey identifies the exact active session or bearer credential without retaining its secret.
	CredentialFingerprintContextKey ContextKey = "credential_fingerprint"
	// CustomDomainContextKey is the context key for the *service.CustomDomain
	// attached by server.CustomDomainMiddleware when a request arrives on a
	// verified, active custom domain (PART 36 resolver).
	CustomDomainContextKey ContextKey = "custom_domain"
)

// getUserFromRequest returns the authenticated user attached by the
// UserAuthMiddleware, or (nil, false) if no user is in context.
func getUserFromRequest(r *http.Request) (*service.User, bool) {
	user, ok := r.Context().Value(UserContextKey).(*service.User)
	return user, ok
}

// getBearerFromRequest returns the *service.TokenRecord attached by
// server.BearerAuthMiddleware, or (nil, false) if the request was not
// Bearer-authenticated.
func getBearerFromRequest(r *http.Request) (*service.TokenRecord, bool) {
	rec, ok := r.Context().Value(BearerContextKey).(*service.TokenRecord)
	return rec, ok
}

// getCustomDomainFromRequest returns the *service.CustomDomain attached by
// server.CustomDomainMiddleware, or (nil, false) when the request did not
// arrive on a verified, active custom domain.
func getCustomDomainFromRequest(r *http.Request) (*service.CustomDomain, bool) {
	cd, ok := r.Context().Value(CustomDomainContextKey).(*service.CustomDomain)
	return cd, ok
}

// csrfToken returns the CSRF token from the csrf_token cookie.
func csrfToken(r *http.Request) string {
	if c, err := r.Cookie("csrf_token"); err == nil {
		return c.Value
	}
	return ""
}

func setOneTimeTokenCookie(w http.ResponseWriter, r *http.Request, path, token string) {
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name: "rotated_api_token", Value: token, Path: path, MaxAge: 60,
		HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode,
	})
}

func consumeOneTimeTokenCookie(w http.ResponseWriter, r *http.Request, path string) string {
	cookie, err := r.Cookie("rotated_api_token")
	if err != nil || cookie.Value == "" {
		return ""
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name: "rotated_api_token", Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteStrictMode,
	})
	return cookie.Value
}

// newPageData builds a base tmpl.Data from config and request, optionally
// attaching the authenticated user. Includes language info for the UI selector
// per AI.md PART 31.
func newPageData(cfg *config.ServerConfig, r *http.Request, title string, user *service.User) tmpl.Data {
	timezone := requestTimeLocation(r, user).String()
	if user != nil {
		avatar := avatarURLsForRequest(r, service.AvatarSettings{Type: user.AvatarType, URL: user.AvatarURL}, user.Email, "user", user.ID)["32"]
		user.Avatar = &avatar
	}
	appName := cfg.Server.Branding.Title
	if appName == "" {
		appName = "Caslink"
	}
	appDesc := cfg.Server.Branding.Description
	if appDesc == "" {
		appDesc = "Self-hosted URL shortener"
	}

	// Resolve locale direction for the document root.
	activeLang := i18n.LangFromContext(r.Context())
	allLanguages := i18n.Languages()
	langs := allLanguages
	if len(cfg.Server.I18n.AvailableLanguages) > 0 {
		available := make(map[string]struct{}, len(cfg.Server.I18n.AvailableLanguages))
		for _, code := range cfg.Server.I18n.AvailableLanguages {
			available[strings.ToLower(strings.TrimSpace(code))] = struct{}{}
		}
		langs = make([]i18n.LanguageInfo, 0, len(available))
		for _, language := range allLanguages {
			if _, enabled := available[language.Code]; enabled {
				langs = append(langs, language)
			}
		}
	}
	direction := "ltr"
	activeLanguageName := activeLang
	var opts []tmpl.LangOption
	for _, l := range allLanguages {
		if l.Code == activeLang && l.Direction == "rtl" {
			direction = "rtl"
		}
		if l.Code == activeLang {
			activeLanguageName = l.NativeName
		}
	}
	for _, l := range langs {
		opts = append(opts, tmpl.LangOption{
			Code:       l.Code,
			NativeName: l.NativeName,
			Active:     l.Code == activeLang,
		})
	}

	// Cookie-consent banner (PART 12): the server decides whether to render
	// the banner by looking for the cookie_consent cookie, so it works with
	// JavaScript disabled. When the cookie is absent, build the view.
	_, hasConsent := parseConsentCookie(r)
	var consentView *tmpl.ConsentView
	if !hasConsent {
		p := cfg.Server.Privacy
		consentView = &tmpl.ConsentView{
			Message:         p.GetConsentMessage(),
			PolicyText:      p.Consent.Policy.Text,
			PolicyURL:       p.Consent.Policy.URL,
			AcceptText:      p.Consent.Buttons.Accept,
			DeclineText:     p.Consent.Buttons.Decline,
			Position:        p.Consent.Position,
			ShowPreferences: p.Consent.ShowPreferences,
			PreferencesText: p.Consent.PreferencesText,
			DataSold:        p.Data.Sold,
		}
	}

	theme := cfg.Server.Branding.DefaultTheme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if user != nil && (user.Theme == "dark" || user.Theme == "light" || user.Theme == "auto") {
		theme = user.Theme
	}
	if user == nil && hasCurrentPreferenceConsent(r, cfg) {
		if c, err := r.Cookie("theme"); err == nil {
			switch c.Value {
			case "dark", "light", "auto":
				theme = c.Value
			}
		}
	}
	themeNext := "light"
	switch theme {
	case "light":
		themeNext = "auto"
	case "auto":
		themeNext = "dark"
	}
	_, languageCookieErr := r.Cookie("lang")
	baseURL := config.RequestBaseURL(r, cfg.Server.BaseURL)
	currentRoute := tmpl.TemplatePath(baseURL, r.URL.Path)
	requestHost := r.Host
	if hostname, _, err := net.SplitHostPort(requestHost); err == nil {
		requestHost = hostname
	}
	requestHost = strings.ToLower(strings.TrimSuffix(strings.Trim(requestHost, "[]"), "."))
	data := tmpl.Data{
		BaseURL:              baseURL,
		AppName:              appName,
		AppDesc:              appDesc,
		BuildStamp:           r.Header.Get("X-Build"),
		OfflineVariant:       OfflineVariantFromRequest(r),
		RuntimeCSSURL:        tmpl.RuntimeCSSURL(baseURL, cfg.Server.Branding.PrimaryColor, cfg.Server.Notifications.WebUI.Duration, cfg.Server.Notifications.WebUI.WarningDuration),
		ToastDuration:        cfg.Server.Notifications.WebUI.Duration,
		ToastWarningDuration: cfg.Server.Notifications.WebUI.WarningDuration,
		PlatformRepoURL:      platformRepositoryURL,
		DocsURL:              projectDocsURL,
		ThemeColor:           "#282a36",
		RobotsNoIndex:        r.URL.Path == "/server/contact" || r.URL.Path == "/server/contact/",
		Title:                title,
		CSRFToken:            csrfToken(r),
		Theme:                theme,
		Lang:                 activeLang,
		Timezone:             timezone,
		DateFormat:           userDateFormat(user),
		TimeFormat:           userTimeFormat(user),
		FontSize:             userFontSize(user),
		ReduceMotion:         userReduceMotion(user),
		Direction:            direction,
		TorEnabled:           cfg.Server.Tor.Enabled,
		TorExpose:            cfg.Server.Tor.Expose,
		I2PEnabled:           cfg.Server.I2P.Enabled,
		I2PExpose:            cfg.Server.I2P.Expose,
		RegistrationOpen:     cfg.Server.Users.Registration.PublicSelfRegistrationAllowed(),
		MultiUserEnabled:     true,
		SignedIn:             user != nil,
		FederationEnabled:    cfg.Server.Features.Federation.Enabled,
		ThemeNext:            themeNext,
		ActiveLanguageName:   activeLanguageName,
		LanguageCookieSet:    languageCookieErr == nil && hasCurrentPreferenceConsent(r, cfg),
		AvailableLanguages:   opts,
		User:                 user,
		HasConsentCookie:     hasConsent,
		Consent:              consentView,
		CurrentPath:          tmpl.TemplatePath(baseURL, r.URL.RequestURI()),
		CurrentRoute:         currentRoute,
		OnOverlay:            strings.HasSuffix(requestHost, ".onion") || strings.HasSuffix(requestHost, ".i2p"),
		GPCNotice:            requestprivacy.GPCOptOut(r),
		DNTNotice:            requestprivacy.FromRequest(r).DNTOptOut,
		Announcements:        activeAnnouncements(cfg, r),
	}
	if theme == "light" {
		data.ThemeColor = "#ffffff"
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/server/auth/login"), strings.HasSuffix(r.URL.Path, "/server/auth/2fa"):
		data.PageScripts = []string{"auth-passkey-login"}
	case strings.HasSuffix(r.URL.Path, "/users/security/passkeys"):
		data.PageScripts = []string{"user-security-passkeys", "recovery-key-download"}
	case strings.HasSuffix(r.URL.Path, "/profile/security"),
		strings.HasSuffix(r.URL.Path, "/profile/security/totp/setup"),
		strings.HasSuffix(r.URL.Path, "/profile/security/passkey/setup"),
		strings.HasSuffix(r.URL.Path, "/profile/security/totp/verify"),
		strings.HasSuffix(r.URL.Path, "/profile/security/totp/recovery-keys"):
		data.PageScripts = []string{"admin-security-passkeys", "recovery-key-download"}
	case strings.HasSuffix(r.URL.Path, "/"+cfg.Server.AdminPath+"/security"):
		data.PageScripts = []string{"admin-token-reauth"}
	case strings.HasSuffix(r.URL.Path, "/"+cfg.Server.AdminPath+"/nodes"):
		data.PageScripts = []string{"admin-cluster-key-reauth"}
	case strings.HasSuffix(r.URL.Path, "/debug/components"):
		data.PageScripts = []string{"debug-gallery"}
	}
	if cfg.Server.Tor.Expose {
		host := strings.ToLower(hostnameOnly(r.Host))
		onOverlay := config.RequestOverlayHost(r) != "" || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
		data.OnionLocation = buildOnionLocation(true, config.RequestOnionAdvertisement(r) != "", onOverlay, config.RequestOnionAdvertisement(r), data.CurrentPath)
	}
	if hasCurrentAnalyticsConsent(r, cfg) {
		authority := config.RequestAuthorityConfigured(r, cfg, cfg.Server.EffectivePortForProto(config.RequestProto(r)))
		if authority == "" {
			authority = r.Host
		}
		if hostname, _, err := net.SplitHostPort(authority); err == nil {
			authority = hostname
		}
		if !strings.HasSuffix(requestHost, ".onion") && !strings.HasSuffix(requestHost, ".i2p") && !strings.HasSuffix(strings.ToLower(authority), ".onion") && !strings.HasSuffix(strings.ToLower(authority), ".i2p") {
			trackingURL := strings.TrimRight(baseURL, "/") + "/server/tracking.js"
			if output, ok := servertracking.Build(cfg.Server.Tracking, trackingURL); ok {
				data.TrackingTags = template.HTML(output.Tags)
				data.TrackingNoscript = template.HTML(output.Noscript)
			}
		}
	}
	if registered, ok := operatorPageRenderers.Load(cfg); ok {
		pages := registered.(*PagesHandler)
		data.OperatorContent = func(name string) template.HTML { return pages.operatorHTML(r, name) }
	}
	return data
}

// OfflineVariant identifies the public rendering inputs without exposing a
// consent cookie value or any visitor identifier to the service worker.
func OfflineVariant(cfg *config.ServerConfig, r *http.Request) string {
	if cfg == nil || r == nil {
		return ""
	}
	theme := cfg.Server.Branding.DefaultTheme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	lang := i18n.LangFromContext(r.Context())
	if hasCurrentPreferenceConsent(r, cfg) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
		if cookie, err := r.Cookie("lang"); err == nil && isSupported(cookie.Value) {
			lang = cookie.Value
		}
	}
	consent := readConsentState(r)
	ccpaChoice := ""
	if cookie, err := r.Cookie("ccpa_opt_out"); err == nil {
		ccpaChoice = cookie.Value
	}
	consentValues := fmt.Sprintf("%t:%t:%t:%t:%t:%s", consent.Essential, consent.Preferences, consent.Analytics, requestprivacy.GPCOptOut(r), requestprivacy.FromRequest(r).DNTOptOut, ccpaChoice)
	hash := sha256.Sum256([]byte(consentValues))
	return theme + "." + lang + "." + hex.EncodeToString(hash[:8])
}

func requestTimeLocation(r *http.Request, user *service.User) *time.Location {
	if geoip.IsTorRequest(r.Context()) {
		return time.UTC
	}
	if user != nil {
		if location, err := time.LoadLocation(user.Timezone); err == nil && strings.TrimSpace(user.Timezone) != "" {
			return location
		}
	}
	return commonformat.ServerLocation()
}

func requestTimestamp(r *http.Request, value time.Time) string {
	user, _ := getUserFromRequest(r)
	return commonformat.FormatTimeWithPreferences(value, i18n.LangFromContext(r.Context()), requestTimeLocation(r, user), userDateFormat(user), userTimeFormat(user))
}

func userDateFormat(user *service.User) string {
	if user == nil {
		return ""
	}
	return user.DateFormat
}

func userTimeFormat(user *service.User) string {
	if user == nil {
		return ""
	}
	return user.TimeFormat
}

func userFontSize(user *service.User) string {
	if user == nil {
		return "medium"
	}
	return user.FontSize
}

func userReduceMotion(user *service.User) bool {
	return user != nil && user.ReduceMotion
}

func activeAnnouncements(cfg *config.ServerConfig, r *http.Request) []tmpl.AnnouncementView {
	dismissed := map[string]bool{}
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		value, _ := url.QueryUnescape(cookie.Value)
		for _, id := range strings.Split(value, ",") {
			dismissed[id] = true
		}
	}
	now := time.Now().UTC()
	views := make([]tmpl.AnnouncementView, 0)
	for _, item := range cfg.Announcements.Messages {
		if dismissed[item.ID] {
			continue
		}
		startErr, endErr := error(nil), error(nil)
		var start, end time.Time
		if item.Start != "" {
			start, startErr = time.Parse(time.RFC3339, item.Start)
		}
		if item.End != "" {
			end, endErr = time.Parse(time.RFC3339, item.End)
		}
		if startErr != nil || endErr != nil || item.Start != "" && now.Before(start) || item.End != "" && !now.Before(end) {
			continue
		}
		role := "status"
		if item.Type == "warning" || item.Type == "error" {
			role = "alert"
		}
		views = append(views, tmpl.AnnouncementView{ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message, Role: role, CSRFToken: csrfToken(r), Dismissible: item.Dismissible})
	}
	return views
}

func avatarURLsForRequest(r *http.Request, settings service.AvatarSettings, email, ownerType string, ownerID int64) map[string]string {
	if config.RequestOverlayHost(r) != "" {
		fallback := "/static/icons/avatar-default.svg"
		return map[string]string{"original": fallback, "256": fallback, "128": fallback, "64": fallback, "32": fallback}
	}
	return service.AvatarURLs(settings, email, ownerType, ownerID)
}
