package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// clickRecordWorkers caps the number of concurrent goroutines used to
// record analytics so an attacker cannot exhaust memory by replaying
// redirects. The semaphore is buffered to absorb short bursts but bounded
// at startup so a flood drops events instead of spawning unbounded
// goroutines (CLAUDE.md memory-safety rule).
var clickRecordWorkers = make(chan struct{}, 64)

// URLHandler handles URL shortening endpoints
type URLHandler struct {
	urlService          *service.URLService
	analyticsService    *service.AnalyticsService
	renderer            *tmpl.Renderer
	cfg                 *config.ServerConfig
	authService         *service.AuthService
	orgService          *service.OrgService
	federationService   *service.FederationService
	notificationService *service.NotificationService
}

func (h *URLHandler) SetFederationService(svc *service.FederationService) { h.federationService = svc }

func (h *URLHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

// SetResourceResolvers supplies the account services used to authorize URL-scoped API paths.
func (h *URLHandler) SetResourceResolvers(auth *service.AuthService, orgs *service.OrgService) {
	h.authService, h.orgService = auth, orgs
}

// ScopeUserURLs enforces that the bearer token owns the username named in a URL-scoped route.
func (h *URLHandler) ScopeUserURLs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec, ok := getBearerFromRequest(r)
		if !ok || !strings.EqualFold(rec.OwnerType, "user") || h.authService == nil {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return
		}
		user, err := h.authService.GetUserByID(r.Context(), rec.OwnerID)
		name := chi.URLParam(r, "username")
		if name == "" || name == "me" || name == "@me" {
			name = userName(user)
		}
		if err != nil || !strings.EqualFold(user.Username, name) {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// userName safely returns a resolved account name.
func userName(user *service.User) string {
	if user == nil {
		return ""
	}
	return user.Username
}

// ScopeOrgURLs checks membership and narrows the token context to the requested organization.
func (h *URLHandler) ScopeOrgURLs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec, ok := getBearerFromRequest(r)
		if !ok || h.orgService == nil || (!strings.EqualFold(rec.OwnerType, "user") && !strings.EqualFold(rec.OwnerType, "org")) {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return
		}
		org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
		if err != nil {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		if strings.EqualFold(rec.OwnerType, "org") {
			if rec.OwnerID != org.ID {
				respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
				return
			}
		} else if _, role, memberErr := h.orgService.IsMember(r.Context(), org.ID, rec.OwnerID); memberErr != nil || role == "" {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return
		}
		scoped := *rec
		scoped.OwnerType, scoped.OwnerID = "org", org.ID
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), BearerContextKey, &scoped)))
	})
}

// ResolveResourceName identifies an accessible user or organization for CLI --user auto-detection.
func (h *URLHandler) ResolveResourceName(w http.ResponseWriter, r *http.Request) {
	rec, ok := getBearerFromRequest(r)
	if !ok || h.authService == nil || h.orgService == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	if name == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if strings.EqualFold(rec.OwnerType, "user") {
		user, err := h.authService.GetUserByID(r.Context(), rec.OwnerID)
		if err == nil && strings.EqualFold(user.Username, name) {
			respondJSON(w, http.StatusOK, map[string]string{"type": "user", "name": user.Username})
			return
		}
		if org, err := h.orgService.GetOrganizationBySlug(r.Context(), name); err == nil {
			if _, role, memberErr := h.orgService.IsMember(r.Context(), org.ID, rec.OwnerID); memberErr == nil && role != "" {
				respondJSON(w, http.StatusOK, map[string]string{"type": "org", "name": org.Slug})
				return
			}
		}
	} else if strings.EqualFold(rec.OwnerType, "org") {
		org, err := h.orgService.GetOrganizationByID(r.Context(), rec.OwnerID)
		if err == nil && strings.EqualFold(org.Slug, name) {
			respondJSON(w, http.StatusOK, map[string]string{"type": "org", "name": org.Slug})
			return
		}
	}
	respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
}

// NewURLHandler creates a new URL handler
func NewURLHandler(urlService *service.URLService, analyticsService *service.AnalyticsService, renderer *tmpl.Renderer, cfg *config.ServerConfig) *URLHandler {
	return &URLHandler{
		urlService:       urlService,
		analyticsService: analyticsService,
		renderer:         renderer,
		cfg:              cfg,
	}
}

// CreateURL handles POST /api/v1/urls.
// Accepts both application/json (API clients) and
// application/x-www-form-urlencoded (HTML forms, progressive enhancement
// per AI.md PART 16).
func (h *URLHandler) CreateURL(w http.ResponseWriter, r *http.Request) {
	var req model.CreateURLRequest

	ct := r.Header.Get("Content-Type")
	if ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data" ||
		(len(ct) > 33 && ct[:33] == "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		// Accept both "url" (short) and "long_url" (form field name in dashboard).
		req.LongURL = r.FormValue("long_url")
		if req.LongURL == "" {
			req.LongURL = r.FormValue("url")
		}
		req.CustomCode = r.FormValue("custom_code")
		req.Password = r.FormValue("password")
		req.Visibility = r.FormValue("visibility")
		req.Tags = splitFormList(r.FormValue("tags"))
		req.UTMSource = r.FormValue("utm_source")
		req.UTMMedium = r.FormValue("utm_medium")
		req.UTMCampaign = r.FormValue("utm_campaign")
		req.UTMTerm = r.FormValue("utm_term")
		req.UTMContent = r.FormValue("utm_content")
		req.GeoMode = r.FormValue("geo_mode")
		req.GeoCountries = splitFormList(r.FormValue("geo_countries"))
		req.MobileURL = r.FormValue("mobile_url")
		req.DesktopURL = r.FormValue("desktop_url")
		req.TabletURL = r.FormValue("tablet_url")
	} else {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}

	// Bearer-authenticated user/org tokens own the links they create, so the
	// caller can later edit/delete them (see checkURLOwnership below). Admin
	// tokens keep the prior anonymous (unowned) behavior.
	var url *model.URL
	var err error
	switch rec, ok := getBearerFromRequest(r); {
	case ok && strings.EqualFold(rec.OwnerType, "user"):
		url, err = h.urlService.CreateURLForUser(r.Context(), rec.OwnerID, &req)
	case ok && strings.EqualFold(rec.OwnerType, "org"):
		url, err = h.urlService.CreateURLForOrg(r.Context(), rec.OwnerID, &req)
	default:
		url, err = h.urlService.CreateURL(r.Context(), &req)
	}
	if err != nil {
		if err == model.ErrCodeAlreadyExists {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		if err == model.ErrReservedWord {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if err == model.ErrInvalidCustomCode {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if errors.Is(err, model.ErrInvalidURL) {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	respondJSON(w, http.StatusCreated, url)
}

// WebCreateURL handles POST /urls — the HTML-form version of CreateURL.
// Uses the Post/Redirect/Get (PRG) pattern so the browser follows a 303
// redirect after success instead of re-submitting on back/reload.
// This makes core URL creation work without JavaScript (PART 16 PRE).
func (h *URLHandler) WebCreateURL(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	longURL := r.FormValue("long_url")
	if longURL == "" {
		longURL = r.FormValue("url")
	}
	if longURL == "" {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	req := &model.CreateURLRequest{
		LongURL:    longURL,
		CustomCode: r.FormValue("custom_code"),
		Password:   r.FormValue("password"),
	}
	// Associate the link with the signed-in user so it shows up on their
	// dashboard (ListByUser) and so they can edit/delete it later.
	var createdURL *model.URL
	var err error
	user, authenticated := getUserFromRequest(r)
	if !authenticated && h.cfg != nil && !h.cfg.Caslink.URL.AllowAnonymousCreation {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if authenticated {
		createdURL, err = h.urlService.CreateURLForUser(r.Context(), user.ID, req)
	} else {
		createdURL, err = h.urlService.CreateURL(r.Context(), req)
	}
	if err != nil {
		// Redirect back to root with an error query param.
		http.Redirect(w, r, "/?error="+http.StatusText(http.StatusBadRequest), http.StatusSeeOther)
		return
	}
	if authenticated {
		http.Redirect(w, r, "/users/dashboard?created="+createdURL.ShortCode, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?created="+url.QueryEscape(createdURL.ShortCode), http.StatusSeeOther)
}

// WebCreateOrgURL creates an organization-owned link from the no-JavaScript
// organization dashboard form and returns to that dashboard using PRG.
func (h *URLHandler) WebCreateOrgURL(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok || user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	slug := chi.URLParam(r, "slug")
	dashboard := "/orgs/" + url.PathEscape(slug) + "/"
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, _, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !member {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, dashboard+"?error=invalid_form", http.StatusSeeOther)
		return
	}
	longURL := strings.TrimSpace(r.FormValue("long_url"))
	if longURL == "" {
		longURL = strings.TrimSpace(r.FormValue("url"))
	}
	if longURL == "" {
		http.Redirect(w, r, dashboard+"?error=missing_url", http.StatusSeeOther)
		return
	}
	req := &model.CreateURLRequest{
		LongURL: longURL, CustomCode: strings.TrimSpace(r.FormValue("custom_code")),
		Password: r.FormValue("password"), Visibility: r.FormValue("visibility"),
		Tags: splitFormList(r.FormValue("tags")), UTMSource: r.FormValue("utm_source"),
		UTMMedium: r.FormValue("utm_medium"), UTMCampaign: r.FormValue("utm_campaign"),
		UTMTerm: r.FormValue("utm_term"), UTMContent: r.FormValue("utm_content"),
		GeoMode: r.FormValue("geo_mode"), GeoCountries: splitFormList(r.FormValue("geo_countries")),
		MobileURL: r.FormValue("mobile_url"), DesktopURL: r.FormValue("desktop_url"),
		TabletURL: r.FormValue("tablet_url"),
	}
	created, err := h.urlService.CreateURLForOrg(r.Context(), org.ID, req)
	if err != nil {
		http.Redirect(w, r, dashboard+"?error=create_failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, dashboard+"?created="+url.QueryEscape(created.ShortCode), http.StatusSeeOther)
}

// urlListResponse is the paginated envelope for GET /api/v1/urls.
type urlListResponse struct {
	URLs  []*model.URL `json:"urls"`
	Page  int          `json:"page"`
	Limit int          `json:"limit"`
	Total int          `json:"total"`
}

// ListURLs handles GET /api/v1/urls per AI.md PART 14 (current Bearer-
// authenticated caller's own links, paginated via ?page&limit). User tokens
// list their own links; org tokens list the org's links. Admin tokens are
// rejected since PART 14 scopes /users/* to the current caller's resources —
// admins list all links via the admin config API instead.
func (h *URLHandler) ListURLs(w http.ResponseWriter, r *http.Request) {
	rec, ok := getBearerFromRequest(r)
	if !ok || (!strings.EqualFold(rec.OwnerType, "user") && !strings.EqualFold(rec.OwnerType, "org")) {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}

	page := 1
	if v := r.URL.Query().Get("page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	limit := 250
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 250 {
			limit = n
		}
	}
	offset := (page - 1) * limit

	var urls []*model.URL
	var total int
	var err error
	if strings.EqualFold(rec.OwnerType, "org") {
		urls, err = h.urlService.ListByOrgPage(r.Context(), rec.OwnerID, limit, offset)
		if err == nil {
			total, err = h.urlService.CountByOrg(r.Context(), rec.OwnerID)
		}
	} else {
		urls, err = h.urlService.ListByUserPage(r.Context(), rec.OwnerID, limit, offset)
		if err == nil {
			total, err = h.urlService.CountByUser(r.Context(), rec.OwnerID)
		}
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	respondJSON(w, http.StatusOK, urlListResponse{
		URLs:  urls,
		Page:  page,
		Limit: limit,
		Total: total,
	})
}

// GetURL handles GET /api/v1/urls/{code}
func (h *URLHandler) GetURL(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	url, err := h.urlService.GetURLByCode(r.Context(), code)
	if err != nil {
		if err == model.ErrURLNotFound {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		if err == model.ErrURLExpired {
			respondError(w, http.StatusGone, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if !h.urlService.GeoIPContentAllowed(realClientIP(r), "url:"+strconv.FormatInt(url.ID, 10), geoip.IsTorRequest(r.Context())) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if !h.canViewURL(r, url) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	respondJSON(w, http.StatusOK, url)
}

// canViewURL reports whether the caller may read a "private" link's details/
// stats (GetURL, Stats): admins and the owning user/org may; anyone may read
// a "public" link (the default), matching the prior open-by-code behavior
// (IDEA.md line 25/37 visibility).
func (h *URLHandler) canViewURL(r *http.Request, url *model.URL) bool {
	rec, ok := getBearerFromRequest(r)
	if !ok {
		return service.CanView(url, false, "", 0)
	}
	return service.CanView(url, strings.EqualFold(rec.OwnerType, "admin"), rec.OwnerType, rec.OwnerID)
}

// RedirectURL handles GET /{code} - redirects to the long URL. Applies the
// link's options (IDEA.md line 25/37): geo-restriction may block the
// redirect entirely, device targeting picks the destination, and UTM
// passthrough is appended to whichever destination is chosen.
func (h *URLHandler) RedirectURL(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		h.renderNotFound(w, r)
		return
	}

	// On a verified custom domain, resolve the code only within that domain
	// owner's links (PART 36): a custom domain must serve its owner's short
	// links and never another account's. On the main host, resolve globally.
	var url *model.URL
	var err error
	if cd, ok := getCustomDomainFromRequest(r); ok {
		url, err = h.urlService.GetURLByCodeForOwner(r.Context(), code, cd.OwnerType, cd.OwnerID)
	} else {
		url, err = h.urlService.GetURLByCode(r.Context(), code)
	}
	if err != nil {
		if err == model.ErrURLNotFound || err == model.ErrURLExpired {
			h.renderNotFound(w, r)
			return
		}
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	ipAddress := realClientIP(r)
	if !h.urlService.GeoIPContentAllowed(ipAddress, "url:"+strconv.FormatInt(url.ID, 10), geoip.IsTorRequest(r.Context())) {
		h.renderNotFound(w, r)
		return
	}

	// Password-protected links must be unlocked before any redirect. This
	// enforces the advertised "password protection" link option (IDEA.md);
	// without it the stored Argon2id hash would be decorative and anyone
	// with the short code could follow the link.
	if service.URLRequiresPassword(url) {
		if !h.unlockURLOrPrompt(w, r, url) {
			return
		}
	}

	userAgent := r.UserAgent()
	referrer := r.Referer()

	// Geo-restriction: only enforced when the caller's country is positively
	// known; an unresolved lookup (GeoIP disabled, private/loopback IP) never
	// blocks, per IDEA.md's "GeoIP is a risk signal, not identity" caution.
	if url.GeoMode != "" && url.GeoMode != "none" {
		country := h.urlService.LookupCountry(ipAddress)
		if !service.GeoAllowed(url, country) {
			h.renderNotFound(w, r)
			return
		}
	}

	dest := service.SelectDestination(url, service.DetectDeviceType(userAgent))
	dest = service.ApplyUTM(dest, url)

	// Record click (async - don't block redirect). Cap concurrency with a
	// semaphore so a flood of redirects cannot spawn unbounded goroutines,
	// and use a detached context with a deadline so the database write is
	// not cancelled the moment the response completes.
	urlID := url.ID
	select {
	case clickRecordWorkers <- struct{}{}:
		go func() {
			defer func() { <-clickRecordWorkers }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = h.urlService.RecordClick(ctx, urlID, ipAddress, userAgent, referrer)
		}()
	default:
		// Worker pool saturated — drop the click rather than block the
		// redirect or queue indefinitely. Analytics are best-effort.
	}

	// Redirect to the (possibly device-targeted, UTM-tagged) destination
	http.Redirect(w, r, dest, http.StatusFound)
}

func (h *URLHandler) renderNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, http.StatusNotFound, i18n.T(i18n.LangFromContext(r.Context()), "errors.not_found"))
		return
	}
	title := i18n.T(i18n.LangFromContext(r.Context()), "errors.not_found")
	if h.renderer == nil {
		http.Error(w, title, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNotFound)
	data := newPageData(h.cfg, r, title, nil)
	data.OnionLocation = ""
	h.renderer.Render(w, "template/page/error.tmpl", themedErrorData{
		Data: data, Code: http.StatusNotFound, Title: title, Message: title,
	})
}

// unlockURLOrPrompt gates a password-protected redirect. It returns true only
// when the caller supplied the correct password (via a POSTed form field or a
// ?password= query param). Otherwise it responds — a JSON 401 for API clients,
// an HTML unlock prompt for browsers (progressive enhancement / no-JS per
// AI.md PART 16) — and returns false so the caller must stop.
func (h *URLHandler) unlockURLOrPrompt(w http.ResponseWriter, r *http.Request, u *model.URL) bool {
	var provided string
	var submitted bool
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err == nil {
			provided = r.PostFormValue("password")
			submitted = true
		}
	} else if q := r.URL.Query().Get("password"); q != "" {
		provided = q
		submitted = true
	}

	if submitted && service.VerifyURLPassword(u, provided) {
		return true
	}

	if r.Header.Get("Accept") == "application/json" {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return false
	}

	data := struct {
		tmpl.Data
		Code  string
		Error string
	}{
		Data: newPageData(h.cfg, r, "Password Required", nil),
		Code: u.ShortCode,
	}
	if submitted {
		data.Error = "Incorrect password. Please try again."
	}
	h.renderer.Render(w, "template/page/link/password.tmpl", data)
	return false
}

// checkURLOwnership verifies the Bearer-authenticated caller is allowed to
// mutate the given URL: admin tokens always pass; user tokens must match the
// URL's owning user_id; org tokens must match the URL's owning org_id (the
// org token's OwnerID is the org's ID — see service/token.go). Links with no
// owner (created before ownership was tracked) can only be mutated by an
// admin token. Returns false (after writing the response) when the caller
// must not proceed.
func (h *URLHandler) checkURLOwnership(w http.ResponseWriter, r *http.Request, code string) bool {
	rec, ok := getBearerFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return false
	}
	if strings.EqualFold(rec.OwnerType, "admin") {
		return true
	}

	existing, err := h.urlService.GetURLByCodeAny(r.Context(), code)
	if err != nil {
		if err == model.ErrURLNotFound {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return false
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return false
	}
	if strings.EqualFold(rec.OwnerType, "org") {
		if existing.OrgID == nil || *existing.OrgID != rec.OwnerID {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return false
		}
		return true
	}
	if existing.UserID == nil || *existing.UserID != rec.OwnerID {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return false
	}
	return true
}

// UpdateURL handles PATCH /api/v1/urls/{code}. Uses PATCH (not PUT) per
// AI.md PART 14's partial-update convention (e.g. `PATCH /api/{api_version}/
// users`) — callers only send the fields they want changed. Bearer callers
// may only mutate links they own (see checkURLOwnership).
func (h *URLHandler) UpdateURL(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !h.checkURLOwnership(w, r, code) {
		return
	}

	var req model.UpdateURLRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	url, err := h.urlService.UpdateURL(r.Context(), code, &req)
	if err != nil {
		if err == model.ErrURLNotFound {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	respondJSON(w, http.StatusOK, url)
}

// DeleteURL handles DELETE /api/v1/urls/{code} per AI.md PART 16
// (`DELETE /api/{api_version}/links/{code}`). Bearer callers may only
// delete links they own (see checkURLOwnership).
func (h *URLHandler) DeleteURL(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !h.checkURLOwnership(w, r, code) {
		return
	}

	if err := h.urlService.DeleteURL(r.Context(), code); err != nil {
		if err == model.ErrURLNotFound {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Stats handles GET /api/v1/urls/{code}/stats
func (h *URLHandler) Stats(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	url, err := h.urlService.GetURLByCodeAny(r.Context(), code)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if !h.canViewURL(r, url) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	stats, err := h.analyticsService.GetURLStats(r.Context(), code)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	respondJSON(w, http.StatusOK, stats)
}

// ownedURLForUser fetches a URL by code and verifies the given user owns it
// (mirrors checkURLOwnership's rules but for session-authenticated web
// requests instead of Bearer tokens). Returns (nil, false) after writing a
// 404 when the code does not exist or belongs to someone else.
func (h *URLHandler) ownedURLForUser(w http.ResponseWriter, r *http.Request, code string, userID int64) (*model.URL, bool) {
	existing, err := h.urlService.GetURLByCodeAny(r.Context(), code)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	if existing.UserID == nil || *existing.UserID != userID {
		http.NotFound(w, r)
		return nil, false
	}
	return existing, true
}

// WebURLManage handles GET/POST /users/urls/{code} — the per-link
// management page: stats, QR code display, an edit form, and a delete
// form. Everything works without JavaScript (PART 16 progressive
// enhancement); GET renders the page, POST re-renders it in place with a
// Flash after applying the requested action (update or delete).
func (h *URLHandler) WebURLManage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusFound)
		return
	}
	code := chi.URLParam(r, "code")
	if code == "" {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodPost {
		if _, ok := h.ownedURLForUser(w, r, code, user.ID); !ok {
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		switch r.PostFormValue("action") {
		case "delete":
			if r.PostFormValue("confirm") != code {
				w.WriteHeader(http.StatusUnprocessableEntity)
				h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "danger", Message: i18n.Tr(r, "errors.invalid_format")})
				return
			}
			if err := h.urlService.DeleteURL(r.Context(), code); err != nil {
				h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "danger", Message: "Failed to delete link."})
				return
			}
			http.Redirect(w, r, "/users/dashboard?deleted="+code, http.StatusSeeOther)
			return

		default: // "update"
			req := &model.UpdateURLRequest{}
			if v := strings.TrimSpace(r.PostFormValue("long_url")); v != "" {
				req.LongURL = &v
			}
			title := strings.TrimSpace(r.PostFormValue("title"))
			req.Title = &title
			desc := strings.TrimSpace(r.PostFormValue("description"))
			req.Description = &desc
			password := r.PostFormValue("password")
			if r.PostFormValue("clear_password") == "1" {
				empty := ""
				req.Password = &empty
			} else if password != "" {
				req.Password = &password
			}
			if r.PostFormValue("clear_expiry") == "1" {
				var zero time.Time
				req.ExpiresAt = &zero
			} else if v := r.PostFormValue("expires_at"); v != "" {
				if t, err := time.Parse("2006-01-02T15:04", v); err == nil {
					req.ExpiresAt = &t
				}
			}

			if v := r.PostFormValue("visibility"); v != "" {
				req.Visibility = &v
			}
			tags := splitFormList(r.PostFormValue("tags"))
			req.Tags = &tags
			if v := strings.TrimSpace(r.PostFormValue("utm_source")); v != "" || r.Form.Has("utm_source") {
				req.UTMSource = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("utm_medium")); v != "" || r.Form.Has("utm_medium") {
				req.UTMMedium = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("utm_campaign")); v != "" || r.Form.Has("utm_campaign") {
				req.UTMCampaign = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("utm_term")); v != "" || r.Form.Has("utm_term") {
				req.UTMTerm = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("utm_content")); v != "" || r.Form.Has("utm_content") {
				req.UTMContent = &v
			}
			if v := r.PostFormValue("geo_mode"); v != "" {
				req.GeoMode = &v
			}
			geoCountries := splitFormList(r.PostFormValue("geo_countries"))
			req.GeoCountries = &geoCountries
			if v := strings.TrimSpace(r.PostFormValue("mobile_url")); v != "" || r.Form.Has("mobile_url") {
				req.MobileURL = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("desktop_url")); v != "" || r.Form.Has("desktop_url") {
				req.DesktopURL = &v
			}
			if v := strings.TrimSpace(r.PostFormValue("tablet_url")); v != "" || r.Form.Has("tablet_url") {
				req.TabletURL = &v
			}

			if _, err := h.urlService.UpdateURL(r.Context(), code, req); err != nil {
				log.Printf("[url] update link %q failed: %v", code, err)
				h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "danger", Message: "Failed to update link"})
				return
			}
			h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "success", Message: "Link updated."})
			return
		}
	}

	h.renderURLManage(w, r, user, code, nil)
}

// WebFederationPublish is the cookie-authenticated, progressive-enhancement
// control for explicit link publication.
func (h *URLHandler) WebFederationPublish(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusFound)
		return
	}
	code := chi.URLParam(r, "code")
	u, ok := h.ownedURLForUser(w, r, code, user.ID)
	if !ok {
		return
	}
	lang := i18n.LangFromContext(r.Context())
	if h.federationService == nil {
		http.Error(w, i18n.T(lang, "federation.error_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	var err error
	if r.PostFormValue("action") == "publish" {
		err = h.federationService.PublishURL(r.Context(), u.ID, user.ID)
	} else if r.PostFormValue("action") == "unpublish" {
		err = h.federationService.UnpublishURL(r.Context(), u.ID, user.ID)
	} else {
		http.Error(w, i18n.T(lang, "federation.error_action"), http.StatusBadRequest)
		return
	}
	if err != nil {
		h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "danger", Message: i18n.T(lang, "federation.flash_publish_error")})
		return
	}
	h.renderURLManage(w, r, user, code, &tmpl.Flash{Type: "success", Message: i18n.T(lang, "federation.flash_publish_success")})
}

// renderURLManage loads the URL (with an ownership check), its stats, and
// renders the manage page. Writes 404 itself when the link does not exist
// or is not owned by user.
func (h *URLHandler) renderURLManage(w http.ResponseWriter, r *http.Request, user *service.User, code string, flash *tmpl.Flash) {
	url, ok := h.ownedURLForUser(w, r, code, user.ID)
	if !ok {
		return
	}
	stats, _ := h.analyticsService.GetURLStats(r.Context(), code)

	base := notificationPageData(h.cfg, r, "Manage "+code, user, h.notificationService)
	base.Flash = flash
	data := struct {
		tmpl.Data
		APIBase             string
		URL                 *model.URL
		Stats               *service.URLStats
		FederationEnabled   bool
		FederationPublished bool
	}{
		Data:                base,
		APIBase:             h.cfg.Server.APIBasePath(),
		URL:                 url,
		Stats:               stats,
		FederationEnabled:   h.federationService != nil && h.federationService.Enabled(),
		FederationPublished: h.federationService != nil && h.federationService.IsPublished(r.Context(), url.ID),
	}
	h.renderer.Render(w, "template/page/url_manage.tmpl", data)
}

// respondJSON and respondError are defined in helpers.go and shared across
// every handler. They emit the canonical APIResponse envelope per
// AI.md PART 9 ("Response Format").
