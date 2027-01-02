package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/scheduler"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/extauth"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// AdminHandler handles admin panel endpoints
type AdminHandler struct {
	authService              *service.AuthService
	userAdminService         *service.UserAdminService
	auditService             *service.AuditService
	orgAuditService          *service.OrgAuditService
	orgService               *service.OrgService
	inviteService            *service.InviteService
	domainService            *service.DomainService
	tokenService             *service.TokenService
	userRoleService          *service.UserRoleService
	emailService             *service.EmailService
	emailTemplates           *service.EmailTemplateService
	clusterService           *service.ClusterService
	startedAt                time.Time
	scheduler                *scheduler.Scheduler
	version                  string
	healthStatusProvider     func() string
	mode                     string
	adminPath                string // configurable admin path segment, default "administration"
	cfg                      *config.ServerConfig
	webHeaders               config.WebHeadersConfig
	configDir                string // directory holding server.yml, server.d/, and secrets.yml
	store                    *store.Store
	blocklists               *service.BlocklistManager
	geoipService             *geoip.Service
	renderer                 *tmpl.Renderer
	wellKnownPreview         WellKnownPreviewFunc
	getTorManager            func() *apktor.TorManager
	getI2PManager            func() *i2psvc.Manager
	restartServer            func()
	markRestartRequired      func([]string)
	clusterRemovalGate       func()
	clusterLeaveMu           sync.Mutex
	clusterLeaveInProgress   bool
	restartSupported         bool
	updateRestartServer      func()
	serverSSLRenewer         func(context.Context, string) (time.Time, error)
	sslRenewalMu             sync.Mutex
	sslLastAttempt           time.Time
	sslLastErrorCode         string
	updateRateLimit          func(config.RateLimitConfig)
	refreshAllowlist         func() error
	schedulerConfigMu        sync.RWMutex
	updateTrustedProxies     func(config.TrustedProxiesConfig)
	updateRootHealthAlias    func(bool)
	pgpManager               *securitykey.Manager
	webauthnService          *service.WebAuthnService
	totpService              *service.TOTPService
	qrService                *service.QRService
	billingService           *service.BillingService
	notificationService      *service.NotificationService
	webhookDispatcher        *notify.WebhookDispatcher
	breachService            *service.BreachService
	complianceReports        *service.ComplianceReportService
	notificationSockets      *notificationSocketRegistry
	authTesters              extauth.Testers // external-provider "test connection" boundaries (mockable in tests)
	operatorTokenRegenerator func(context.Context, *service.Admin, *http.Request, string, string, string, string, string) (string, error)
	clusterAPIKeyAction      func(context.Context, *service.Admin, *http.Request, bool, string, string, string, string, string, string, string) error
	rootSecretRotationSetup  func(*service.RootSecretRotationService)
}

// ModerationUserStatusResponse is the successful disable/enable user response.
type ModerationUserStatusResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// SetOperatorTokenRegenerator installs the server-owned token rotation flow.
// The callback verifies the supplied credential against the authenticated
// session, requires its second factor, rotates and propagates the token, revokes
// old-token sessions, records the audit event, and fails closed.
func (h *AdminHandler) SetOperatorTokenRegenerator(regenerate func(context.Context, *service.Admin, *http.Request, string, string, string, string, string) (string, error)) {
	h.operatorTokenRegenerator = regenerate
}

// SetClusterAPIKeyAction installs the server-owned reauthentication and key update flow.
func (h *AdminHandler) SetClusterAPIKeyAction(action func(context.Context, *service.Admin, *http.Request, bool, string, string, string, string, string, string, string) error) {
	h.clusterAPIKeyAction = action
}

func (h *AdminHandler) SetBlocklistManager(manager *service.BlocklistManager) { h.blocklists = manager }

func (h *AdminHandler) SetGeoIPService(service *geoip.Service) { h.geoipService = service }

// SetWebHeadersConfig supplies top-level web header settings owned outside
// server.yml for display in the unified settings page.
func (h *AdminHandler) SetWebHeadersConfig(headers config.WebHeadersConfig) {
	h.webHeaders = headers
}

// SetRenderer attaches the embedded renderer used by admin pages.
func (h *AdminHandler) SetRenderer(renderer *tmpl.Renderer) { h.renderer = renderer }

// SetHealthStatusProvider supplies a live server status for the admin chrome.
func (h *AdminHandler) SetHealthStatusProvider(provider func() string) {
	h.healthStatusProvider = provider
}

// SetNotificationService attaches the server's persistent notification center.
func (h *AdminHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

// SetWebhookDispatcher attaches the server's notification webhook dispatcher.
func (h *AdminHandler) SetWebhookDispatcher(dispatcher *notify.WebhookDispatcher) {
	h.webhookDispatcher = dispatcher
}

// SetRestartCallback attaches the process restart used by reload-requiring settings.
func (h *AdminHandler) SetRestartCallback(restart func()) { h.restartServer = restart }

// SetRestartRequiredCallback reports settings that must be applied on restart.
func (h *AdminHandler) SetRestartRequiredCallback(mark func([]string)) {
	h.markRestartRequired = mark
}

func (h *AdminHandler) markRestartSettings(keys ...string) {
	if h.markRestartRequired == nil || len(keys) == 0 {
		return
	}
	h.markRestartRequired(append([]string(nil), keys...))
}

// SetClusterRemovalGate immediately blocks normal application traffic after
// this node removes itself, including while local cleanup is still running.
func (h *AdminHandler) SetClusterRemovalGate(gate func()) { h.clusterRemovalGate = gate }

// SetRestartSupport reports whether the active service supervisor restarts
// the process after the graceful restart exit status.
func (h *AdminHandler) SetRestartSupport(supported bool) { h.restartSupported = supported }

// SetUpdateRestartCallback attaches the process restart used after staging an update.
func (h *AdminHandler) SetUpdateRestartCallback(restart func()) { h.updateRestartServer = restart }

func (h *AdminHandler) SetServerSSLRenewer(renew func(context.Context, string) (time.Time, error)) {
	h.serverSSLRenewer = renew
}

func (h *AdminHandler) SetRateLimitUpdateCallback(update func(config.RateLimitConfig)) {
	h.updateRateLimit = update
}

func (h *AdminHandler) SetTrustedProxyUpdateCallback(update func(config.TrustedProxiesConfig)) {
	h.updateTrustedProxies = update
}

// SetRootHealthAliasUpdateCallback keeps the optional root health route in
// sync with the live configuration.
func (h *AdminHandler) SetRootHealthAliasUpdateCallback(update func(bool)) {
	h.updateRootHealthAlias = update
}

func (h *AdminHandler) scheduleServerRestart() {
	if h.restartServer == nil {
		return
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		h.restartServer()
	}()
}

func (h *AdminHandler) scheduleUpdateRestart() {
	if h.updateRestartServer == nil {
		return
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		h.updateRestartServer()
	}()
}

// SetEmailService enables security notices for administrator credential changes.
func (h *AdminHandler) SetEmailService(email *service.EmailService) { h.emailService = email }

func (h *AdminHandler) SetEmailTemplateService(templates *service.EmailTemplateService) {
	h.emailTemplates = templates
}

// SetPGPManager attaches project security-key management actions.
func (h *AdminHandler) SetPGPManager(manager *securitykey.Manager) { h.pgpManager = manager }

// SetWebAuthnService attaches passkey management to the administrator profile.
func (h *AdminHandler) SetWebAuthnService(service *service.WebAuthnService) {
	h.webauthnService = service
}

func (h *AdminHandler) SetAdminTOTPServices(totp *service.TOTPService, qr *service.QRService) {
	h.totpService, h.qrService = totp, qr
}

// SetBillingService attaches optional billing management to the admin panel.
func (h *AdminHandler) SetBillingService(billing *service.BillingService) { h.billingService = billing }

// SetRootSecretRotationSetup attaches server-owned updates to a newly created
// root-secret rotation workflow.
func (h *AdminHandler) SetRootSecretRotationSetup(setup func(*service.RootSecretRotationService)) {
	h.rootSecretRotationSetup = setup
}

// SetAllowlistRefresh installs the runtime cache refresh after list mutations.
func (h *AdminHandler) SetAllowlistRefresh(refresh func() error) {
	h.refreshAllowlist = refresh
}

// ClusterService returns the service instance shared by cluster handlers.
func (h *AdminHandler) ClusterService() *service.ClusterService { return h.clusterService }

// SetProcessStartedAt records the process start time used by initial cluster registration.
func (h *AdminHandler) SetProcessStartedAt(value time.Time) { h.startedAt = value }

// NewAdminHandler creates a new admin handler
func NewAdminHandler(
	authService *service.AuthService,
	userAdminService *service.UserAdminService,
	auditService *service.AuditService,
	domainService *service.DomainService,
	sched *scheduler.Scheduler,
	version, mode, adminPath string,
	cfg *config.ServerConfig,
	configDir string,
	st *store.Store,
	getTorManager func() *apktor.TorManager,
) *AdminHandler {
	if adminPath == "" {
		adminPath = "administration"
	}
	clusterService := service.NewClusterService(st)
	clusterService.SetConfigDir(configDir)
	return &AdminHandler{
		authService:         authService,
		userAdminService:    userAdminService,
		auditService:        auditService,
		orgAuditService:     service.NewOrgAuditService(st),
		orgService:          service.NewOrgService(st),
		inviteService:       service.NewInviteService(st),
		domainService:       domainService,
		tokenService:        service.NewTokenService(st),
		userRoleService:     service.NewUserRoleService(st),
		clusterService:      clusterService,
		scheduler:           sched,
		version:             version,
		mode:                mode,
		adminPath:           adminPath,
		cfg:                 cfg,
		emailTemplates:      service.NewEmailTemplateService(configDir),
		webHeaders:          cfg.Web.Headers,
		configDir:           configDir,
		store:               st,
		notificationService: service.NewNotificationService(st),
		breachService:       service.NewBreachService(st, auditService),
		complianceReports:   service.NewComplianceReportService(st),
		notificationSockets: &notificationSocketRegistry{},
		getTorManager:       getTorManager,
		authTesters:         extauth.Default(),
	}
}

// recordAudit is a best-effort audit-log write (AI.md PART 17 "Audit Log").
// Failures are logged but never block the admin action itself.
func (h *AdminHandler) recordAudit(r *http.Request, userID *int64, action, resource, details string) {
	if h.auditService == nil {
		return
	}
	actorType := "admin"
	if record, ok := getBearerFromRequest(r); ok && record != nil && record.Name == "cluster_api_key" {
		actorType = "cluster_api_key"
		userID = nil
	}
	if err := h.auditService.RecordEvent(r.Context(), userID, actorType, action, resource, details, realClientIP(r), r.UserAgent()); err != nil {
		log.Printf("[audit] failed to record event %q: %v", action, err)
	}
}

func (h *AdminHandler) auditAdminUsername(r *http.Request, userID *int64) string {
	if userID == nil {
		if admin := h.getAdminFromSession(r); admin != nil {
			return admin.Username
		}
		return "unknown"
	}
	admin, err := h.authService.GetAdminByID(r.Context(), *userID)
	if err != nil {
		return "unknown"
	}
	return admin.Username
}

// basePath returns the full admin URL prefix (e.g., "/server/administration").
func (h *AdminHandler) basePath() string {
	return "/server/" + h.adminPath
}

func (h *AdminHandler) setupRecoveryMarker(ctx context.Context) (config.SetupRecoveryMarker, bool, error) {
	if h.store != nil && h.store.ClusterEnabled() {
		if h.store == nil {
			return config.SetupRecoveryMarker{}, false, errors.New("cluster store is unavailable")
		}
		return service.NewClusterService(h.store).SetupRecoveryMarker(ctx)
	}
	return config.ReadSetupRecoveryMarker(h.configDir)
}

// LoginPage handles GET /admin - shows login form if not authenticated
func (h *AdminHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	// Check if setup is needed
	needsSetup, err := h.authService.NeedsSetup(r.Context())
	if err == nil && needsSetup {
		// Redirect to setup wizard
		http.Redirect(w, r, h.basePath()+"/setup", http.StatusFound)
		return
	}

	// Check if already authenticated
	if admin := h.getAdminFromSession(r); admin != nil {
		if admin.IsPrimary {
			if _, pending, markerErr := h.setupRecoveryMarker(r.Context()); markerErr != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
				return
			} else if pending {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, h.basePath()+"/setup", http.StatusSeeOther)
				return
			}
		}
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	h.renderLogin(w, r, "", "")
}

// Login handles POST /admin/login - processes login form
func (h *AdminHandler) Login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderLogin(w, r, "", "Invalid form data")
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	// Authenticate
	admin, err := h.authService.AuthenticateAdmin(r.Context(), username, password)
	if err != nil {
		recordLoginFailureAudit(r, h.auditService, "admin", username, "invalid_credentials")
		h.renderLogin(w, r, username, "Invalid username or password")
		return
	}
	if admin.IsPrimary {
		if _, pending, markerErr := h.setupRecoveryMarker(r.Context()); markerErr != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
			return
		} else if pending {
			recordLoginFailureAudit(r, h.auditService, "admin", username, "invalid_credentials")
			h.renderLogin(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "auth.invalid_credentials"))
			return
		}
	}

	if admin.TOTPEnabled {
		h.renderLogin(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "auth.2fa_required"))
		return
	}
	if err := h.createAdminSession(w, r, admin, false); err != nil {
		h.renderLogin(w, r, username, "Failed to create session")
		return
	}
	http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
}

func (h *AdminHandler) createAdminSession(w http.ResponseWriter, r *http.Request, admin *service.Admin, mfaUsed bool) error {
	return h.createAdminSessionWithMFA(w, r, admin, mfaUsed, "")
}

func (h *AdminHandler) createAdminSessionWithMFA(w http.ResponseWriter, r *http.Request, admin *service.Admin, mfaUsed bool, mfaMethod string) error {
	return h.createAdminSessionWithAuthMethod(w, r, admin, "password", mfaMethod)
}

func (h *AdminHandler) createAdminSessionWithAuthMethod(w http.ResponseWriter, r *http.Request, admin *service.Admin, authMethod, mfaMethod string) error {
	sessionID, err := h.authService.CreateSessionWithAuthMethod(r.Context(), admin.ID, realClientIP(r), r.UserAgent(), authMethod)
	if err != nil {
		return err
	}
	recordLoginAudit(r, h.authService, h.auditService, "admin", admin.ID, authMethod, mfaMethod)
	notifyOtherAdminsLogin(r, h.notificationService, admin.ID, h.basePath()+"/"+admin.Username+"/notifications")
	expiration := h.authService.SessionMaxAge("admin")
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	if !writeSignedSessionCookie(w, r, h.authService, "admin", &http.Cookie{
		Name:     h.authService.SessionCookieName("admin"),
		Value:    sessionID,
		Path:     "/",
		MaxAge:   int(expiration.Seconds()),
		Expires:  time.Now().Add(expiration),
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: sameSite,
	}) {
		return errors.New("unable to sign admin session cookie")
	}
	return nil
}

func (h *AdminHandler) recordAdminLogout(r *http.Request, admin *service.Admin, sessionID string) {
	if admin == nil {
		return
	}
	recordSessionLogoutAudit(r, h.authService, h.auditService, "admin", sessionID)
}

// Logout handles GET /admin/logout
func (h *AdminHandler) Logout(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)

	// Get session ID from cookie
	cookie, err := r.Cookie(h.authService.SessionCookieName("admin"))
	if err == nil {
		if admin != nil {
			h.recordAdminLogout(r, admin, cookie.Value)
		}
		// Delete session from database
		_ = h.authService.DeleteSession(r.Context(), cookie.Value)
	}

	// Delete cookie
	secure, httpOnly, sameSite := sessionCookieSettings(r, h.cfg.Server.Session)
	http.SetCookie(w, &http.Cookie{
		Name:     h.authService.SessionCookieName("admin"),
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: sameSite,
	})

	// Redirect to login
	http.Redirect(w, r, "/server/auth/login", http.StatusFound)
}

// Dashboard handles GET /admin/dashboard
func (h *AdminHandler) Dashboard(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	h.renderDashboard(w, r, admin)
}

// getAdminFromSession retrieves the authenticated admin from session
func (h *AdminHandler) getAdminFromSession(r *http.Request) *service.Admin {
	cookie, err := r.Cookie(h.authService.SessionCookieName("admin"))
	if err != nil {
		return nil
	}

	var admin *service.Admin
	if r.Method == http.MethodHead {
		admin, err = h.authService.ValidateSessionReadOnly(r.Context(), cookie.Value)
	} else {
		admin, err = h.authService.ValidateSession(r.Context(), cookie.Value)
	}
	if err != nil {
		return nil
	}

	return admin
}

// renderLogin renders the login page
func (h *AdminHandler) renderLogin(w http.ResponseWriter, r *http.Request, username, errorMsg string) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	page := newPageData(h.cfg, r, "Admin login", nil)
	page.BasePath = "/server/auth"
	page.CSRFToken = csrfTokenFromRequest(r)
	page.Version = h.version
	page.Lang = i18n.LangFromContext(r.Context())
	data := struct {
		tmpl.Data
		Username      string
		Error         string
		OIDCProviders []oidcProviderLink
	}{Data: page, Username: username, Error: errorMsg, OIDCProviders: oidcProviderLinks(h.cfg)}
	h.renderer.Render(w, "template/auth/admin_login.tmpl", data)
}

// renderDashboard renders the admin dashboard
func (h *AdminHandler) renderDashboard(w http.ResponseWriter, r *http.Request, admin *service.Admin) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	showMFARecommendation := !admin.TOTPEnabled
	if showMFARecommendation && h.authService != nil {
		hasPasskey, err := h.authService.HasPasskeyCredentials(r.Context(), "admin", admin.ID)
		if err != nil {
			log.Printf("admin MFA status lookup failed for admin %d: %v", admin.ID, err)
			showMFARecommendation = false
		} else {
			showMFARecommendation = !hasPasskey
		}
	}
	data := h.adminTemplateData(r, admin, "Dashboard", "")
	data.ShowMFARecommendation = showMFARecommendation
	h.renderer.Render(w, "template/admin/dashboard.tmpl", data)
}

// UserList handles GET /server/{adminPath}/users
func (h *AdminHandler) UserList(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))

	users, total, err := h.userAdminService.ListUsers(r.Context(), page, 50, search)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}

	h.renderUserList(w, r, admin, users, total, search, adminUserListState{})
}

type adminUserListState struct {
	CreateError    string
	CreateUsername string
	CreateEmail    string
	CreateRole     string
	ReservedNames  string
	ReservedSource string
	SettingsError  string
	SettingsSaved  bool
	AllowAdmin     bool
	AllowModerator bool
	ActivationURL  string
	Delivery       string
}

func (h *AdminHandler) renderUserList(w http.ResponseWriter, r *http.Request, admin *service.Admin, users []*service.AdminUser, total int, search string, state adminUserListState) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	roles, err := h.userRoleService.List(r.Context())
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	for _, role := range roles {
		if role.Name == "admin" {
			state.AllowAdmin = true
		}
		if role.Name == "moderator" {
			state.AllowModerator = true
		}
	}
	data := h.adminTemplateData(r, admin, "Users", "/users")
	data.CSRFToken = csrfTokenFromRequest(r)
	if state.SettingsError == "" && state.ReservedNames == "" && len(h.cfg.Server.Users.ReservedNames) > 0 {
		state.ReservedNames = strings.Join(h.cfg.Server.Users.ReservedNames, "\n")
	}
	if state.ReservedSource == "" {
		if h.store.ClusterEnabled() {
			state.ReservedSource = "database"
		} else if source, err := config.ConfigValueSource(h.configDir, "user.reserved_names"); err == nil {
			state.ReservedSource = source
		}
	}
	state.SettingsSaved = r.URL.Query().Get("reserved_names_saved") == "1"
	h.renderer.Render(w, "template/admin/user_list.tmpl", struct {
		adminPageData
		Users  []*service.AdminUser
		Total  int
		Search string
		adminUserListState
	}{data, users, total, search, state})
}

// UserDetail handles GET /server/{adminPath}/users/{id}
func (h *AdminHandler) UserDetail(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}

	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}

	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := h.adminTemplateData(r, admin, "User", "/users")
	data.CSRFToken = csrfTokenFromRequest(r)
	h.renderer.Render(w, "template/admin/user_detail.tmpl", struct {
		adminPageData
		User *service.AdminUser
	}{data, user})
}

// SuspendUser handles POST /server/{adminPath}/users/{id}/suspend
func (h *AdminHandler) SuspendUser(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	if err := r.ParseForm(); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	reason := r.FormValue("reason")

	if err := h.userAdminService.SuspendUser(r.Context(), id, reason); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.suspended", "user:"+strconv.FormatInt(id, 10), "suspended_by="+admin.Username+";reason="+reason)
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)

	http.Redirect(w, r, h.basePath()+"/users/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// ActivateUser handles POST /server/{adminPath}/users/{id}/activate
func (h *AdminHandler) ActivateUser(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	if err := h.userAdminService.ActivateUser(r.Context(), id); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, &admin.ID, "user.unsuspended", "user:"+strconv.FormatInt(id, 10), "unsuspended_by="+admin.Username)

	http.Redirect(w, r, h.basePath()+"/users/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// apiUserList handles GET /api/v1/server/{adminPath}/users
func (h *AdminHandler) APIUserList(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	// Default page size 250 per AI.md PART 14; ListUsers/NewPagination clamp
	// the effective limit to the same 250 ceiling.
	limit := 250
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	search := r.URL.Query().Get("q")

	users, total, err := h.userAdminService.ListUsers(r.Context(), page, limit, search)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}

	// Canonical list envelope per AI.md PART 9 / .claude/rules/api-rules.md:
	// {"ok":true,"data":[...],"pagination":{"page","limit","total","pages"}}.
	_ = writeIndentedJSON(w, http.StatusOK, APIResponse{
		OK:         true,
		Data:       users,
		Pagination: NewPagination(page, limit, total),
	})
}

// APIAdminCount returns only the total number of Server Admin accounts.
func (h *AdminHandler) APIAdminCount(w http.ResponseWriter, r *http.Request) {
	count, err := h.authService.AdminCount(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, count)
}

// APIUserDetail handles GET /api/v1/server/{adminPath}/users/{id}
func (h *AdminHandler) APIUserDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	user, err := h.userAdminService.GetUser(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}

	respondJSON(w, http.StatusOK, user)
}

// APIDisableUser disables a regular-user account and revokes active sessions.
func (h *AdminHandler) APIDisableUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.userAdminService.DisableUser(r.Context(), id); err != nil {
		if errors.Is(err, service.ErrAdminUserDeleted) {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		if errors.Is(err, service.ErrAdminUserNotFound) {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.suspended", "user:"+strconv.FormatInt(id, 10), "suspended_by="+h.auditAdminUsername(r, actor)+";reason=")
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)
	respondJSON(w, http.StatusOK, ModerationUserStatusResponse{ID: strconv.FormatInt(id, 10), Status: "disabled"})
}

// APIEnableUser enables a regular-user account and preserves pending
// verification state when the user still has an active verification token.
func (h *AdminHandler) APIEnableUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	status, err := h.userAdminService.EnableUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, service.ErrAdminUserDeleted) {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		if errors.Is(err, service.ErrAdminUserNotFound) {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.unsuspended", "user:"+strconv.FormatInt(id, 10), "unsuspended_by="+h.auditAdminUsername(r, actor))
	respondJSON(w, http.StatusOK, ModerationUserStatusResponse{ID: strconv.FormatInt(id, 10), Status: status})
}

// APISuspendUser handles POST /api/v1/server/{adminPath}/users/{id}/suspend
func (h *AdminHandler) APISuspendUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		req.Reason = ""
	}

	if err := h.userAdminService.SuspendUser(r.Context(), id, req.Reason); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.suspended", "user:"+strconv.FormatInt(id, 10), "suspended_by="+h.auditAdminUsername(r, actor)+";reason="+req.Reason)
	setClearSiteDataHeader(w, clearSiteDataSessionRevocation)

	respondJSON(w, http.StatusOK, map[string]string{"status": "suspended"})
}

// APIActivateUser handles POST /api/v1/server/{adminPath}/users/{id}/activate
func (h *AdminHandler) APIActivateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	if err := h.userAdminService.ActivateUser(r.Context(), id); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.unsuspended", "user:"+strconv.FormatInt(id, 10), "unsuspended_by="+h.auditAdminUsername(r, actor))

	respondJSON(w, http.StatusOK, map[string]string{"status": "active"})
}

// RegenerateRecoveryKeys handles POST /server/{adminPath}/users/{id}/recovery-keys
// Admin-override: force-regenerate all recovery keys for a user regardless of 2FA state.
func (h *AdminHandler) RegenerateRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}

	keys, err := h.userAdminService.ForceRegenerateRecoveryKeys(r.Context(), id)
	if err != nil {
		if errors.Is(err, service.ErrAdminUserNotFound) {
			http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
			return
		}
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if admin := h.getAdminFromSession(r); admin != nil {
		h.recordAudit(r, &admin.ID, "user_recovery_keys_regenerate", "user:"+strconv.FormatInt(id, 10), "")
	}

	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := h.adminTemplateData(r, admin, "Recovery keys", "/users")
	h.renderer.Render(w, "template/admin/recovery_keys.tmpl", struct {
		adminPageData
		UserID  int64
		Keys    []string
		BackURL string
	}{data, id, keys, fmt.Sprintf("%s/users/%d", h.basePath(), id)})
}

// APIRegenerateRecoveryKeys handles POST /api/v1/server/{adminPath}/users/{id}/recovery-keys
func (h *AdminHandler) APIRegenerateRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}

	keys, err := h.userAdminService.ForceRegenerateRecoveryKeys(r.Context(), id)
	if err != nil {
		if errors.Is(err, service.ErrAdminUserNotFound) {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, apiActorID(r), "user_recovery_keys_regenerate", "user:"+strconv.FormatInt(id, 10), "")

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"recovery_keys": keys,
	})
}
