package handler

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/backup"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/scheduler"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"github.com/webappsgo/caslink/src/server/validate"
	"github.com/webappsgo/caslink/src/updater"
	"gopkg.in/yaml.v3"
)

// ClusterLeaveResponse is the verified export report returned after self-removal.
type ClusterLeaveResponse struct {
	NodeID   string                         `json:"node_id"`
	Mode     string                         `json:"mode"`
	Exported []store.ClusterExportCount     `json:"exported"`
	Excluded []service.ClusterLeaveExcluded `json:"excluded"`
}

// Parsed once at package init instead of per-request.
// adminPageData holds common template data for all admin config pages.
type adminPageData struct {
	tmpl.Data
	Username              string
	OnlineAdminUsernames  []string
	Breadcrumb            []adminBreadcrumbItem
	Mode                  string
	BasePath              string
	APIBasePath           string
	AdminPath             string
	Nav                   []adminNavItem
	DashboardNav          adminNavItem
	NavGroups             []adminNavGroup
	Content               template.HTML
	Flash                 string
	Error                 string
	ShowMFARecommendation bool
}

type adminUpdatesPageData struct {
	adminPageData
	Branch           string
	AutoInstall      bool
	DeferDays        int
	CLIMinVersion    string
	AgentMinVersion  string
	AvailableVersion string
}

// adminNavItem represents a sidebar nav entry.
type adminNavItem struct {
	Label  string
	URL    string
	Icon   string
	Active bool
}

type adminNavGroup struct {
	Key   string
	Label string
	Icon  string
	Items []adminNavItem
	Open  bool
}

type adminBreadcrumbItem struct {
	Label   string
	URL     string
	Current bool
}

func adminPortValue(httpPort, httpsPort int) string {
	if httpsPort > 0 {
		return fmt.Sprintf("%d,%d", httpPort, httpsPort)
	}
	return strconv.Itoa(httpPort)
}

func persistAdminSettings(configDir string, values map[string]string) error {
	persistedValues := make(map[string]any, len(values))
	for key, value := range values {
		parts := strings.Split(key, ".")
		if len(parts) != 2 || parts[0] != "server" || (parts[1] != "port" && parts[1] != "address" && parts[1] != "mode" && parts[1] != "daemonize" && parts[1] != "pid_file") {
			return fmt.Errorf("invalid configuration setting %q", key)
		}
		var persisted any = value
		if key == "server.daemonize" || key == "server.pid_file" {
			parsed, err := config.ParseBool(value, false)
			if err != nil {
				return fmt.Errorf("invalid boolean configuration setting %q", key)
			}
			persisted = parsed
		}
		persistedValues[key] = persisted
	}
	if len(persistedValues) == 0 {
		return nil
	}
	if err := config.SetConfigValues(configDir, persistedValues); err != nil {
		return fmt.Errorf("persist admin settings: %w", err)
	}
	return nil
}

func adminSettingsChanged(cfg config.ServerSettings, values map[string]string) bool {
	current := map[string]string{
		"server.port":      adminPortValue(cfg.Port, cfg.HTTPSPort),
		"server.address":   cfg.Address,
		"server.mode":      cfg.Mode,
		"server.daemonize": strconv.FormatBool(cfg.Daemonize),
		"server.pid_file":  strconv.FormatBool(cfg.PIDFile),
	}
	for key, value := range values {
		if currentValue, ok := current[key]; ok && currentValue != value {
			return true
		}
	}
	return false
}

func adminListenerRestartKeys(cfg config.ServerSettings, values map[string]string) []string {
	var keys []string
	if value, ok := values["server.port"]; ok && adminPortValue(cfg.Port, cfg.HTTPSPort) != value {
		keys = append(keys, "server.port")
	}
	if value, ok := values["server.address"]; ok && cfg.Address != value {
		keys = append(keys, "server.address")
	}
	for _, key := range []string{"server.mode", "server.daemonize", "server.pid_file"} {
		if value, ok := values[key]; ok && adminCurrentSetting(cfg, key) != value {
			keys = append(keys, key)
		}
	}
	return keys
}

func adminCurrentSetting(cfg config.ServerSettings, key string) string {
	switch key {
	case "server.mode":
		return cfg.Mode
	case "server.daemonize":
		return strconv.FormatBool(cfg.Daemonize)
	case "server.pid_file":
		return strconv.FormatBool(cfg.PIDFile)
	default:
		return ""
	}
}

// adminNav builds the sidebar navigation items with the active entry marked.
func (h *AdminHandler) adminNav(activePath, lang string) []adminNavItem {
	base := h.basePath()
	configBase := base
	items := []adminNavItem{
		{Label: i18n.T(lang, "admin.nav.dashboard"), URL: base, Icon: "📊"},
		{Label: i18n.T(lang, "admin.admins.title"), URL: base + "/admins", Icon: "👤"},
		{Label: i18n.T(lang, "admin.roles.title"), URL: base + "/users/roles", Icon: "🔐"},
		{Label: i18n.T(lang, "admin.nav.settings"), URL: configBase + "/settings", Icon: "⚙️"},
		{Label: i18n.T(lang, "admin.url_settings.title"), URL: configBase + "/url", Icon: "🔗"},
		{Label: i18n.T(lang, "admin.nav.compliance"), URL: configBase + "/compliance", Icon: "📋"},
		{Label: i18n.T(lang, "admin.nav.branding"), URL: configBase + "/branding", Icon: "🎨"},
		{Label: i18n.T(lang, "admin_config.ui.web_title"), URL: configBase + "/web", Icon: "🌐"},
		{Label: i18n.T(lang, "admin.nav.pages"), URL: configBase + "/pages", Icon: "📄"},
		{Label: i18n.T(lang, "admin.contact.title"), URL: configBase + "/contact", Icon: "✉️"},
		{Label: i18n.T(lang, "privacy.title"), URL: configBase + "/privacy", Icon: "🔏"},
		{Label: i18n.T(lang, "admin.tracking.title"), URL: configBase + "/tracking", Icon: "📊"},
		{Label: i18n.T(lang, "admin.nav.ssl_tls"), URL: configBase + "/ssl", Icon: "🔒"},
		{Label: i18n.T(lang, "admin.nav.scheduler"), URL: configBase + "/scheduler", Icon: "⏰"},
		{Label: i18n.T(lang, "admin.nav.email"), URL: configBase + "/email", Icon: "📧"},
		{Label: i18n.T(lang, "admin.notifications.settings_title"), URL: configBase + "/notifications", Icon: "🔔"},
		{Label: i18n.T(lang, "admin.database_settings.title"), URL: configBase + "/database", Icon: "🗄️"},
		{Label: i18n.T(lang, "admin.nav.logs"), URL: configBase + "/logs", Icon: "📋"},
		{Label: i18n.T(lang, "admin.nav.backup"), URL: configBase + "/backup", Icon: "💾"},
		{Label: i18n.T(lang, "admin.nav.maintenance"), URL: configBase + "/maintenance", Icon: "🔧"},
		{Label: i18n.T(lang, "admin.nav.updates"), URL: configBase + "/updates", Icon: "🔄"},
		{Label: i18n.T(lang, "admin.nav.info"), URL: configBase + "/info", Icon: "ℹ️"},
		{Label: i18n.T(lang, "admin.nav.metrics"), URL: configBase + "/metrics", Icon: "📈"},
		{Label: i18n.T(lang, "announcements.title"), URL: configBase + "/announcements", Icon: "📢"},
		{Label: i18n.T(lang, "admin.nav.authentication"), URL: configBase + "/security/auth", Icon: "🔑"},
		{Label: i18n.T(lang, "admin.nav.oidc_providers"), URL: configBase + "/security/auth/oidc", Icon: "🔓"},
		{Label: i18n.T(lang, "admin.nav.ldap_providers"), URL: configBase + "/security/auth/ldap", Icon: "📇"},
		{Label: i18n.T(lang, "admin.nav.saml_providers"), URL: configBase + "/security/auth/saml", Icon: "🎫"},
		{Label: i18n.T(lang, "admin.nav.settings") + " — " + i18n.T(lang, "admin.nav.security"), URL: configBase + "/security/settings", Icon: "⚙️"},
		{Label: i18n.T(lang, "admin.nav.api_tokens"), URL: configBase + "/security/tokens", Icon: "🪙"},
		{Label: i18n.T(lang, "admin.nav.rate_limiting"), URL: configBase + "/security/ratelimit", Icon: "⏱️"},
		{Label: i18n.T(lang, "admin.nav.firewall"), URL: configBase + "/security/firewall", Icon: "🛡️"},
		{Label: i18n.T(lang, "admin.ip_blocks.title"), URL: configBase + "/security/blocked-ips", Icon: "🚫"},
		{Label: i18n.T(lang, "admin.nav.allowlist"), URL: configBase + "/security/allowlist", Icon: "✅"},
		{Label: i18n.T(lang, "admin.nav.security") + " — " + i18n.T(lang, "admin.locked_accounts.title"), URL: configBase + "/security/locked-accounts", Icon: "🔐"},
		{Label: i18n.T(lang, "admin.security_keypair.title"), URL: configBase + "/security/keypair", Icon: "🔐"},
		{Label: i18n.T(lang, "admin.security_thanks.title"), URL: configBase + "/security/thanks", Icon: "🏅"},
		{Label: i18n.T(lang, "security.policy"), URL: configBase + "/security/policy", Icon: "📜"},
		{Label: i18n.T(lang, "admin.nav.tor"), URL: configBase + "/network/tor", Icon: "🧅"},
		{Label: i18n.T(lang, "admin.nav.i2p"), URL: configBase + "/network/i2p", Icon: "🌐"},
		{Label: i18n.T(lang, "admin.nav.geoip"), URL: configBase + "/network/geoip", Icon: "🌐"},
		{Label: i18n.T(lang, "admin.nav.blocklists"), URL: configBase + "/network/blocklists", Icon: "🚫"},
		{Label: i18n.T(lang, "admin.nav.domains"), URL: configBase + "/domains", Icon: "🌍"},
		{Label: i18n.T(lang, "admin.nav.users"), URL: configBase + "/users", Icon: "👥"},
		{Label: i18n.T(lang, "admin.nav.invites"), URL: configBase + "/users/invites", Icon: "✉️"},
		{Label: i18n.T(lang, "admin.nav.create_org"), URL: configBase + "/moderation/orgs/new", Icon: "🏢"},
		{Label: i18n.T(lang, "admin.nav.moderation"), URL: configBase + "/moderation/users", Icon: "🛂"},
		{Label: i18n.T(lang, "admin.nav.cluster"), URL: configBase + "/nodes", Icon: "🔗"},
		{Label: i18n.T(lang, "admin.nav.add_node"), URL: configBase + "/nodes/add", Icon: "➕"},
		{Label: i18n.T(lang, "admin_cluster.settings_title"), URL: configBase + "/nodes/settings", Icon: "⚙️"},
		{Label: i18n.T(lang, "admin.nav.documentation"), URL: configBase + "/pages/help", Icon: "📝"},
		{Label: i18n.T(lang, "federation.admin_title"), URL: configBase + "/federation", Icon: "🌐"},
	}
	filteredItems := items[:0]
	for _, item := range items {
		if item.URL == configBase+"/federation" && (h.cfg == nil || !h.cfg.Server.Features.Federation.Enabled) {
			continue
		}
		filteredItems = append(filteredItems, item)
	}
	items = filteredItems
	if h.cfg != nil && h.cfg.Server.Orgs.Enabled && h.cfg.Server.Orgs.NormalizedCreationMode() == "invite" {
		items = append(items, adminNavItem{Label: i18n.T(lang, "admin.nav.org_invites"), URL: configBase + "/moderation/orgs/invites", Icon: "🏢"})
	}
	for i, it := range items {
		if it.URL == base+activePath || (it.URL == base+"/web" && strings.HasPrefix(activePath, "/web/")) || (it.URL == base+"/admins" && strings.HasPrefix(activePath, "/admins/")) {
			items[i].Active = true
		}
	}
	return items
}

func (h *AdminHandler) adminBreadcrumb(r *http.Request, username, title, lang string) []adminBreadcrumbItem {
	baseURL := config.RequestBaseURL(r, h.cfg.Server.BaseURL)
	base := tmpl.TemplatePath(baseURL, h.basePath())
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, "/")
	items := []adminBreadcrumbItem{{Label: i18n.T(lang, "admin.dashboard.title"), URL: base}}
	section := parts[0]
	if section == username && len(parts) > 1 {
		items = append(items, adminBreadcrumbItem{Label: username})
	} else {
		groupKey := adminSectionGroup(section, parts)
		sectionLabel := i18n.T(lang, "admin.nav."+groupKey)
		sectionRoutes := map[string]string{
			"admins": "/admins", "announcements": "/announcements", "backup": "/backup", "branding": "/branding", "compliance": "/compliance",
			"contact": "/contact", "database": "/database", "domains": "/domains", "email": "/email",
			"federation": "/federation", "footer": "/footer", "info": "/info", "logs": "/logs", "maintenance": "/maintenance",
			"metrics": "/metrics", "moderation": "/moderation/users", "network": "/network", "nodes": "/nodes",
			"notifications": "/notifications", "pages": "/pages", "privacy": "/privacy", "scheduler": "/scheduler",
			"security": "/security/reports", "settings": "/settings", "ssl": "/ssl", "tracking": "/tracking",
			"updates": "/updates", "url": "/url", "users": "/users", "web": "/web",
		}
		sectionURL := ""
		if route, ok := sectionRoutes[section]; ok {
			sectionURL = base + route
		}
		if section == "pages" && len(parts) > 1 && parts[1] == "help" {
			sectionURL = base + "/pages/help"
		}
		items = append(items, adminBreadcrumbItem{Label: sectionLabel, URL: sectionURL})
	}
	return append(items, adminBreadcrumbItem{Label: title, Current: true})
}

func adminSectionGroup(section string, parts []string) string {
	switch section {
	case "security":
		return "security"
	case "network":
		return "network"
	case "users", "moderation", "orgs", "roles":
		return "users"
	case "nodes", "cluster":
		return "cluster"
	case "pages":
		if len(parts) > 1 && parts[1] == "help" {
			return "help"
		}
		return "server"
	default:
		return "server"
	}
}

func (h *AdminHandler) adminNavGroups(activePath, lang string, multiUser bool) (adminNavItem, []adminNavGroup) {
	groups := []adminNavGroup{
		{Key: "server", Label: i18n.T(lang, "admin.nav.server"), Icon: "📦"},
		{Key: "security", Label: i18n.T(lang, "admin.nav.security"), Icon: "🔒"},
		{Key: "network", Label: i18n.T(lang, "admin.nav.network"), Icon: "🌐"},
		{Key: "users", Label: i18n.T(lang, "admin.nav.users"), Icon: "👥"},
		{Key: "cluster", Label: i18n.T(lang, "admin.nav.cluster"), Icon: "🔗"},
		{Key: "help", Label: i18n.T(lang, "admin.nav.help"), Icon: "❓"},
	}
	activeGroup := ""
	if strings.Trim(activePath, "/") != "" {
		parts := strings.Split(strings.Trim(activePath, "/"), "/")
		activeGroup = adminSectionGroup(parts[0], parts)
	}
	var dashboard adminNavItem
	for _, item := range h.adminNav(activePath, lang) {
		if item.URL == h.basePath() {
			dashboard = item
			continue
		}
		if item.URL == "/server/help" {
			continue
		}
		groupIndex := 0
		switch {
		case strings.HasPrefix(item.URL, h.basePath()+"/security/") || item.URL == h.basePath()+"/security":
			groupIndex = 1
		case strings.HasPrefix(item.URL, h.basePath()+"/network/") || item.URL == h.basePath()+"/network":
			groupIndex = 2
		case strings.HasPrefix(item.URL, h.basePath()+"/users/") || item.URL == h.basePath()+"/users" || strings.HasPrefix(item.URL, h.basePath()+"/moderation/") || strings.HasPrefix(item.URL, h.basePath()+"/orgs/"):
			groupIndex = 3
		case strings.HasPrefix(item.URL, h.basePath()+"/nodes"):
			groupIndex = 4
		case item.URL == h.basePath()+"/pages/help":
			groupIndex = 5
		}
		if groupIndex == 3 && !multiUser {
			continue
		}
		if groupIndex == 4 && (h.store == nil || !h.store.ClusterEnabled()) {
			continue
		}
		groups[groupIndex].Items = append(groups[groupIndex].Items, item)
		groups[groupIndex].Open = groups[groupIndex].Open || item.Active || groups[groupIndex].Key == activeGroup
	}
	visible := make([]adminNavGroup, 0, len(groups))
	for index, group := range groups {
		if len(group.Items) == 0 || (index == 3 && !multiUser) || (index == 4 && (h.store == nil || !h.store.ClusterEnabled())) {
			continue
		}
		visible = append(visible, group)
	}
	return dashboard, visible
}

// adminLayout returns the shared HTML layout with sidebar and content.
// content is trusted HTML built by each individual handler.
func (h *AdminHandler) adminLayout(w http.ResponseWriter, r *http.Request, title, activePath string, content template.HTML, flash, errMsg string) {
	h.adminLayoutWithMetaRefresh(w, r, title, activePath, content, flash, errMsg, false)
}

func (h *AdminHandler) adminLayoutWithMetaRefresh(w http.ResponseWriter, r *http.Request, title, activePath string, content template.HTML, flash, errMsg string, metaRefresh bool) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}

	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "admin_config.renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	data := h.adminTemplateData(r, admin, title, activePath)
	data.Content, data.Flash, data.Error = applyAdminBreadcrumb(conformAdminContent(content, r, title, flash, errMsg), data.Breadcrumb, data.Lang), flash, errMsg
	data.MetaRefresh = metaRefresh
	h.renderer.Render(w, "template/admin/generic.tmpl", data)
}

func (h *AdminHandler) adminTemplateData(r *http.Request, admin *service.Admin, title, activePath string) adminPageData {
	lang := i18n.LangFromContext(r.Context())
	pageData := newPageData(h.cfg, r, title, nil)
	pageData.AdminShell = true
	dashboard, groups := h.adminNavGroups(activePath, lang, pageData.MultiUserEnabled)
	data := adminPageData{Data: pageData, Username: admin.Username, Breadcrumb: h.adminBreadcrumb(r, admin.Username, title, lang), Mode: h.mode, BasePath: h.basePath(), APIBasePath: h.cfg.Server.APIBasePath(), AdminPath: h.cfg.Server.AdminPath, Nav: h.adminNav(activePath, lang), DashboardNav: dashboard, NavGroups: groups}
	if h.healthStatusProvider != nil {
		data.ServerStatus = h.healthStatusProvider()
	}
	if admin != nil && h.notificationService != nil {
		items, listErr := h.notificationService.ListAdminNotifications(r.Context(), admin.ID, 5)
		unread, countErr := h.notificationService.AdminUnreadCount(r.Context(), admin.ID)
		if listErr != nil {
			log.Printf("notification header list failed for admin %d: %v", admin.ID, listErr)
		} else if countErr != nil {
			log.Printf("notification header count failed for admin %d: %v", admin.ID, countErr)
		} else {
			data.NotificationItems = notificationViewList(items, 5, i18n.LangFromContext(r.Context()), requestTimeLocation(r, nil), "", "")
			data.NotificationUnreadCount = int(unread)
			if unread > 9 {
				data.NotificationBadge = "9+"
			} else if unread > 0 {
				data.NotificationBadge = fmt.Sprintf("%d", unread)
			}
		}
	}
	if usernames, presenceErr := service.NewAdminPresenceService(h.store).LoggedInAdminUsernames(r.Context(), time.Now()); presenceErr != nil {
		log.Printf("admin presence lookup failed: %v", presenceErr)
	} else {
		data.OnlineAdminUsernames = usernames
	}
	prefs, err := service.NewAdminPreferenceService(h.store).Get(r.Context(), admin.ID)
	if err != nil {
		log.Printf("admin preference load failed: %v", err)
	} else {
		data.Theme = prefs.Theme
	}
	data.Version = h.version
	return data
}

// jsonOK writes a JSON success response.
func jsonAdminOK(w http.ResponseWriter, data any) {
	_ = writeIndentedJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

// jsonAdminErr writes a JSON RFC 7807 error response.
func jsonAdminErr(w http.ResponseWriter, status int, code, msg string) {
	jsonAdminErrWithDetails(w, status, code, msg, nil)
}

func jsonAdminErrWithDetails(w http.ResponseWriter, status int, code, msg string, details any) {
	_ = writeIndentedJSON(w, status, map[string]any{
		"ok":      false,
		"error":   code,
		"message": msg,
		"details": details,
	})
}

// --------------------------------------------------------------------------
// Settings
// --------------------------------------------------------------------------

// ConfigSettings handles GET /server/{adminPath}/settings
func (h *AdminHandler) ConfigSettings(w http.ResponseWriter, r *http.Request) {
	flash := r.URL.Query().Get("saved")
	flashMsg := ""
	portChanged := r.URL.Query().Get("port_changed") == "1"
	errMsg := r.URL.Query().Get("validation_error")
	if flash == "1" {
		flashMsg = i18n.Tr(r, "admin_config.ui.settings_saved")
	}
	if portChanged {
		if flashMsg != "" {
			flashMsg += " "
		}
		flashMsg += i18n.Tr(r, "admin_config.ui.settings_restarting")
	}
	if r.URL.Query().Get("restart_required") == "1" && !portChanged {
		if flashMsg != "" {
			flashMsg += " "
		}
		flashMsg += i18n.Tr(r, "admin_config.ui.settings_applying")
	}
	cfg := h.cfg.Server
	tr := func(key string) string {
		return template.HTMLEscapeString(i18n.Tr(r, key))
	}
	content := fmt.Sprintf(`
<h1 class="page-title">%s</h1>
<form method="POST" action="%s/settings">
<input type="hidden" name="csrf_token" value="%s">
<section class="section-card">
  <h2>%s</h2>
  <div class="form-group">
    <label for="settings-server-port">%s</label>
    <input id="settings-server-port" type="text" name="server.port" value="%s" inputmode="numeric" required aria-describedby="port-help">
    <div class="help-text" id="port-help">%s</div>
  </div>
  <div class="form-group">
    <label for="settings-server-address">%s</label>
    <input id="settings-server-address" type="text" name="server.address" value="%s" required>
    <div class="help-text">%s</div>
  </div>
  <div class="form-group">
    <label for="settings-server-mode">%s</label>
    <select id="settings-server-mode" name="server.mode" required>
      <option value="production"%s>%s</option>
      <option value="development"%s>%s</option>
      <option value="debug"%s>%s</option>
    </select>
  </div>
</section>
<section class="section-card">
  <h2>%s</h2>
  <div class="form-group">
    <label for="settings-server-daemonize">%s</label>
    <select id="settings-server-daemonize" name="server.daemonize" required>
      <option value="false"%s>%s</option>
      <option value="true"%s>%s</option>
    </select>
  </div>
  <div class="form-group">
    <label for="settings-server-pid-file">%s</label>
    <select id="settings-server-pid-file" name="server.pid_file" required>
      <option value="false"%s>%s</option>
      <option value="true"%s>%s</option>
    </select>
  </div>
</section>
<div>
  <button type="submit" class="btn btn-primary">%s</button>
  <a href="%s/settings" class="btn btn-secondary">%s</a>
</div>
</form>`,
		tr("admin.settings.title"),
		h.basePath(),
		template.HTMLEscapeString(csrfToken(r)),
		tr("admin.settings.general"),
		tr("admin.settings.port"),
		adminPortValue(cfg.Port, h.cfg.Server.HTTPSPort),
		tr("admin.settings.port_help"),
		tr("admin.settings.address"),
		template.HTMLEscapeString(cfg.Address),
		tr("admin.settings.address_help"),
		tr("admin.settings.mode"),
		selectedIf(cfg.Mode == "production"),
		tr("admin.settings.mode_production"),
		selectedIf(cfg.Mode == "development"),
		tr("admin.settings.mode_development"),
		selectedIf(cfg.Mode == "debug"),
		tr("admin.settings.mode_debug"),
		tr("admin.settings.process"),
		tr("admin.settings.daemonize"),
		selectedIf(!cfg.Daemonize),
		tr("common.off"),
		selectedIf(cfg.Daemonize),
		tr("common.on"),
		tr("admin.settings.pid_file"),
		selectedIf(!cfg.PIDFile),
		tr("common.off"),
		selectedIf(cfg.PIDFile),
		tr("common.on"),
		tr("common.save"),
		h.basePath(),
		tr("common.cancel"),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.settings"), "/settings", template.HTML(localizeAdminHeadings(r, content)), flashMsg, errMsg)
}

func (h *AdminHandler) renderSettingsValidationError(w http.ResponseWriter, r *http.Request, message string) {
	request := r.Clone(r.Context())
	requestURL := *r.URL
	query := requestURL.Query()
	query.Set("validation_error", message)
	requestURL.RawQuery = query.Encode()
	request.URL = &requestURL
	h.ConfigSettings(w, request)
}

// ConfigSettingsSave handles POST /server/{adminPath}/settings
func (h *AdminHandler) ConfigSettingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.settings"), "/settings", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	allowedFields := map[string]bool{
		"csrf_token": true, "server.port": true, "server.address": true,
		"server.mode": true, "server.daemonize": true, "server.pid_file": true,
	}
	for field := range r.PostForm {
		if !allowedFields[field] {
			h.renderSettingsValidationError(w, r, i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	for _, field := range []string{"server.port", "server.address", "server.mode", "server.daemonize", "server.pid_file"} {
		if _, ok := r.PostForm[field]; !ok {
			h.renderSettingsValidationError(w, r, i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	port := strings.TrimSpace(r.FormValue("server.port"))
	address := strings.TrimSpace(r.FormValue("server.address"))
	mode := strings.TrimSpace(r.FormValue("server.mode"))
	if !validAdminSettingsPort(port) || !validAdminSettingsAddress(address) || mode != "production" && mode != "development" && mode != "debug" {
		h.renderSettingsValidationError(w, r, i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	daemonize, err := config.ParseBool(r.FormValue("server.daemonize"), false)
	if err != nil {
		h.renderSettingsValidationError(w, r, i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	pidFile, err := config.ParseBool(r.FormValue("server.pid_file"), false)
	if err != nil {
		h.renderSettingsValidationError(w, r, i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	pairs := map[string]string{
		"server.port":      port,
		"server.address":   address,
		"server.mode":      mode,
		"server.daemonize": strconv.FormatBool(daemonize),
		"server.pid_file":  strconv.FormatBool(pidFile),
	}
	restartRequired := adminSettingsChanged(h.cfg.Server, pairs)
	for k, v := range pairs {
		if err := h.store.SetConfigValue(k, v, username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.settings"), "/settings", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	if err := persistAdminSettings(h.configDir, pairs); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.settings"), "/settings", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	h.markRestartSettings(adminListenerRestartKeys(h.cfg.Server, pairs)...)
	redirect := h.basePath() + "/settings?saved=1"
	if pairs["server.port"] != adminPortValue(h.cfg.Server.Port, h.cfg.Server.HTTPSPort) {
		redirect += "&port_changed=1"
	}
	if restartRequired {
		redirect += "&restart_required=1"
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
	if restartRequired {
		h.scheduleServerRestart()
	}
}

func validAdminSettingsPort(value string) bool {
	if value == "" {
		return false
	}
	separator := strings.IndexAny(value, ",:")
	if separator < 0 {
		port, err := strconv.Atoi(value)
		return err == nil && port > 0 && port <= 65535
	}
	if strings.ContainsAny(value[separator+1:], ",:") {
		return false
	}
	first, second := strings.TrimSpace(value[:separator]), strings.TrimSpace(value[separator+1:])
	secondPort, err := strconv.Atoi(second)
	if err != nil || secondPort <= 0 || secondPort > 65535 || first == "" {
		return first == "" && err == nil && secondPort > 0 && secondPort <= 65535
	}
	firstPort, err := strconv.Atoi(first)
	return err == nil && firstPort >= 0 && firstPort <= 65535
}

func validAdminSettingsAddress(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	_, err := netip.ParseAddr(strings.Trim(value, "[]"))
	return err == nil
}

// --------------------------------------------------------------------------
// Branding
// --------------------------------------------------------------------------

// ConfigBranding handles GET /server/{adminPath}/branding
func (h *AdminHandler) ConfigBranding(w http.ResponseWriter, r *http.Request) {
	flash := ""
	errorMessage := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.branding_saved")
	} else if r.URL.Query().Get("branding_error") == "save" {
		errorMessage = i18n.Tr(r, "admin_config.save_failed")
	} else if r.URL.Query().Get("branding_error") == "invalid" {
		errorMessage = i18n.Tr(r, "admin_config.invalid_form")
	}
	b, seo := h.cfg.Server.Branding, h.cfg.Server.SEO
	if b.DefaultTheme != "dark" && b.DefaultTheme != "light" && b.DefaultTheme != "auto" {
		b.DefaultTheme = "dark"
	}
	tr := func(key string) string { return i18n.Tr(r, "admin.branding."+key) }
	field := func(name, label, value, kind string) string {
		return fmt.Sprintf(`<div class="form-group"><label for="%s">%s</label><input id="%s" name="%s" type="%s" value="%s"></div>`, template.HTMLEscapeString(name), template.HTMLEscapeString(label), template.HTMLEscapeString(name), template.HTMLEscapeString(name), template.HTMLEscapeString(kind), template.HTMLEscapeString(value))
	}
	checked := func(value bool) string {
		if value {
			return " checked"
		}
		return ""
	}
	keywords := strings.Join(seo.Keywords, ", ")
	metaTags := make([]string, 0, len(seo.MetaTags))
	for name, value := range seo.MetaTags {
		metaTags = append(metaTags, name+"="+value)
	}
	sort.Strings(metaTags)
	customTags := make([]string, 0, len(seo.Verification.Custom))
	for _, entry := range seo.Verification.Custom {
		name := entry["name"]
		if name == "" {
			name = entry["property"]
		}
		customTags = append(customTags, name+"="+entry["content"])
	}
	escape := template.HTMLEscapeString
	var content strings.Builder
	fmt.Fprintf(&content, `<h1 class="page-title">%s</h1><form method="post" enctype="multipart/form-data" action="%s/branding"><input type="hidden" name="csrf_token" value="%s">`, escape(i18n.Tr(r, "admin.nav.branding")), escape(h.basePath()), escape(csrfTokenFromRequest(r)))
	content.WriteString(`<section class="section-card"><h2>` + escape(tr("site_identity")) + `</h2>`)
	content.WriteString(field("branding.title", tr("site_title"), b.Title, "text"))
	content.WriteString(field("branding.tagline", tr("tagline"), b.Tagline, "text"))
	content.WriteString(`<div class="form-group"><label for="branding.description">` + escape(tr("description")) + `</label><textarea id="branding.description" name="branding.description" rows="4">` + escape(b.Description) + `</textarea></div>`)
	content.WriteString(field("branding.logo", tr("logo"), b.LogoURL, "text"))
	content.WriteString(`<div class="help-text">` + escape(tr("image_source_help")) + `</div><div class="form-group"><label for="logo_file">` + escape(tr("upload_logo")) + `</label><input id="logo_file" name="logo_file" type="file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></div>`)
	content.WriteString(field("branding.favicon", tr("favicon"), b.FaviconURL, "text"))
	content.WriteString(`<div class="help-text">` + escape(tr("image_source_help")) + `</div><div class="form-group"><label for="favicon_file">` + escape(tr("upload_favicon")) + `</label><input id="favicon_file" name="favicon_file" type="file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></div>`)
	content.WriteString(`<div class="form-group"><label for="branding.theme">` + escape(tr("default_theme")) + `</label><select id="branding.theme" name="branding.theme">`)
	for _, option := range []struct{ value, key string }{{"dark", "theme_dark"}, {"light", "theme_light"}, {"auto", "theme_auto"}} {
		fmt.Fprintf(&content, `<option value="%s"%s>%s</option>`, option.value, selectedIf(b.DefaultTheme == option.value), escape(tr(option.key)))
	}
	content.WriteString(`</select></div>` + field("branding.accent", tr("accent"), b.PrimaryColor, "text") + `</section>`)
	content.WriteString(`<section class="section-card"><h2>` + escape(tr("search_link_previews")) + `</h2>`)
	content.WriteString(field("seo.keywords", tr("keywords"), keywords, "text"))
	content.WriteString(field("seo.author", tr("author"), seo.Author, "text"))
	content.WriteString(field("seo.title_separator", tr("title_separator"), seo.TitleSeparator, "text"))
	content.WriteString(`<div class="form-group"><label for="seo.meta_tags">` + escape(tr("meta_tags")) + `</label><textarea id="seo.meta_tags" name="seo.meta_tags" rows="4">` + escape(strings.Join(metaTags, "\n")) + `</textarea></div>`)
	content.WriteString(field("seo.canonical_url", tr("canonical_origin"), seo.CanonicalURL, "url"))
	content.WriteString(`<label class="form-check"><input type="checkbox" name="seo.noindex" value="true"` + checked(seo.NoIndex) + `> ` + escape(tr("hide_search_engines")) + `</label>`)
	content.WriteString(`<label class="form-check"><input type="checkbox" name="seo.opengraph.enabled" value="true"` + checked(seo.OpenGraph.Enabled) + `> ` + escape(tr("enable_opengraph")) + `</label>`)
	content.WriteString(field("seo.opengraph.site_name", tr("opengraph_site_name"), seo.OpenGraph.SiteName, "text"))
	content.WriteString(field("seo.opengraph.image", tr("opengraph_image"), seo.OpenGraph.Image, "text"))
	content.WriteString(`<div class="help-text">` + escape(tr("image_source_help")) + `</div><div class="form-group"><label for="og_image_file">` + escape(tr("upload_opengraph_image")) + `</label><input id="og_image_file" name="og_image_file" type="file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></div>`)
	content.WriteString(`<label class="form-check"><input type="checkbox" name="seo.twitter.enabled" value="true"` + checked(seo.Twitter.Enabled) + `> ` + escape(tr("enable_twitter_cards")) + `</label>`)
	content.WriteString(field("seo.twitter.site", tr("twitter_site"), seo.Twitter.Site, "text"))
	content.WriteString(field("seo.twitter.creator", tr("twitter_creator"), seo.Twitter.Creator, "text"))
	content.WriteString(`<div class="form-group"><label for="seo.twitter.card">` + escape(tr("twitter_card_type")) + `</label><select id="seo.twitter.card" name="seo.twitter.card">`)
	for _, value := range []string{"summary", "summary_large_image"} {
		fmt.Fprintf(&content, `<option value="%s"%s>%s</option>`, value, selectedIf(seo.Twitter.Card == value), value)
	}
	content.WriteString(`</select></div><h3>` + escape(tr("site_verification")) + `</h3>`)
	for _, item := range []struct{ name, key, value string }{{"google", "verification_google", seo.Verification.Google}, {"bing", "verification_bing", seo.Verification.Bing}, {"yandex", "verification_yandex", seo.Verification.Yandex}, {"baidu", "verification_baidu", seo.Verification.Baidu}, {"pinterest", "verification_pinterest", seo.Verification.Pinterest}, {"facebook", "verification_facebook", seo.Verification.Facebook}} {
		content.WriteString(field("seo.verification."+item.name, tr(item.key), item.value, "text"))
	}
	content.WriteString(`<div class="form-group"><label for="seo.verification.custom">` + escape(tr("custom_verification_tags")) + `</label><textarea id="seo.verification.custom" name="seo.verification.custom" rows="4">` + escape(strings.Join(customTags, "\n")) + `</textarea></div><div class="form-actions"><button type="submit" class="btn btn-primary">` + escape(i18n.Tr(r, "common.save")) + `</button><a href="` + escape(h.basePath()) + `/branding" class="btn btn-secondary">` + escape(i18n.Tr(r, "common.cancel")) + `</a></div></section></form>`)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.branding"), "/branding", template.HTML(localizeAdminHeadings(r, content.String())), flash, errorMessage)
}

func (h *AdminHandler) renderBrandingError(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.WriteHeader(status)
	query := r.URL.Query()
	query.Del("saved")
	query.Set("branding_error", message)
	r.URL.RawQuery = query.Encode()
	h.ConfigBranding(w, r)
}

// ConfigBrandingSave handles POST /server/{adminPath}/branding
func (h *AdminHandler) ConfigBrandingSave(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		status := http.StatusBadRequest
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			status = http.StatusRequestEntityTooLarge
		}
		h.renderBrandingError(w, r, status, "invalid")
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	if !brandingFormFieldsAllowed(r.MultipartForm) {
		h.renderBrandingError(w, r, http.StatusBadRequest, "invalid")
		return
	}
	values, err := brandingFormValues(r)
	if err == nil {
		err = h.persistBrandingUploads(r, values)
	}
	if err == nil {
		err = validateBrandingValues(values, h.cfg.Paths.Data)
	}
	saveFailed := false
	if err == nil {
		err = config.SetConfigValues(h.configDir, values)
		saveFailed = err != nil
	}
	if err != nil {
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "256 KiB") {
			status = http.StatusRequestEntityTooLarge
		}
		message := "invalid"
		if saveFailed {
			status, message = http.StatusInternalServerError, "save"
		}
		h.renderBrandingError(w, r, status, message)
		return
	}
	applyBrandingValues(&h.cfg.Server.Branding, &h.cfg.Server.SEO, values)
	http.Redirect(w, r, h.basePath()+"/branding?saved=1", http.StatusSeeOther)
}

func brandingFormFieldsAllowed(form *multipart.Form) bool {
	if form == nil {
		return false
	}
	allowed := map[string]bool{
		"csrf_token": true, "branding.title": true, "branding.tagline": true, "branding.description": true,
		"branding.logo": true, "branding.favicon": true, "branding.theme": true, "branding.accent": true,
		"seo.keywords": true, "seo.author": true, "seo.title_separator": true, "seo.meta_tags": true,
		"seo.canonical_url": true, "seo.noindex": true, "seo.opengraph.enabled": true,
		"seo.opengraph.site_name": true, "seo.opengraph.image": true, "seo.twitter.enabled": true,
		"seo.twitter.site": true, "seo.twitter.creator": true, "seo.twitter.card": true,
		"seo.verification.google": true, "seo.verification.bing": true, "seo.verification.yandex": true,
		"seo.verification.baidu": true, "seo.verification.pinterest": true, "seo.verification.facebook": true,
		"seo.verification.custom": true, "logo_file": true, "favicon_file": true, "og_image_file": true,
	}
	for key := range form.Value {
		if !allowed[key] {
			return false
		}
	}
	for key := range form.File {
		if !allowed[key] || (key != "logo_file" && key != "favicon_file" && key != "og_image_file") {
			return false
		}
	}
	return true
}

func brandingFormValues(r *http.Request) (map[string]any, error) {
	values := map[string]any{
		"branding.title": r.FormValue("branding.title"), "branding.tagline": r.FormValue("branding.tagline"),
		"branding.description": r.FormValue("branding.description"), "branding.logo": r.FormValue("branding.logo"),
		"branding.favicon": r.FormValue("branding.favicon"), "branding.theme": r.FormValue("branding.theme"),
		"branding.accent": strings.TrimSpace(r.FormValue("branding.accent")),
		"seo.author":      r.FormValue("seo.author"), "seo.title_separator": r.FormValue("seo.title_separator"),
		"seo.canonical_url":       strings.TrimSpace(r.FormValue("seo.canonical_url")),
		"seo.opengraph.site_name": r.FormValue("seo.opengraph.site_name"),
		"seo.opengraph.image":     r.FormValue("seo.opengraph.image"), "seo.twitter.site": r.FormValue("seo.twitter.site"),
		"seo.twitter.creator": r.FormValue("seo.twitter.creator"), "seo.twitter.card": r.FormValue("seo.twitter.card"),
		"seo.verification.google": r.FormValue("seo.verification.google"), "seo.verification.bing": r.FormValue("seo.verification.bing"),
		"seo.verification.yandex": r.FormValue("seo.verification.yandex"), "seo.verification.baidu": r.FormValue("seo.verification.baidu"),
		"seo.verification.pinterest": r.FormValue("seo.verification.pinterest"), "seo.verification.facebook": r.FormValue("seo.verification.facebook"),
	}
	if r.FormValue("branding.theme") == "" {
		values["branding.theme"] = "dark"
	}
	for _, key := range []string{"seo.noindex", "seo.opengraph.enabled", "seo.twitter.enabled"} {
		items := r.Form[key]
		value := false
		if len(items) > 0 {
			value = items[len(items)-1] == "true"
		}
		values[key] = value
	}
	keywords := strings.TrimSpace(r.FormValue("seo.keywords"))
	if keywords == "" {
		values["seo.keywords"] = []string{}
	} else {
		items := strings.Split(keywords, ",")
		for index := range items {
			items[index] = strings.TrimSpace(items[index])
		}
		values["seo.keywords"] = items
	}
	meta, err := parseBrandingPairs(r.FormValue("seo.meta_tags"), false)
	if err != nil {
		return nil, err
	}
	values["seo.meta_tags"] = meta
	custom, err := parseBrandingPairs(r.FormValue("seo.verification.custom"), true)
	if err != nil {
		return nil, err
	}
	values["seo.verification.custom"] = custom
	return values, nil
}

func parseBrandingPairs(input string, verification bool) (any, error) {
	lines := strings.Split(input, "\n")
	if !verification {
		values := make(map[string]string)
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			name, value, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(name) == "" {
				return nil, errors.New("invalid key/value row")
			}
			values[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
		return values, nil
	}
	values := make([]map[string]string, 0)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, errors.New("invalid key/value row")
		}
		values = append(values, map[string]string{"name": strings.TrimSpace(name), "content": strings.TrimSpace(value)})
	}
	return values, nil
}

func (h *AdminHandler) persistBrandingUploads(r *http.Request, values map[string]any) error {
	type pendingAsset struct {
		key  string
		data []byte
		ext  string
	}
	pending := make([]pendingAsset, 0, 3)
	for _, item := range []struct{ part, key string }{{"logo_file", "branding.logo"}, {"favicon_file", "branding.favicon"}, {"og_image_file", "seo.opengraph.image"}} {
		file, header, err := r.FormFile(item.part)
		if errors.Is(err, http.ErrMissingFile) {
			continue
		}
		if err != nil {
			return errors.New("invalid image upload")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, (256<<10)+1))
		_ = file.Close()
		if readErr != nil || len(data) == 0 || len(data) > 256<<10 {
			return errors.New("image upload exceeds 256 KiB")
		}
		ext, contentType, err := brandingImageType(data, header.Filename)
		if err != nil {
			return err
		}
		if ext == ".svg" {
			row, _ := json.Marshal(map[string]any{"content_type": contentType, "sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "data": base64.StdEncoding.EncodeToString(data)})
			if _, err := config.BuildClusterSharedFiles(map[string]string{"assets.validation.svg": string(row)}); err != nil {
				return err
			}
		}
		pending = append(pending, pendingAsset{key: item.key, data: data, ext: ext})
	}
	for _, asset := range pending {
		if err := writeBrandingAsset(h.cfg.Paths.Data, asset.data, asset.ext); err != nil {
			return err
		}
		values[asset.key] = fmt.Sprintf("%x%s", sha256.Sum256(asset.data), asset.ext)
	}
	return nil
}

func brandingImageType(data []byte, filename string) (string, string, error) {
	var ext, contentType string
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		ext, contentType = ".png", "image/png"
	case len(data) >= 3 && bytes.Equal(data[:3], []byte{0xff, 0xd8, 0xff}):
		ext, contentType = ".jpg", "image/jpeg"
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		ext, contentType = ".webp", "image/webp"
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 1, 0}):
		ext, contentType = ".ico", "image/x-icon"
	case bytes.Contains(data, []byte("<svg")) && (strings.HasSuffix(strings.ToLower(filename), ".svg") || strings.HasPrefix(strings.TrimSpace(string(data)), "<?xml")):
		ext, contentType = ".svg", "image/svg+xml"
	default:
		return "", "", errors.New("unsupported image type")
	}
	if supplied := strings.ToLower(filepath.Ext(filename)); supplied != "" && supplied != ext && (supplied != ".jpeg" || ext != ".jpg") {
		return "", "", errors.New("image filename does not match its content")
	}
	return ext, contentType, nil
}

func writeBrandingAsset(dataDir string, data []byte, ext string) error {
	if dataDir == "" {
		return errors.New("data directory is unavailable")
	}
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(assetsDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("branding asset directory is unsafe")
	}
	name := fmt.Sprintf("%x%s", sha256.Sum256(data), ext)
	target, err := config.SafeAssetPath(assetsDir, name)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("branding asset path is unsafe")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(assetsDir, ".branding-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

func validateBrandingValues(values map[string]any, dataDir string) error {
	for key, value := range values {
		switch key {
		case "branding.theme":
			if value != "dark" && value != "light" && value != "auto" {
				return errors.New("invalid theme")
			}
		case "branding.accent":
			if value.(string) != "" && !regexp.MustCompile(`^#[0-9a-fA-F]{6}$`).MatchString(value.(string)) {
				return errors.New("invalid accent")
			}
		case "seo.title_separator":
			if len([]rune(value.(string))) > 8 {
				return errors.New("title separator is too long")
			}
		case "seo.twitter.card":
			if value != "summary" && value != "summary_large_image" {
				return errors.New("invalid Twitter card")
			}
		case "seo.canonical_url":
			if value.(string) != "" {
				parsed, err := url.Parse(value.(string))
				if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
					return errors.New("canonical URL must be an HTTPS origin")
				}
			}
		case "branding.logo", "branding.favicon", "seo.opengraph.image":
			if err := validateBrandingImageValue(value.(string), dataDir); err != nil {
				return err
			}
		case "seo.keywords":
			if _, ok := value.([]string); !ok {
				return errors.New("invalid keywords")
			}
		case "seo.meta_tags":
			entries, ok := value.(map[string]string)
			if !ok || len(entries) > 20 {
				return errors.New("invalid meta tags")
			}
			for name, text := range entries {
				if !regexp.MustCompile(`^[a-z0-9:_.-]+$`).MatchString(name) || len([]rune(text)) > 256 {
					return errors.New("invalid meta tag")
				}
			}
		case "seo.verification.custom":
			entries, ok := value.([]map[string]string)
			if !ok || len(entries) > 20 {
				return errors.New("invalid verification tags")
			}
			for _, entry := range entries {
				name := entry["name"]
				if name == "" {
					name = entry["property"]
				}
				if !regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(name) || strings.TrimSpace(entry["content"]) == "" || len([]rune(entry["content"])) > 256 {
					return errors.New("invalid verification tag")
				}
			}
		}
		if strings.HasPrefix(key, "seo.verification.") && key != "seo.verification.custom" {
			code, ok := value.(string)
			if !ok {
				return errors.New("invalid verification code")
			}
			var valid bool
			switch key {
			case "seo.verification.google":
				valid = len(code) <= 43 && regexp.MustCompile(`^[A-Za-z0-9_-]*$`).MatchString(code)
			case "seo.verification.bing":
				valid = len(code) <= 32 && regexp.MustCompile(`^[A-Fa-f0-9]*$`).MatchString(code)
			case "seo.verification.yandex":
				valid = len(code) <= 32 && regexp.MustCompile(`^[a-f0-9]*$`).MatchString(code)
			default:
				valid = len([]rune(code)) <= 256 && (code == "" || regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(code))
			}
			if !valid {
				return errors.New("invalid verification code")
			}
		}
	}
	return nil
}

func validateBrandingImageValue(value, dataDir string) error {
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "data:") {
		media, encoded, ok := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
		if !ok || !strings.HasSuffix(media, ";base64") {
			return errors.New("invalid branding data URI")
		}
		media = strings.TrimSuffix(media, ";base64")
		if media != "image/png" && media != "image/jpeg" && media != "image/webp" && media != "image/x-icon" && media != "image/svg+xml" {
			return errors.New("unsupported branding data URI type")
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(decoded) > 256<<10 {
			return errors.New("branding data URI exceeds 256 KiB")
		}
		if media == "image/svg+xml" {
			row, _ := json.Marshal(map[string]any{"content_type": media, "sha256": fmt.Sprintf("%x", sha256.Sum256(decoded)), "data": base64.StdEncoding.EncodeToString(decoded)})
			if _, err := config.BuildClusterSharedFiles(map[string]string{"assets.validation.svg": string(row)}); err != nil {
				return errors.New("unsafe branding SVG")
			}
		}
		return nil
	}
	parsed, err := url.Parse(value)
	if err == nil && parsed.Scheme != "" {
		if parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil {
			return nil
		}
		return errors.New("branding image URL must use HTTPS")
	}
	if filepath.Base(value) != value || value == "." || value == "" {
		return errors.New("invalid branding asset name")
	}
	asset, err := config.SafeAssetPath(filepath.Join(dataDir, "assets"), value)
	if err != nil {
		return err
	}
	info, err := os.Lstat(asset)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 256<<10 {
		return errors.New("branding asset is unavailable or too large")
	}
	return nil
}

// --------------------------------------------------------------------------
// SSL/TLS
// --------------------------------------------------------------------------

// ConfigSSL handles GET /server/{adminPath}/ssl.
func (h *AdminHandler) ConfigSSL(w http.ResponseWriter, r *http.Request) {
	settings := h.adminSSLSettings(r)
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.ssl_saved")
	} else if r.URL.Query().Get("saved") == "credentials" {
		flash = i18n.Tr(r, "admin.ssl.credentials_saved")
	} else if r.URL.Query().Get("renewed") == "1" {
		flash = i18n.Tr(r, "admin.ssl.certificate_renewed")
	}
	domains := strings.Join(settings.Domains, "\n")
	providerOptions := adminSSLProviderOptions(r, settings.LetsEncrypt.DNS.Provider)
	dnsCredentialForm := h.adminSSLDNSCredentialForm(r)
	tr := func(key string) string {
		return template.HTMLEscapeString(i18n.Tr(r, key))
	}
	expires := i18n.Tr(r, "admin.ssl.not_available")
	if settings.ExpiresAt != nil {
		if value, err := time.Parse(time.RFC3339Nano, *settings.ExpiresAt); err == nil {
			expires = requestTimestamp(r, value)
		}
	}
	sourceKey := "admin.ssl.source_none"
	switch settings.Source {
	case "system":
		sourceKey = "admin.ssl.source_system"
	case "app":
		sourceKey = "admin.ssl.source_app"
	case "local":
		sourceKey = "admin.ssl.source_local"
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<section class="section-card"><h2>%s</h2><dl class="info-list"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div></dl>
<form method="post" action="%s/ssl/renew"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form></section>
<section class="section-card"><h2>%s</h2><form method="post" action="%s/ssl"><input type="hidden" name="csrf_token" value="%s">
<label for="ssl-enabled">%s</label><select id="ssl-enabled" name="enabled"><option value="auto"%s>%s</option><option value="true"%s>%s</option><option value="false"%s>%s</option></select>
<label for="le-enabled">%s</label><select id="le-enabled" name="letsencrypt.enabled"><option value="true"%s>%s</option><option value="false"%s>%s</option></select>
<label for="le-email">%s</label><input id="le-email" type="email" name="letsencrypt.email" value="%s">
<label for="le-challenge">%s</label><select id="le-challenge" name="letsencrypt.challenge"><option value="http-01"%s>HTTP-01</option><option value="tls-alpn-01"%s>TLS-ALPN-01</option><option value="dns-01"%s>DNS-01</option></select>
<label for="le-provider">%s</label><select id="le-provider" name="letsencrypt.dns.provider">%s</select>
<label for="le-domains">%s</label><textarea id="le-domains" name="domains" rows="5" translate="no">%s</textarea>
<button class="btn btn-primary" type="submit">%s</button></form></section>%s`,
		tr("admin.ssl.title"), tr("admin.ssl.certificate_status"), tr("admin.ssl.source"), tr(sourceKey),
		tr("admin.ssl.expires"), template.HTMLEscapeString(expires),
		h.basePath(), template.HTMLEscapeString(csrfTokenFromRequest(r)), tr("admin.ssl.renew_certificate"),
		tr("admin.ssl.certificate_settings"), h.basePath(), template.HTMLEscapeString(csrfTokenFromRequest(r)),
		tr("admin.ssl.tls_listener"), selectedIf(settings.Enabled == "auto"), tr("common.auto"), selectedIf(settings.Enabled == "true"), tr("common.enabled"), selectedIf(settings.Enabled == "false"), tr("common.disabled"),
		tr("admin.ssl.lets_encrypt"), selectedIf(settings.LetsEncrypt.Enabled), tr("common.enabled"), selectedIf(!settings.LetsEncrypt.Enabled), tr("common.disabled"),
		tr("admin.ssl.contact_email"), template.HTMLEscapeString(settings.LetsEncrypt.Email),
		tr("admin.ssl.challenge_type"), selectedIf(settings.LetsEncrypt.Challenge == "http-01" || settings.LetsEncrypt.Challenge == ""),
		selectedIf(settings.LetsEncrypt.Challenge == "tls-alpn-01"), selectedIf(settings.LetsEncrypt.Challenge == "dns-01"),
		tr("admin.ssl.dns_provider"), providerOptions, tr("admin.ssl.domains_one_per_line"), template.HTMLEscapeString(domains),
		tr("admin.ssl.save_settings"), dnsCredentialForm)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.ssl_tls"), "/ssl", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigSSLSave handles the CSRF-protected SSL settings form.
func (h *AdminHandler) ConfigSSLSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.ssl_tls"), "/ssl", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	updated := h.cfg.Server.SSL
	var err error
	enabledMode := strings.TrimSpace(r.FormValue("enabled"))
	if enabledMode != "auto" && enabledMode != "true" && enabledMode != "false" {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusUnprocessableEntity)
		return
	}
	updated.EnabledMode = enabledMode
	if enabledMode != "auto" {
		updated.Enabled = enabledMode == "true"
	}
	if updated.LetsEncrypt.Enabled, err = config.ParseBool(r.FormValue("letsencrypt.enabled"), false); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusUnprocessableEntity)
		return
	}
	updated.LetsEncrypt.Email = strings.TrimSpace(r.FormValue("letsencrypt.email"))
	updated.LetsEncrypt.Challenge = strings.TrimSpace(r.FormValue("letsencrypt.challenge"))
	updated.LetsEncrypt.DNS.Provider = strings.TrimSpace(r.FormValue("letsencrypt.dns.provider"))
	updated.LetsEncrypt.DNSProvider = updated.LetsEncrypt.DNS.Provider
	updated.LetsEncrypt.Domains = nil
	for _, domain := range strings.Split(r.FormValue("domains"), "\n") {
		if value := strings.TrimSpace(domain); value != "" {
			updated.LetsEncrypt.Domains = append(updated.LetsEncrypt.Domains, value)
		}
	}
	if err := validateAdminSSLConfig(updated, h.cfg.Server.Mode); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusUnprocessableEntity)
		return
	}
	if updated.LetsEncrypt.DNS.Provider != h.cfg.Server.SSL.LetsEncrypt.DNS.Provider {
		if err := h.clearDNSCredentialValidation(r.Context()); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.ssl_tls"), "/ssl", "", "", i18n.Tr(r, "errors.server_error"))
			return
		}
	}
	if err := config.SetServerValues(h.configDir, map[string]any{
		"ssl.enabled":                  updated.EnabledMode,
		"ssl.letsencrypt.enabled":      updated.LetsEncrypt.Enabled,
		"ssl.letsencrypt.email":        updated.LetsEncrypt.Email,
		"ssl.letsencrypt.challenge":    updated.LetsEncrypt.Challenge,
		"ssl.letsencrypt.dns.provider": updated.LetsEncrypt.DNS.Provider,
		"ssl.letsencrypt.domains":      updated.LetsEncrypt.Domains,
	}); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	changed := adminSSLMode(updated.EnabledMode, updated.Enabled) != adminSSLMode(h.cfg.Server.SSL.EnabledMode, h.cfg.Server.SSL.Enabled)
	h.cfg.Server.SSL = updated
	h.recordAudit(r, adminActorID(r), "ssl_settings_updated", "ssl", "TLS listener or certificate settings updated")
	if changed {
		h.scheduleServerRestart()
	}
	http.Redirect(w, r, h.basePath()+"/ssl?saved=1", http.StatusSeeOther)
}

// ConfigSSLRenew submits the browser's no-JavaScript renewal form.
func (h *AdminHandler) ConfigSSLRenew(w http.ResponseWriter, r *http.Request) {
	recorder := httptest.NewRecorder()
	h.APIAdminSSLRenew(recorder, r)
	if recorder.Code == http.StatusOK {
		http.Redirect(w, r, h.basePath()+"/ssl?renewed=1", http.StatusSeeOther)
		return
	}
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.ssl_tls"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.certificate_renewal_failed"))
}

// --------------------------------------------------------------------------
// Scheduler
// --------------------------------------------------------------------------

// schedFlash maps a ?saved= query token to a human-readable flash message.
func schedFlash(r *http.Request, q url.Values) (flash, errMsg string) {
	switch q.Get("saved") {
	case "enabled":
		return i18n.Tr(r, "admin_config.ui.task_enabled"), ""
	case "disabled":
		return i18n.Tr(r, "admin_config.ui.task_disabled"), ""
	case "queued":
		return i18n.Tr(r, "admin_config.ui.task_queued"), ""
	case "":
		// no flash
	}
	if m := q.Get("err"); m != "" {
		return "", m
	}
	return "", ""
}

// fmtSchedTime formats a scheduler timestamp for the admin table, showing a dash
// for the zero time (task never ran / has no next run).
func fmtSchedTime(r *http.Request, t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return requestTimestamp(r, t)
}

// schedStatusBadge renders a coloured status badge for a task's last outcome and
// live running state.
func schedStatusBadge(v scheduler.TaskView) template.HTML {
	if v.Running {
		return `<span class="badge badge-blue">running</span>`
	}
	switch v.LastStatus {
	case "success":
		return `<span class="badge badge-green">success</span>`
	case "failed":
		return `<span class="badge badge-red">failed</span>`
	case "skipped":
		return `<span class="badge badge-yellow">skipped</span>`
	default:
		return `<span class="badge badge-blue">pending</span>`
	}
}

// ConfigScheduler handles GET /server/{adminPath}/scheduler
func (h *AdminHandler) ConfigScheduler(w http.ResponseWriter, r *http.Request) {
	flash, errMsg := schedFlash(r, r.URL.Query())

	if h.scheduler == nil {
		content := template.HTML(`
<h1 class="page-title">Scheduler</h1>
<div class="card">
  <div class="warn">The scheduler engine is not available in this context.</div>
</div>`)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.scheduler"), "/scheduler", content, flash, errMsg)
		return
	}

	tasks := h.scheduler.ListTasks(r.Context())
	csrf := template.HTMLEscapeString(csrfToken(r))
	action := h.basePath() + "/scheduler"

	var rows strings.Builder
	for _, t := range tasks {
		enabledBadge := `<span class="badge badge-green">enabled</span>`
		if !t.Enabled {
			enabledBadge = `<span class="badge badge-red">disabled</span>`
		}

		// Enable/disable toggle — hidden for non-skippable critical tasks whose
		// enabled state is locked on per AI.md PART 19.
		var toggle string
		taskBase := action + "/" + url.PathEscape(t.ID)
		if t.NonSkippable {
			toggle = `<span class="badge badge-yellow" title="Critical task — cannot be disabled">locked</span>`
		} else if t.Enabled {
			toggle = fmt.Sprintf(`<form method="POST" action="%s" >`+
				`<input type="hidden" name="csrf_token" value="%s">`+
				`<input type="hidden" name="action" value="disable">`+
				`<input type="hidden" name="task" value="%s">`+
				`<button type="submit" class="btn btn-secondary">Disable</button></form>`,
				template.HTMLEscapeString(taskBase+"/disable"), csrf, template.HTMLEscapeString(t.ID))
		} else {
			toggle = fmt.Sprintf(`<form method="POST" action="%s" >`+
				`<input type="hidden" name="csrf_token" value="%s">`+
				`<input type="hidden" name="action" value="enable">`+
				`<input type="hidden" name="task" value="%s">`+
				`<button type="submit" class="btn btn-primary">Enable</button></form>`,
				template.HTMLEscapeString(taskBase+"/enable"), csrf, template.HTMLEscapeString(t.ID))
		}

		runBtn := fmt.Sprintf(`<form method="POST" action="%s" >`+
			`<input type="hidden" name="csrf_token" value="%s">`+
			`<input type="hidden" name="action" value="run">`+
			`<input type="hidden" name="task" value="%s">`+
			`<button type="submit" class="btn btn-secondary"%s>Run Now</button></form>`,
			template.HTMLEscapeString(taskBase+"/run"), csrf, template.HTMLEscapeString(t.ID), func() string {
				if t.Running {
					return " disabled"
				}
				return ""
			}())

		scheduleForm := fmt.Sprintf(`<form method="POST" action="%s">`+
			`<input type="hidden" name="csrf_token" value="%s">`+
			`<input type="hidden" name="action" value="schedule">`+
			`<label><span class="sr-only">Schedule</span>`+
			`<input type="text" name="schedule" value="%s" required maxlength="100"></label>`+
			`<button type="submit" class="btn btn-secondary">Save</button></form>`,
			template.HTMLEscapeString(taskBase), csrf, template.HTMLEscapeString(t.Schedule))
		_, _ = fmt.Fprintf(&rows,
			`<tr><td>%s</td><td>%s</td><td >%s</td>`+
				`<td>%s</td><td>%s</td><td>%s</td><td>%s</td>`+
				`<td >%s &nbsp; %s</td></tr>`,
			template.HTMLEscapeString(t.Name),
			template.HTMLEscapeString(t.Type),
			scheduleForm,
			fmtSchedTime(r, t.LastRun),
			fmtSchedTime(r, t.NextRun),
			enabledBadge,
			schedStatusBadge(t),
			toggle, runBtn,
		)
	}

	if len(tasks) == 0 {
		rows.WriteString(`<tr><td colspan="8" >` + i18n.Tr(r, "admin_config.no_scheduled_tasks") + `</td></tr>`)
	}

	content := fmt.Sprintf(`
<h1 class="page-title">Scheduler</h1>
<div class="card">
  <h2>Scheduled Tasks</h2>
  <p >
    Built-in scheduler (no external cron dependency). Enable/disable and run tasks
    on demand below. Critical tasks are locked on and cannot be disabled.
    Run counts and history are recorded in <code>server.db</code>.
  </p>
  <div >
  <table>
    <thead><tr><th>Task</th><th>Type</th><th>Schedule</th><th>Last Run</th><th>Next Run</th><th>Enabled</th><th>Status</th><th>Actions</th></tr></thead>
    <tbody>%s</tbody>
  </table>
  </div>
</div>`, rows.String())

	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.scheduler"), "/scheduler", template.HTML(localizeAdminHeadings(r, content)), flash, errMsg)
}

func (h *AdminHandler) updateSchedulerConfig(ctx context.Context, id, field string, value any, updatedBy string, apply func() error) error {
	h.schedulerConfigMu.Lock()
	defer h.schedulerConfigMu.Unlock()
	current, err := h.scheduler.TaskByID(ctx, id)
	if err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	key := "scheduler." + id + "." + field
	var persistErr error
	databaseCommitted := false
	if h.store != nil && h.store.ClusterEnabled() {
		persistErr = h.store.SetConfigValue(key, fmt.Sprint(value), updatedBy)
		databaseCommitted = persistErr == nil
		if databaseCommitted {
			persistErr = h.regenerateClusterConfig(ctx)
		}
	} else {
		persistErr = config.SetConfigValues(h.configDir, map[string]any{key: value})
	}
	if persistErr != nil {
		if !databaseCommitted {
			var rollbackErr error
			switch field {
			case "enabled":
				rollbackErr = h.scheduler.SetTaskEnabled(ctx, id, current.Enabled)
			case "schedule":
				rollbackErr = h.scheduler.SetTaskSchedule(ctx, id, current.Schedule)
			}
			return errors.Join(persistErr, rollbackErr)
		}
		h.applySchedulerConfigSnapshot(id, field, value)
		return persistErr
	}
	h.applySchedulerConfigSnapshot(id, field, value)
	return nil
}

func (h *AdminHandler) applySchedulerConfigSnapshot(id, field string, value any) {
	if h.cfg != nil {
		if h.cfg.Server.Scheduler.Tasks == nil {
			h.cfg.Server.Scheduler.Tasks = make(config.SchedulerTasksConfig)
		}
		task := h.cfg.Server.Scheduler.Tasks[id]
		switch field {
		case "enabled":
			task.Enabled = value.(bool)
		case "schedule":
			task.Schedule = value.(string)
		}
		h.cfg.Server.Scheduler.Tasks[id] = task
	}
}

func (h *AdminHandler) regenerateClusterConfig(ctx context.Context) error {
	records, err := h.store.ListConfigRecords(ctx)
	if err != nil {
		return fmt.Errorf("read shared configuration: %w", err)
	}
	values := make(map[string]string, len(records))
	for _, record := range records {
		values[record.Key] = record.Value
	}
	return config.WriteClusterSharedConfig(h.configDir, values)
}

// ConfigSchedulerAction handles POST /server/{adminPath}/scheduler.
// It dispatches the enable/disable/run action for a single task, audit-logs it,
// then redirects (POST-redirect-GET) so a browser refresh does not re-submit.
func (h *AdminHandler) ConfigSchedulerAction(w http.ResponseWriter, r *http.Request) {
	dest := h.basePath() + "/scheduler"
	if h.scheduler == nil {
		http.Redirect(w, r, dest+"?err="+url.QueryEscape(i18n.Tr(r, "admin_config.scheduler_unavailable")), http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, dest+"?err="+url.QueryEscape(i18n.Tr(r, "admin_config.invalid_form")), http.StatusSeeOther)
		return
	}

	action := r.FormValue("action")
	taskID := chi.URLParam(r, "id")
	if action == "" {
		if strings.HasSuffix(r.URL.Path, "/enable") {
			action = "enable"
		} else if strings.HasSuffix(r.URL.Path, "/disable") {
			action = "disable"
		} else if strings.HasSuffix(r.URL.Path, "/run") {
			action = "run"
		}
	}
	if taskID == "" {
		taskID = r.FormValue("task")
	}
	admin := h.getAdminFromSession(r)
	updatedBy := "api"
	var actorID *int64
	if admin != nil {
		actorID = &admin.ID
		updatedBy = admin.Username
	}

	var err error
	var savedTok string
	switch action {
	case "enable":
		err = h.updateSchedulerConfig(r.Context(), taskID, "enabled", true, updatedBy, func() error {
			return h.scheduler.SetTaskEnabled(r.Context(), taskID, true)
		})
		savedTok = "enabled"
	case "disable":
		err = h.updateSchedulerConfig(r.Context(), taskID, "enabled", false, updatedBy, func() error {
			return h.scheduler.SetTaskEnabled(r.Context(), taskID, false)
		})
		savedTok = "disabled"
	case "schedule":
		schedule := r.FormValue("schedule")
		err = h.updateSchedulerConfig(r.Context(), taskID, "schedule", schedule, updatedBy, func() error {
			return h.scheduler.SetTaskSchedule(r.Context(), taskID, schedule)
		})
		savedTok = "schedule"
	case "run":
		err = h.scheduler.RunNow(taskID)
		savedTok = "queued"
	default:
		http.Redirect(w, r, dest+"?err="+url.QueryEscape(i18n.Tr(r, "admin_config.ui.unknown_scheduler_action")), http.StatusSeeOther)
		return
	}

	if err != nil {
		h.recordAudit(r, actorID, "scheduler_"+action+"_failed", "scheduler:"+taskID, err.Error())
		http.Redirect(w, r, dest+"?err="+url.QueryEscape(schedActionErr(r, err)), http.StatusSeeOther)
		return
	}

	h.recordAudit(r, actorID, "scheduler_"+action, "scheduler:"+taskID, "")
	http.Redirect(w, r, dest+"?saved="+savedTok, http.StatusSeeOther)
}

// schedActionErr maps engine sentinel errors to a user-facing message.
func schedActionErr(r *http.Request, err error) string {
	switch {
	case errors.Is(err, scheduler.ErrTaskNotFound):
		return i18n.Tr(r, "admin_config.task_not_found")
	case errors.Is(err, scheduler.ErrTaskRunning):
		return i18n.Tr(r, "admin_config.task_running")
	case errors.Is(err, scheduler.ErrTaskNotSkippable):
		return i18n.Tr(r, "admin_config.task_critical")
	default:
		return i18n.Tr(r, "admin_config.action_failed")
	}
}

// --------------------------------------------------------------------------
// Email
// --------------------------------------------------------------------------

// ConfigEmail handles GET /server/{adminPath}/email
func (h *AdminHandler) ConfigEmail(w http.ResponseWriter, r *http.Request) {
	flash := ""
	errMsg := ""
	switch {
	case r.URL.Query().Get("saved") == "1":
		flash = i18n.Tr(r, "admin_config.ui.email_saved")
	case r.URL.Query().Get("test") == "ok":
		flash = i18n.Tr(r, "admin_config.ui.test_email_sent")
	case r.URL.Query().Get("test") == "error":
		errMsg = i18n.Tr(r, "admin_config.email_test_failed")
	}
	e := h.cfg.Server.Notifications.Email
	s := h.cfg.Server.Notifications.Email.SMTP
	statusBanner := ""
	if h.emailService == nil || !h.emailService.SMTPConfigured() {
		statusBanner = fmt.Sprintf(`<p role="status" class="alert alert-warning">SMTP not configured. Email features are disabled. <a href="%s/email">Configure SMTP</a>.</p>`, h.basePath())
	}
	content := statusBanner + fmt.Sprintf(`
<h1 class="page-title">Email</h1>
<form method="POST" action="%s/email">
<div class="card">
  <h2>Sender</h2>
  <div class="form-group">
    <label>From Address</label>
    <input type="email" name="from_email" value="%s" placeholder="no-reply@example.com">
  </div>
  <div class="form-group">
    <label>From Name</label>
    <input type="text" name="from_name" value="%s" placeholder="Caslink">
  </div>
</div>
<div class="card">
  <h2>SMTP Configuration</h2>
  <div class="form-group">
    <label>SMTP Host</label>
    <input type="text" name="smtp_host" value="%s" placeholder="smtp.caslink.test">
  </div>
  <div class="form-group">
    <label>SMTP Port</label>
    <input type="number" name="smtp_port" value="%d" min="1" max="65535">
  </div>
  <div class="form-group">
    <label>Username</label>
    <input type="text" name="smtp_username" value="%s">
  </div>
  <div class="form-group">
    <label>Password</label>
    <input type="password" name="smtp_password" placeholder="(unchanged)">
    <div class="help-text">Leave blank to keep existing password.</div>
  </div>
  <div class="form-group">
    <label>TLS mode</label>
    <select name="smtp_tls">
      <option value="auto"%s>Auto</option>
      <option value="starttls"%s>Require STARTTLS</option>
      <option value="tls"%s>Implicit TLS</option>
      <option value="none"%s>Plain SMTP</option>
    </select>
  </div>
</div>
<div >
  <button type="submit" class="btn btn-primary">Save Email Settings</button>
  <a href="%s/email" class="btn btn-secondary">Cancel</a>
</div>
</form>
<form method="POST" action="%s/email/test" >
  <button type="submit" class="btn btn-secondary">Send Test Email</button>
  <div class="help-text">Sends a [TEST] email to your own admin address to verify SMTP actually works.</div>
</form>`,
		h.basePath(),
		template.HTMLEscapeString(e.From.Email),
		template.HTMLEscapeString(e.From.Name),
		template.HTMLEscapeString(s.Host),
		s.Port,
		template.HTMLEscapeString(s.Username),
		selectedIf(s.TLS == "" || s.TLS == "auto"),
		selectedIf(s.TLS == "starttls"),
		selectedIf(s.TLS == "tls"),
		selectedIf(s.TLS == "none"),
		h.basePath(),
		h.basePath(),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", template.HTML(localizeAdminHeadings(r, content)), flash, errMsg)
}

// ConfigEmailSave handles POST /server/{adminPath}/email
func (h *AdminHandler) ConfigEmailSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.invalid_form"))
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	port, portErr := strconv.Atoi(r.FormValue("smtp_port"))
	mode := r.FormValue("smtp_tls")
	if portErr != nil || port < 1 || port > 65535 || (mode != "auto" && mode != "starttls" && mode != "tls" && mode != "none") {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.smtp_invalid"))
		return
	}
	pairs := map[string]string{
		"notify.email.from.address":  r.FormValue("from_email"),
		"notify.email.from.name":     r.FormValue("from_name"),
		"notify.email.smtp.host":     strings.TrimSpace(r.FormValue("smtp_host")),
		"notify.email.smtp.port":     strconv.Itoa(port),
		"notify.email.smtp.user":     strings.TrimSpace(r.FormValue("smtp_username")),
		"notify.email.smtp.tls.mode": mode,
	}
	for k, v := range pairs {
		if err := h.store.SetConfigValue(k, v, username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"notify", "email", "from", "address"}, r.FormValue("from_email")); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"notify", "email", "from", "name"}, r.FormValue("from_name")); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	for _, setting := range []struct {
		key string
		val any
	}{{"host", strings.TrimSpace(r.FormValue("smtp_host"))}, {"port", port}, {"user", strings.TrimSpace(r.FormValue("smtp_username"))}, {"tls", map[string]any{"mode": mode}}} {
		if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"notify", "email", "smtp", setting.key}, setting.val); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	if password := r.FormValue("smtp_password"); password != "" {
		if err := config.SetSecretValue(h.configDir, "notify.email.smtp.password", password); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.email"), "/email", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
		h.cfg.Server.Notifications.Email.SMTP.Password = password
	}
	if h.cfg != nil {
		h.cfg.Server.Notifications.Email.From.Email = r.FormValue("from_email")
		h.cfg.Server.Notifications.Email.From.Name = r.FormValue("from_name")
		h.cfg.Server.Notifications.Email.SMTP.Host = strings.TrimSpace(r.FormValue("smtp_host"))
		h.cfg.Server.Notifications.Email.SMTP.Port = port
		h.cfg.Server.Notifications.Email.SMTP.Username = strings.TrimSpace(r.FormValue("smtp_username"))
		h.cfg.Server.Notifications.Email.SMTP.TLS = mode
	}
	if h.emailService != nil {
		h.emailService.RefreshSMTPStatus()
	}
	http.Redirect(w, r, h.basePath()+"/email?saved=1", http.StatusFound)
}

// ConfigEmailTest handles POST /server/{adminPath}/email/test — sends
// a "[TEST]" prefixed email to the requesting admin's own address using the
// currently saved SMTP configuration, per AI.md PART 18 ("Test email button
// validates SMTP actually works before enabling email features"). Both the
// attempt and its outcome are recorded to the audit log.
func (h *AdminHandler) ConfigEmailTest(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	apiRequest := h.isAdminAPIRequest(r)
	if admin == nil && apiRequest {
		record, ok := getBearerFromRequest(r)
		if ok && record != nil && strings.EqualFold(record.OwnerType, "admin") && h.store != nil {
			var account service.Admin
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT id,username,email FROM admins WHERE id=?`, record.OwnerID).Scan(&account.ID, &account.Username, &account.Email); err == nil {
				admin = &account
			}
		}
	}
	if admin == nil {
		if apiRequest {
			respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
			return
		}
		http.Redirect(w, r, h.basePath()+"/email?test=error&msg="+url.QueryEscape(i18n.Tr(r, "admin_config.ui.no_admin_email")), http.StatusFound)
		return
	}
	if admin.Email == "" {
		if apiRequest {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
			return
		}
		http.Redirect(w, r, h.basePath()+"/email?test=error&msg="+url.QueryEscape(i18n.Tr(r, "admin_config.ui.no_admin_email")), http.StatusFound)
		return
	}

	emailService := service.NewEmailService(h.cfg)
	err := emailService.SendTestEmail(admin.Email, h.version, requestTimestamp(r, time.Now()))

	userID := &admin.ID
	if err != nil {
		h.recordAudit(r, userID, "email.test", "config/email", "failed: "+err.Error())
		if apiRequest {
			respondError(w, http.StatusBadGateway, i18n.Tr(r, "admin_config.email_test_failed"))
			return
		}
		http.Redirect(w, r, h.basePath()+"/email?test=error&msg="+url.QueryEscape(i18n.Tr(r, "admin_config.email_test_failed")), http.StatusFound)
		return
	}

	h.recordAudit(r, userID, "email.test", "config/email", "test email sent to "+admin.Email)
	if apiRequest {
		respondJSON(w, http.StatusOK, map[string]bool{"sent": true})
		return
	}
	http.Redirect(w, r, h.basePath()+"/email?test=ok", http.StatusFound)
}

// --------------------------------------------------------------------------
// Logs
// --------------------------------------------------------------------------

// ConfigLogs handles GET /server/{adminPath}/logs
func (h *AdminHandler) ConfigLogs(w http.ResponseWriter, r *http.Request) {
	content := fmt.Sprintf(`
<h1 class="page-title">Logs</h1>
<div class="card">
  <h2>Log Configuration</h2>
  <div class="info-row"><span class="info-label">Log Level</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Log Format</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Log Dir</span><span class="info-value">%s</span></div>
</div>
<div class="card">
  <h2>Log Files</h2>
  <p >
    Log files are written to the configured log directory.
    Use <code>--log {log_dir}</code> CLI flag or configure <code>server.yml</code> to set the path.
    <a href="%s/logs/audit" >View Audit Log →</a>
  </p>
</div>`,
		template.HTMLEscapeString(h.cfg.Server.Mode),
		"json",
		"(configured via --log flag or server.yml)",
		h.basePath(),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.logs"), "/logs", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// ConfigLogsAudit handles GET /server/{adminPath}/logs/audit
func (h *AdminHandler) ConfigLogsAudit(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	if page < 1 {
		page = 1
	}

	var rowsHTML strings.Builder
	var total int
	if h.auditService == nil {
		rowsHTML.WriteString(`<tr><td colspan="7" >` + i18n.Tr(r, "admin_config.audit_unavailable") + `</td></tr>`)
	} else {
		entries, t, err := h.auditService.ListEvents(r.Context(), page, pageSize)
		total = t
		if err != nil {
			rowsHTML.WriteString(`<tr><td colspan="7">` + i18n.Tr(r, "admin_config.ui.failed_load_audit") + `</td></tr>`)
		} else if len(entries) == 0 {
			rowsHTML.WriteString(`<tr><td colspan="6" >` + i18n.Tr(r, "admin_config.no_audit_events") + `</td></tr>`)
		} else {
			for _, e := range entries {
				actor := "-"
				if e.UserID != nil {
					actor = fmt.Sprintf("%s #%d", e.UserType, *e.UserID)
				} else if e.UserType != "" {
					actor = e.UserType
				}
				_, _ = fmt.Fprintf(&rowsHTML,
					"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
					template.HTMLEscapeString(requestTimestamp(r, e.CreatedAt)),
					template.HTMLEscapeString(jsonutil.SanitizeText(e.Source, "")),
					template.HTMLEscapeString(jsonutil.SanitizeText(actor, "")),
					template.HTMLEscapeString(jsonutil.SanitizeText(e.Action, "")),
					template.HTMLEscapeString(jsonutil.SanitizeText(e.Resource, "")),
					template.HTMLEscapeString(jsonutil.SanitizeText(e.IPAddress, "")),
					template.HTMLEscapeString(jsonutil.SanitizeText(e.Details, "message")),
				)
			}
		}
	}

	totalPages := 1
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}

	pager := ""
	if totalPages > 1 {
		if page > 1 {
			pager += fmt.Sprintf(`<a class="action-link" href="?page=%d">&larr; Prev</a> `, page-1)
		}
		pager += `<span>` + i18n.Trf(r, "admin_config.ui.page_of", "current", strconv.Itoa(page), "total", strconv.Itoa(totalPages)) + `</span>`
		if page < totalPages {
			pager += fmt.Sprintf(` <a class="action-link" href="?page=%d">Next &rarr;</a>`, page+1)
		}
	}

	content := fmt.Sprintf(`
<h1 class="page-title">Audit Log</h1>
<div class="card">
  <h2>%s</h2>
  <p >
    All admin actions are recorded in the append-only audit log.
  </p>
  <table>
    <thead><tr><th>Time</th><th>Source</th><th>Actor</th><th>Action</th><th>Resource</th><th>IP</th><th>Details</th></tr></thead>
    <tbody>%s</tbody>
  </table>
  <div >%s</div>
	</div>`, i18n.Trf(r, "admin_config.ui.recent_audit_events", "total", strconv.Itoa(total)), rowsHTML.String(), pager)
	h.adminLayout(w, r, i18n.Tr(r, "admin.logs.audit"), "/logs/audit", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// --------------------------------------------------------------------------
// Backup
// --------------------------------------------------------------------------

// ConfigBackup handles GET /server/{adminPath}/backup
func (h *AdminHandler) ConfigBackup(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("done") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.backup_initiated")
	} else if r.URL.Query().Get("password_saved") == "1" {
		flash = "Backup encryption password saved."
	}
	backupRows := strings.Builder{}
	if dir, err := h.backupDirectory(); err == nil {
		if archives, readErr := backup.ArchivePaths(dir, h.cfg.Paths.Data); readErr == nil {
			for _, path := range archives {
				info, infoErr := os.Stat(path)
				if infoErr != nil {
					continue
				}
				name := template.HTMLEscapeString(filepath.Base(path))
				backupRows.WriteString(`<option value="` + name + `">` + name + ` (` + template.HTMLEscapeString(commonformat.Size(i18n.LangFromContext(r.Context()), uint64(info.Size()))) + `)</option>`)
			}
		}
	}
	if backupRows.Len() == 0 {
		backupRows.WriteString(`<option value="" disabled selected>No backups available</option>`)
	}
	encryptionStatus := "Backups are not encrypted by default. Set a password to encrypt new backups."
	if h.cfg.Server.Backup.Encryption.Enabled {
		encryptionStatus = "Backup encryption is enabled. The saved password is hidden and is never displayed."
	}
	csrf := template.HTMLEscapeString(csrfToken(r))
	content := fmt.Sprintf(`
<h1 class="page-title">Backup &amp; Restore</h1>
<div class="card">
  <h2>Backup encryption</h2>
  <p>%s</p>
  <form method="POST" action="%s/backup">
    <input type="hidden" name="action" value="set_password">
    <input type="hidden" name="csrf_token" value="%s">
    <label for="backup-password">Set or change password</label>
    <input id="backup-password" name="password" type="password" autocomplete="new-password" required>
    <label for="backup-password-confirm">Confirm password</label>
    <input id="backup-password-confirm" name="password_confirm" type="password" autocomplete="new-password" required>
    <button type="submit" class="btn btn-secondary">Save Encryption Password</button>
  </form>
</div>
<div class="card">
  <h2>Manual Backup</h2>
  <p >
    Creates a timestamped backup of all databases to the backup directory.
    Scheduled backups run automatically via the <a href="%s/scheduler" >Scheduler</a>.
  </p>
  <form method="POST" action="%s/backup">
    <input type="hidden" name="action" value="backup">
    <input type="hidden" name="csrf_token" value="%s">
    <button type="submit" class="btn btn-primary">Create Backup Now</button>
  </form>
</div>
<div class="card">
  <h2>Restore</h2>
  <p class="warn">Restoring overwrites current configuration and data. Verify the backup and confirm this destructive operation.</p>
  <form method="POST" action="%s/backup/restore">
    <input type="hidden" name="csrf_token" value="%s">
    <label for="backup-file">Backup file</label>
    <select id="backup-file" name="backup_file" required>%s</select>
    <label for="restore-password">Backup password (required for encrypted archives)</label>
    <input id="restore-password" name="password" type="password" autocomplete="current-password">
    <label for="scheduled-backup-password">New scheduled-backup password (required for encrypted archives)</label>
    <input id="scheduled-backup-password" name="scheduled_backup_password" type="password" autocomplete="new-password">
    <label for="restore-confirm">Type RESTORE to confirm</label>
    <input id="restore-confirm" name="confirm" autocomplete="off" required>
    <button type="submit" class="btn btn-danger">Restore Backup</button>
  </form>
  <p>Restore verification runs before the server enters maintenance mode. The server returns to service after the restore and restart.</p>
</div>`,
		encryptionStatus, h.basePath(), csrf, h.basePath(), h.basePath(), csrf, h.basePath(), csrf, backupRows.String(),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigBackupAction handles POST /server/{adminPath}/backup
func (h *AdminHandler) ConfigBackupAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	if r.FormValue("action") == "set_password" {
		password := r.FormValue("password")
		if password == "" || password != r.FormValue("password_confirm") {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Backup passwords must match and cannot be empty.")
			return
		}
		key, err := h.authKey()
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "At-rest encryption is unavailable; the backup password was not saved.")
			return
		}
		encrypted, err := config.EncryptSecretValue(key, password)
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Could not encrypt the backup password.")
			return
		}
		if err := config.SetSecretValue(h.configDir, "backup.encryption.password", encrypted); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Could not save the backup encryption password.")
			return
		}
		h.cfg.Server.Backup.Encryption.Enabled = true
		h.cfg.Backup = h.cfg.Server.Backup
		h.recordAudit(r, adminActorID(r), "admin.backup.password_changed", "backup encryption", "backup password updated")
		http.Redirect(w, r, h.basePath()+"/backup?password_saved=1", http.StatusSeeOther)
		return
	}
	if r.FormValue("action") != "backup" {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	password := r.FormValue("password")
	if password == "" && h.cfg.Server.Backup.Encryption.Enabled {
		storedPassword, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
		if err != nil || !found || storedPassword == "" {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Backup encryption is enabled but its password is unavailable.")
			return
		}
		key, err := h.authKey()
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "At-rest encryption is unavailable; the backup was not created.")
			return
		}
		password, err = config.DecryptSecretValue(key, storedPassword)
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "The saved backup password cannot be decrypted.")
			return
		}
	}
	backupDir, err := h.backupDirectory()
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Backup directory is unavailable.")
		return
	}
	backupName := "caslink_backup_" + time.Now().UTC().Format("2006-01-02_150405") + ".tar.gz"
	backupPath := filepath.Join(backupDir, backupName)
	if password != "" {
		backupPath += ".enc"
	}
	secrets, err := h.backupAppSecrets()
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Application secrets could not be read; backup was not created.")
		return
	}
	backupPath, err = backup.RunBackupWithTarget(h.configDir, h.cfg.Paths.Data, backupDir, backupPath, backup.Options{TempDir: h.cfg.Paths.TemporaryDirectory(), Password: password, ComplianceRequired: h.cfg.Server.Compliance.IsEnabled(), CreatedBy: username, AppVersion: h.version, DiskThreshold: h.cfg.Server.Maintenance.Cleanup.DiskThreshold, RecordDefaultPrimary: h.cfg.Paths.BackupSource == "default", AppSecrets: secrets})
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Backup creation failed.")
		return
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "Created backup could not be located.")
		return
	}
	details := fmt.Sprintf("filename=%s;size=%d;encrypted=%t;verification=passed;created_by=%s", filepath.Base(backupPath), info.Size(), password != "", username)
	h.recordAudit(r, adminActorID(r), "backup.created", "backup:"+filepath.Base(backupPath), details)
	http.Redirect(w, r, h.basePath()+"/backup?done=1", http.StatusFound)
}

// ConfigBackupRestore handles the CSRF-protected server-rendered restore form.
func (h *AdminHandler) ConfigBackupRestore(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin_config.invalid_request"))
		return
	}
	if r.FormValue("confirm") != "RESTORE" {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.type_restore"))
		return
	}
	callback, ok := r.Context().Value(backupRestoreCallbackKey{}).(BackupRestoreCallback)
	if !ok || callback == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.restore_unavailable"))
		return
	}
	backupFile := r.FormValue("backup_file")
	scheduledPassword := r.FormValue("scheduled_backup_password")
	if strings.HasSuffix(backupFile, ".enc") && scheduledPassword == "" {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.encrypted_restore_password_required"))
		return
	}
	if !strings.HasSuffix(backupFile, ".enc") {
		scheduledPassword = ""
	}
	if err := callback(r.Context(), backupFile, r.FormValue("password"), scheduledPassword); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.restore_failed"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	title := i18n.Tr(r, "admin.backup.restore_started_title")
	content := template.HTML(`<section class="section-card"><h2>` + template.HTMLEscapeString(title) + `</h2><p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.backup.restore_started_message")) + `</p></section>`)
	h.adminLayout(w, r, title, "/backup", content, "", "")
}

func (h *AdminHandler) backupAppSecrets() (map[string]backup.AppSecret, error) {
	rows, err := h.store.ExportAppSecrets(context.Background())
	if err != nil {
		return nil, fmt.Errorf("read application secrets for backup: %w", err)
	}
	secrets := make(map[string]backup.AppSecret, len(rows))
	for _, row := range rows {
		secrets[row.Name] = backup.AppSecret{Value: row.Value, Version: row.Version, UpdatedAt: row.UpdatedAt}
	}
	return secrets, nil
}

// --------------------------------------------------------------------------
// Maintenance
// --------------------------------------------------------------------------

// ConfigMaintenance handles GET /server/{adminPath}/maintenance
func (h *AdminHandler) ConfigMaintenance(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.maintenance_saved")
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Maintenance</h1>
<form method="POST" action="%s/maintenance">
<div class="card">
  <h2>Maintenance Mode</h2>
  <p >
    When enabled, all public routes return HTTP 503 with a maintenance page.
    Admin panel remains accessible.
  </p>
  <div class="form-group">
    <label>Maintenance Mode</label>
    <select name="enabled">
      <option value="false">Disabled (normal operation)</option>
      <option value="true">Enabled (maintenance mode)</option>
    </select>
  </div>
  <div class="form-group">
    <label>Maintenance Message</label>
    <textarea name="message" placeholder="We're performing maintenance. We'll be back shortly."></textarea>
  </div>
  <div class="form-group">
    <label>Estimated End Time (optional)</label>
    <input type="text" name="end_time" placeholder="e.g. 2026-06-05 14:00 UTC">
  </div>
</div>
<div >
  <button type="submit" class="btn btn-primary">Save</button>
  <a href="%s/maintenance" class="btn btn-secondary">Cancel</a>
</div>
</form>`, h.basePath(), h.basePath())
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.maintenance"), "/maintenance", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigMaintenanceSave handles POST /server/{adminPath}/maintenance
func (h *AdminHandler) ConfigMaintenanceSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.maintenance"), "/maintenance", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	pairs := map[string]string{
		"maintenance.enabled":  r.FormValue("enabled"),
		"maintenance.message":  r.FormValue("message"),
		"maintenance.end_time": r.FormValue("end_time"),
	}
	for k, v := range pairs {
		if err := h.store.SetConfigValue(k, v, username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.maintenance"), "/maintenance", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	http.Redirect(w, r, h.basePath()+"/maintenance?saved=1", http.StatusFound)
}

// --------------------------------------------------------------------------
// Updates
// --------------------------------------------------------------------------

// ConfigUpdates handles GET /server/{adminPath}/updates
func (h *AdminHandler) ConfigUpdates(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	flash := ""
	switch result := r.URL.Query().Get("result"); {
	case result == "settings_saved":
		flash = i18n.T(lang, "admin.update_page.settings_saved")
	case result == "applied":
		flash = i18n.T(lang, "admin.update_page.applying")
	case result == "dismissed":
		flash = i18n.T(lang, "admin.update_page.dismissed")
	case result == "no_update":
		flash = i18n.T(lang, "admin.update_page.no_update")
	case strings.HasPrefix(result, "update_available:"):
		flash = i18n.Tf(lang, "admin.update_page.update_available", "version", strings.TrimPrefix(result, "update_available:"))
	case strings.HasPrefix(result, "check_failed:"):
		flash = i18n.T(lang, "admin_config.ui.request_failed")
	}
	availableVersion := strings.TrimPrefix(r.URL.Query().Get("result"), "update_available:")
	if !strings.HasPrefix(r.URL.Query().Get("result"), "update_available:") {
		availableVersion = ""
	}
	update := config.UpdateConfig{Branch: "stable"}
	if h.cfg != nil {
		update = h.cfg.Server.Update
	}
	branch, ok := updater.CanonicalBranch(update.Branch)
	if !ok {
		branch = "stable"
	}
	h.renderAdminUpdates(w, r, adminUpdatesPageData{Branch: branch, AutoInstall: update.AutoInstall, DeferDays: update.DeferDays, CLIMinVersion: update.CLIMinVersion, AgentMinVersion: update.AgentMinVersion, AvailableVersion: availableVersion}, flash, "")
}

func (h *AdminHandler) renderAdminUpdates(w http.ResponseWriter, r *http.Request, values adminUpdatesPageData, flash, errMsg string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "admin_config.renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	if values.Branch == "" {
		update := config.UpdateConfig{Branch: "stable"}
		if h.cfg != nil {
			update = h.cfg.Server.Update
		}
		branch, ok := updater.CanonicalBranch(update.Branch)
		if !ok {
			branch = "stable"
		}
		values.Branch = branch
		values.AutoInstall = update.AutoInstall
		values.DeferDays = update.DeferDays
		values.CLIMinVersion = update.CLIMinVersion
		values.AgentMinVersion = update.AgentMinVersion
	}
	title := i18n.T(i18n.LangFromContext(r.Context()), "admin.update_page.title")
	values.adminPageData = h.adminTemplateData(r, admin, title, "/updates")
	values.Flash = flash
	values.Error = errMsg
	h.renderer.Render(w, "template/admin/updates.tmpl", values)
}

func (h *AdminHandler) renderAdminUpdatesError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if h.getAdminFromSession(r) == nil {
		h.renderAdminUpdates(w, r, adminUpdatesPageData{}, "", message)
		return
	}
	w.WriteHeader(status)
	h.renderAdminUpdates(w, r, adminUpdatesPageData{}, "", message)
}

// ConfigUpdatesAction handles POST /server/{adminPath}/updates
func (h *AdminHandler) ConfigUpdatesAction(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	t := func(key string) string { return i18n.T(lang, "admin.update_page."+key) }
	if err := r.ParseForm(); err != nil {
		h.renderAdminUpdatesError(w, r, http.StatusBadRequest, t("invalid_request"))
		return
	}
	action := r.FormValue("action")
	var actorID *int64
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = &admin.ID
	}
	switch action {
	case "channel":
		ch, ok := updater.CanonicalBranch(r.FormValue("update.branch"))
		if !ok {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("choose_channel"))
			return
		}
		deferDays, validDefer := parseUpdateDeferValue(r.FormValue("update.defer"))
		if !validDefer {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("defer_range"))
			return
		}
		if h.cfg == nil {
			h.renderAdminUpdatesError(w, r, http.StatusServiceUnavailable, t("config_unavailable"))
			return
		}
		minCLIVersion := strings.TrimSpace(r.FormValue("update.min_version.cli"))
		minAgentVersion := strings.TrimSpace(r.FormValue("update.min_version.agent"))
		if !validUpdateMinimumVersionForBranch(minCLIVersion, ch) || !validUpdateMinimumVersionForBranch(minAgentVersion, ch) {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("invalid_request"))
			return
		}
		autoInstallValues := r.PostForm["update.auto_install"]
		if len(autoInstallValues) == 0 || len(autoInstallValues) > 2 {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("invalid_request"))
			return
		}
		autoInstall, err := config.ParseBool(autoInstallValues[len(autoInstallValues)-1], false)
		if err != nil {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("invalid_request"))
			return
		}
		if len(autoInstallValues) == 2 {
			first, firstErr := config.ParseBool(autoInstallValues[0], false)
			if firstErr != nil || first {
				h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("invalid_request"))
				return
			}
		}
		values := map[string]any{
			"update.branch":            ch,
			"update.auto_install":      autoInstall,
			"update.defer":             deferDays,
			"update.min_version.cli":   minCLIVersion,
			"update.min_version.agent": minAgentVersion,
		}
		if err := config.SetConfigValues(h.configDir, values); err != nil {
			h.renderAdminUpdatesError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin_config.ui.request_failed"))
			return
		}
		h.cfg.Server.Update = config.UpdateConfig{
			Branch: ch, AutoInstall: autoInstall, DeferDays: deferDays,
			CLIMinVersion: minCLIVersion, AgentMinVersion: minAgentVersion,
			MinVersion: config.UpdateMinVersionConfig{CLI: minCLIVersion, Agent: minAgentVersion},
		}
		if h.scheduler != nil {
			h.scheduler.SetUpdateSettings(ch, h.cfg.Server.Update.AutoInstall, deferDays)
		}
		h.recordAudit(r, actorID, "update_settings_changed", "update", "Update policy changed")
		http.Redirect(w, r, h.basePath()+"/updates?result=settings_saved", http.StatusSeeOther)
		return
	case "check":
		branch := "stable"
		buildEpoch := "0"
		if h.cfg != nil {
			branch = h.cfg.Server.Update.Branch
			buildEpoch = h.cfg.BuildEpoch
		}
		release, err := updater.CheckForUpdateWithBuildEpoch(r.Context(), h.version, buildEpoch, branch)
		result := "no_update"
		if err != nil {
			result = "check_failed:" + err.Error()
		} else if err := persistServerUpdateCheck(r.Context(), h.store, branch, h.version, release); err != nil {
			result = "check_failed:update status could not be saved"
		} else if release != nil {
			result = "update_available:" + release.TagName
		}
		http.Redirect(w, r, h.basePath()+"/updates?result="+url.QueryEscape(result), http.StatusSeeOther)
		return
	case "apply":
		if r.FormValue("confirm") != "UPDATE" {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("confirm_apply"))
			return
		}
		recorder := httptest.NewRecorder()
		h.APIAdminUpdatesApply(recorder, r)
		if recorder.Code == http.StatusAccepted {
			http.Redirect(w, r, h.basePath()+"/updates?result=applied", http.StatusSeeOther)
			return
		}
		status := recorder.Code
		if status < http.StatusBadRequest {
			status = http.StatusInternalServerError
		}
		h.renderAdminUpdatesError(w, r, status, t("apply_failed"))
		return
	case "dismiss":
		admin := h.getAdminFromSession(r)
		version := strings.TrimSpace(r.FormValue("version"))
		if admin == nil || !validUpdateMinimumVersion(version) || version == "" {
			h.renderAdminUpdatesError(w, r, http.StatusUnprocessableEntity, t("invalid_version"))
			return
		}
		if err := saveDismissedUpdateVersion(r.Context(), h.store, admin.ID, version); err != nil {
			h.renderAdminUpdatesError(w, r, http.StatusInternalServerError, t("dismiss_failed"))
			return
		}
		h.recordAudit(r, &admin.ID, "update.dismissed", "update", "version="+version)
		http.Redirect(w, r, h.basePath()+"/updates?result=dismissed", http.StatusSeeOther)
		return
	}
	h.renderAdminUpdatesError(w, r, http.StatusBadRequest, t("unknown_action"))
}

// --------------------------------------------------------------------------
// Server Info
// --------------------------------------------------------------------------

// ConfigInfo handles GET /server/{adminPath}/info
func (h *AdminHandler) ConfigInfo(w http.ResponseWriter, r *http.Request) {
	content := fmt.Sprintf(`
<h1 class="page-title">Server Information</h1>
<div class="card">
  <h2>Application</h2>
  <div class="info-row"><span class="info-label">Version</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Mode</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Address</span><span class="info-value">%s:%d</span></div>
  <div class="info-row"><span class="info-label">FQDN</span><span class="info-value"><code translate="no">%s</code></span></div>
</div>
<div class="card">
  <h2>Runtime</h2>
  <div class="info-row"><span class="info-label">Go Version</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">OS/Arch</span><span class="info-value">%s/%s</span></div>
  <div class="info-row"><span class="info-label">CPUs</span><span class="info-value">%d</span></div>
</div>
<div class="card">
  <h2>Database</h2>
  <div class="info-row"><span class="info-label">Driver</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Server DB</span><span class="info-value"><code translate="no">server.db</code></span></div>
  <div class="info-row"><span class="info-label">Users DB</span><span class="info-value"><code translate="no">users.db</code></span></div>
</div>`,
		template.HTMLEscapeString(h.version),
		template.HTMLEscapeString(h.mode),
		template.HTMLEscapeString(h.cfg.Server.Address),
		h.cfg.Server.Port,
		template.HTMLEscapeString(h.cfg.Server.FQDN),
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
		runtime.NumCPU(),
		template.HTMLEscapeString(h.cfg.Server.Database.Driver),
	)
	if errorKey := r.URL.Query().Get("restart_error"); errorKey != "" {
		messageKey := "admin_config.server_restart_invalid"
		if errorKey == "unavailable" || errorKey == "no_supervisor" {
			messageKey = "admin_config.server_restart_unavailable"
		}
		content += `<p role="alert">` + template.HTMLEscapeString(i18n.Tr(r, messageKey)) + `</p>`
	}
	content += fmt.Sprintf(`<section class="section-card"><h2>%s</h2><p>%s</p><form method="post" action="%s/restart"><input type="hidden" name="csrf_token" value="%s"><label for="restart-confirm">%s</label><input id="restart-confirm" name="confirm" autocomplete="off" required><button class="btn btn-primary" type="submit">%s</button></form></section>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.server_restart_title")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.server_restart_description")),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.server_restart_confirm")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.server_restart_title")),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.info"), "/info", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// ConfigMetrics handles GET /server/{adminPath}/metrics.
func (h *AdminHandler) ConfigMetrics(w http.ResponseWriter, r *http.Request) {
	m := h.cfg.Server.Metrics
	_, hasPushToken, pushErr := config.GetSecretValue(h.configDir, "metrics.loki.token.push")
	_, hasLokiUsername, userErr := config.GetSecretValue(h.configDir, "metrics.loki.username")
	_, hasLokiPassword, passwordErr := config.GetSecretValue(h.configDir, "metrics.loki.password")
	if pushErr != nil || userErr != nil || passwordErr != nil {
		http.Error(w, "Metrics credentials are unavailable", http.StatusServiceUnavailable)
		return
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.settings_saved")
	}
	errorMessage := ""
	if r.URL.Query().Get("error") == "1" {
		errorMessage = i18n.Tr(r, "admin_config.ui.request_failed")
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Metrics</h1>
<form method="POST" action="%s/metrics">
<div class="card">
  <h2>Prometheus Endpoint</h2>
  <p >
    Prometheus-format metrics for scraping. This endpoint is internal only — restrict it with a
    firewall, NetworkPolicy, or reverse-proxy allowlist. Metric names use the <code>caslink_</code> prefix.
  </p>
  <label><input type="checkbox" name="enabled" value="1"%s> Enable metrics</label>
  <p>Canonical endpoint: <code>/server/metrics</code>. Prometheus scrape alias: <code>/metrics</code>.</p>
  <label><input type="checkbox" name="root_enabled" value="1"%s> Enable root aliases</label>
</div>
<div class="card">
  <h2>Remote Loki delivery</h2>
  <label><input type="checkbox" name="loki_enabled" value="1"%s> Enable Loki forwarding</label>
  <label>Push URL <input type="url" name="loki_url" value="%s" maxlength="2048" placeholder="https://logs.example/loki/api/v1/push"></label>
  <label>Tenant ID <input type="text" name="loki_tenant" value="%s" maxlength="2048"></label>
  <label>Environment label <input type="text" name="loki_environment" value="%s" maxlength="128"></label>
  <label><input type="checkbox" name="loki_debug" value="1"%s> Forward debug logs</label>
  <p>Use a full push URL ending in <code>/loki/api/v1/push</code>. HTTP is allowed only for loopback or private-network destinations. Set either a bearer token or a complete Basic-authentication pair.</p>
  <label>Push bearer token <input type="password" name="loki_push_token" value="%s" autocomplete="new-password"></label>
  <label>Basic-auth username <input type="password" name="loki_username" value="%s" autocomplete="new-password"></label>
  <label>Basic-auth password <input type="password" name="loki_password" value="%s" autocomplete="new-password"></label>
</div>
<div class="card">
  <h2>Included Metric Groups</h2>
  <label><input type="checkbox" name="include_system" value="1"%s> Include system metrics</label>
  <label><input type="checkbox" name="include_runtime" value="1"%s> Include Go runtime metrics</label>
  <p>HTTP, database, and authentication metrics are always included.</p>
</div>
<div class="card">
  <h2>Service Authentication</h2>
  <p>Each service has an independent bearer token. Current values are masked. Leave a field as <code>xxxxx</code> to keep it; clear it to rotate the token, or enter an <code>mtr_</code> token with 32 base62 characters.</p>
  <label>Prometheus token <input type="password" name="prometheus_token" value="xxxxx" autocomplete="new-password"></label>
  <label>Grafana token <input type="password" name="grafana_token" value="xxxxx" autocomplete="new-password"></label>
  <label>Loki token <input type="password" name="loki_token" value="xxxxx" autocomplete="new-password"></label>
  <label><input type="checkbox" name="allow_unauthenticated" value="1"%s> Allow unauthenticated access on a firewalled internal network</label>
  <p>Unauthenticated access is disabled by default. Never enable it on a publicly reachable server.</p>
</div>
<button type="submit">Save Metrics Settings</button>
</form>`,
		h.basePath(),
		checkedIf(m.Enabled), checkedIf(m.Root.Enabled), checkedIf(m.Loki.Enabled),
		template.HTMLEscapeString(m.Loki.URL), template.HTMLEscapeString(m.Loki.Tenant), template.HTMLEscapeString(m.Loki.Environment), checkedIf(m.Loki.Debug),
		maskedSecretValue(hasPushToken), maskedSecretValue(hasLokiUsername), maskedSecretValue(hasLokiPassword),
		checkedIf(m.IncludeSystem), checkedIf(m.IncludeRuntime), checkedIf(m.Auth.AllowUnauthenticated),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.metrics"), "/metrics", template.HTML(localizeAdminHeadings(r, content)), flash, errorMessage)
}

// ConfigMetricsSave persists service settings and rotates any token field left
// blank. The service dispatcher reads tokens from the in-memory config so a
// token change is applied as soon as the form is saved.
func (h *AdminHandler) ConfigMetricsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
		return
	}
	if !validMetricsTokenInput(r.FormValue("prometheus_token")) || !validMetricsTokenInput(r.FormValue("grafana_token")) || !validMetricsTokenInput(r.FormValue("loki_token")) {
		http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
		return
	}
	loki := h.cfg.Server.Metrics.Loki
	loki.Enabled = formChecked(r.FormValue("loki_enabled"))
	loki.Debug = formChecked(r.FormValue("loki_debug"))
	loki.URL = strings.TrimSpace(r.FormValue("loki_url"))
	loki.Tenant = strings.TrimSpace(r.FormValue("loki_tenant"))
	loki.Environment = strings.TrimSpace(r.FormValue("loki_environment"))
	if len(loki.URL) > 2048 || len(loki.Tenant) > 2048 || len(loki.Environment) > 128 || strings.ContainsAny(loki.URL+loki.Tenant+loki.Environment, "\x00\r\n") || (loki.Enabled || loki.URL != "") && appmetrics.ValidateLokiPushURL(loki.URL) != nil {
		http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
		return
	}
	lokiSecrets := map[string]string{}
	for field, key := range map[string]string{"loki_push_token": "metrics.loki.token.push", "loki_username": "metrics.loki.username", "loki_password": "metrics.loki.password"} {
		value := r.FormValue(field)
		if value == "xxxxx" {
			continue
		}
		if len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
		lokiSecrets[key] = value
	}
	if err := validateLokiAdminCredentials(h.configDir, lokiSecrets); err != nil {
		http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
		return
	}
	values := map[string]bool{
		"enabled":                    formChecked(r.FormValue("enabled")),
		"root.enabled":               formChecked(r.FormValue("root_enabled")),
		"include_system":             formChecked(r.FormValue("include_system")),
		"include_runtime":            formChecked(r.FormValue("include_runtime")),
		"auth.allow_unauthenticated": formChecked(r.FormValue("allow_unauthenticated")),
		"loki.enabled":               loki.Enabled,
		"loki.debug":                 loki.Debug,
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	for key, value := range map[string]string{"url": loki.URL, "tenant": loki.Tenant, "environment": loki.Environment} {
		if err := config.SetDropInValue(h.configDir, "metrics.yml", []string{"metrics", "loki", key}, value); err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
		if err := h.store.SetConfigValue("metrics.loki."+key, value, username); err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
	}
	for key, value := range lokiSecrets {
		var err error
		if value == "" {
			err = config.RemoveSecretValue(h.configDir, key)
		} else {
			err = config.SetSecretValue(h.configDir, key, value)
		}
		if err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
	}
	for key, value := range values {
		parts := append([]string{"metrics"}, strings.Split(key, ".")...)
		if err := config.SetDropInValue(h.configDir, "metrics.yml", parts, value); err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
		if err := h.store.SetConfigValue("metrics."+key, strconv.FormatBool(value), username); err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
	}
	tokens := h.cfg.Server.Metrics.Auth.Tokens
	updated := map[string]*string{"prometheus": &tokens.Prometheus, "grafana": &tokens.Grafana, "loki": &tokens.Loki}
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		input := r.FormValue(service + "_token")
		if input == "xxxxx" {
			continue
		}
		if input == "" {
			generated, err := config.GenerateMetricsServiceToken()
			if err != nil {
				http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
				return
			}
			input = generated
		}
		secretKey := "metrics." + service + ".token"
		if service == "loki" {
			secretKey = "metrics.loki.token.pull"
		}
		if err := config.SetSecretValue(h.configDir, secretKey, input); err != nil {
			http.Redirect(w, r, h.basePath()+"/metrics?error=1", http.StatusSeeOther)
			return
		}
		*updated[service] = input
	}
	m := &h.cfg.Server.Metrics
	m.Enabled = values["enabled"]
	m.Root.Enabled = values["root.enabled"]
	m.IncludeSystem = values["include_system"]
	m.IncludeRuntime = values["include_runtime"]
	m.Auth.AllowUnauthenticated = values["auth.allow_unauthenticated"]
	m.Auth.Tokens = tokens
	m.Loki = loki
	h.recordAudit(r, adminActorID(r), "config.updated", "metrics", "metrics settings updated")
	h.scheduleServerRestart()
	http.Redirect(w, r, h.basePath()+"/metrics?saved=1", http.StatusSeeOther)
}

func maskedSecretValue(present bool) string {
	if present {
		return "xxxxx"
	}
	return ""
}

func formChecked(value string) bool {
	return value == "1" || value == "on" || value == "true"
}

func validMetricsTokenInput(value string) bool {
	if value == "" || value == "xxxxx" {
		return true
	}
	if len(value) != len("mtr_")+32 || !strings.HasPrefix(value, "mtr_") {
		return false
	}
	for _, char := range value[len("mtr_"):] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", char) {
			return false
		}
	}
	return true
}

// --------------------------------------------------------------------------
// Security — Auth
// --------------------------------------------------------------------------

// ConfigSecurityAuth handles GET /server/{adminPath}/security/auth
func (h *AdminHandler) ConfigSecurityAuth(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.auth_saved")
	}
	p := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	s := h.cfg.Server.Session
	if value, ok, err := h.store.GetConfigValue("session.timeout"); err == nil && ok && value != "" {
		s.Timeout = value
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Authentication</h1>
<form method="POST" action="%s/security/auth">
<div class="card">
  <h2>Password Policy</h2>
  <div class="form-group">
    <label>Minimum Length</label>
    <input type="number" name="pwd_min_length" value="%d" min="8" max="128">
  </div>
  <div class="form-group">
    <label><input type="checkbox" name="pwd_require_upper"%s> Require uppercase letter</label>
  </div>
  <div class="form-group">
    <label><input type="checkbox" name="pwd_require_lower"%s> Require lowercase letter</label>
  </div>
  <div class="form-group">
    <label><input type="checkbox" name="pwd_require_number"%s> Require number</label>
  </div>
  <div class="form-group">
    <label><input type="checkbox" name="pwd_require_special"%s> Require special character</label>
  </div>
  <div class="form-group">
    <label>Password expiry in days (0 = never)</label>
    <input type="number" name="pwd_max_age_days" value="%d" min="0" max="3650">
  </div>
  <div class="form-group">
    <label>Password history count (0 = disabled)</label>
    <input type="number" name="pwd_history_count" value="%d" min="0" max="100">
  </div>
</div>
<div class="card">
  <h2>Session</h2>
  <div class="form-group">
    <label>Session Timeout</label>
    <input type="text" name="session_timeout" value="%s" placeholder="24h">
    <div class="help-text">Duration string, e.g. 30m, 12h, 7d.</div>
  </div>
</div>
<div class="card">
  <h2>Multi-Factor Authentication</h2>
  <div class="form-group">
    <label>TOTP Issuer Name</label>
    <input type="text" name="totp_issuer" value="%s" placeholder="Caslink">
  </div>
  <div class="form-group">
    <label>WebAuthn Display Name</label>
    <input type="text" name="webauthn_display" value="%s" placeholder="Caslink URL Shortener">
  </div>
</div>
<div >
  <button type="submit" class="btn btn-primary">Save Auth Settings</button>
  <a href="%s/security/auth" class="btn btn-secondary">Cancel</a>
</div>
</form>`,
		h.basePath(),
		p.MinLength,
		checkedIf(p.RequireUppercase),
		checkedIf(p.RequireLowercase),
		checkedIf(p.RequireNumber),
		checkedIf(p.RequireSpecial),
		p.MaxAgeDays,
		p.HistoryCount,
		template.HTMLEscapeString(s.Timeout),
		template.HTMLEscapeString(h.cfg.Server.Features.TOTPIssuer),
		template.HTMLEscapeString(h.cfg.Server.Features.WebAuthnDisplay),
		h.basePath(),
	)
	lockout := h.cfg.Server.Security.AccountLockout
	if lockout.SoftLockAttempts == 0 {
		lockout = config.AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"}
	}
	for key, target := range map[string]*string{"security.account_lockout.soft_lock_window": &lockout.SoftLockWindow, "security.account_lockout.soft_lock_duration": &lockout.SoftLockDuration, "security.account_lockout.hard_lock_window": &lockout.HardLockWindow, "security.account_lockout.hard_lock_duration": &lockout.HardLockDuration, "security.account_lockout.permanent_lock_window": &lockout.PermanentLockWindow} {
		if value, ok, _ := h.store.GetConfigValue(key); ok {
			*target = value
		}
	}
	for key, target := range map[string]*int{"security.account_lockout.soft_lock_attempts": &lockout.SoftLockAttempts, "security.account_lockout.hard_lock_attempts": &lockout.HardLockAttempts, "security.account_lockout.permanent_lock_attempts": &lockout.PermanentLockAttempts} {
		if value, ok, _ := h.store.GetConfigValue(key); ok {
			if n, e := strconv.Atoi(value); e == nil && n > 0 {
				*target = n
			}
		}
	}
	lockoutSection := fmt.Sprintf(`<div class="card"><h2>Account Lockout</h2>
<label>Soft lock attempts <input type="number" min="1" name="soft_lock_attempts" value="%d"></label>
<label>Soft lock window <input name="soft_lock_window" value="%s"></label>
<label>Soft lock duration <input name="soft_lock_duration" value="%s"></label>
<label>Hard lock attempts <input type="number" min="1" name="hard_lock_attempts" value="%d"></label>
<label>Hard lock window <input name="hard_lock_window" value="%s"></label>
<label>Hard lock duration <input name="hard_lock_duration" value="%s"></label>
<label>Permanent lock attempts <input type="number" min="1" name="permanent_lock_attempts" value="%d"></label>
<label>Permanent lock window <input name="permanent_lock_window" value="%s"></label></div>`, lockout.SoftLockAttempts, template.HTMLEscapeString(lockout.SoftLockWindow), template.HTMLEscapeString(lockout.SoftLockDuration), lockout.HardLockAttempts, template.HTMLEscapeString(lockout.HardLockWindow), template.HTMLEscapeString(lockout.HardLockDuration), lockout.PermanentLockAttempts, template.HTMLEscapeString(lockout.PermanentLockWindow))
	content = strings.Replace(content, `<div class="card">
  <h2>Multi-Factor Authentication</h2>`, lockoutSection+`<div class="card">
  <h2>Multi-Factor Authentication</h2>`, 1)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigSecurityAuthSave handles POST /server/{adminPath}/security/auth
func (h *AdminHandler) ConfigSecurityAuthSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	pairs := map[string]string{
		"security.pwd_min_length":                          r.FormValue("pwd_min_length"),
		"security.pwd_require_upper":                       boolFormValue(r, "pwd_require_upper"),
		"security.pwd_require_lower":                       boolFormValue(r, "pwd_require_lower"),
		"security.pwd_require_number":                      boolFormValue(r, "pwd_require_number"),
		"security.pwd_require_special":                     boolFormValue(r, "pwd_require_special"),
		"security.pwd_max_age_days":                        r.FormValue("pwd_max_age_days"),
		"security.pwd_history_count":                       r.FormValue("pwd_history_count"),
		"session.timeout":                                  r.FormValue("session_timeout"),
		"features.totp_issuer":                             r.FormValue("totp_issuer"),
		"features.webauthn_display":                        r.FormValue("webauthn_display"),
		"security.account_lockout.soft_lock_attempts":      r.FormValue("soft_lock_attempts"),
		"security.account_lockout.soft_lock_window":        r.FormValue("soft_lock_window"),
		"security.account_lockout.soft_lock_duration":      r.FormValue("soft_lock_duration"),
		"security.account_lockout.hard_lock_attempts":      r.FormValue("hard_lock_attempts"),
		"security.account_lockout.hard_lock_window":        r.FormValue("hard_lock_window"),
		"security.account_lockout.hard_lock_duration":      r.FormValue("hard_lock_duration"),
		"security.account_lockout.permanent_lock_attempts": r.FormValue("permanent_lock_attempts"),
		"security.account_lockout.permanent_lock_window":   r.FormValue("permanent_lock_window"),
	}
	if pairs["session.timeout"] == "" {
		pairs["session.timeout"] = h.cfg.Server.Session.Timeout
		if pairs["session.timeout"] == "" {
			pairs["session.timeout"] = "24h"
		}
	}
	sessionTimeout, timeoutErr := config.ParseSessionTimeoutDuration(pairs["session.timeout"])
	if timeoutErr != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	passwordDefaults := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	passwordDefaultValues := map[string]string{
		"security.pwd_min_length":    strconv.Itoa(passwordDefaults.MinLength),
		"security.pwd_max_age_days":  strconv.Itoa(passwordDefaults.MaxAgeDays),
		"security.pwd_history_count": strconv.Itoa(passwordDefaults.HistoryCount),
	}
	for key, value := range passwordDefaultValues {
		if pairs[key] == "" {
			pairs[key] = value
		}
	}
	currentLockout := h.cfg.Server.Security.AccountLockout
	if currentLockout.SoftLockAttempts == 0 {
		currentLockout = config.AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"}
	}
	lockoutDefaults := map[string]string{"security.account_lockout.soft_lock_attempts": strconv.Itoa(currentLockout.SoftLockAttempts), "security.account_lockout.soft_lock_window": currentLockout.SoftLockWindow, "security.account_lockout.soft_lock_duration": currentLockout.SoftLockDuration, "security.account_lockout.hard_lock_attempts": strconv.Itoa(currentLockout.HardLockAttempts), "security.account_lockout.hard_lock_window": currentLockout.HardLockWindow, "security.account_lockout.hard_lock_duration": currentLockout.HardLockDuration, "security.account_lockout.permanent_lock_attempts": strconv.Itoa(currentLockout.PermanentLockAttempts), "security.account_lockout.permanent_lock_window": currentLockout.PermanentLockWindow}
	for key, defaultValue := range lockoutDefaults {
		if pairs[key] == "" {
			pairs[key] = defaultValue
		}
	}
	for key, value := range pairs {
		if key == "security.pwd_min_length" || key == "security.pwd_max_age_days" || key == "security.pwd_history_count" {
			number, parseErr := strconv.Atoi(value)
			minimum := 0
			maximum := 100
			if key == "security.pwd_min_length" {
				minimum, maximum = 8, 128
			}
			if key == "security.pwd_max_age_days" {
				maximum = 3650
			}
			if parseErr != nil || number < minimum || number > maximum {
				h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
		}
		if strings.HasPrefix(key, "security.account_lockout.") && value == "" {
			continue
		}
		if strings.HasSuffix(key, "attempts") {
			number, parseErr := strconv.Atoi(value)
			if parseErr != nil || number < 1 {
				h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.lockout_limits_invalid"))
				return
			}
		} else if strings.HasSuffix(key, "window") || strings.HasSuffix(key, "duration") {
			if _, parseErr := time.ParseDuration(value); parseErr != nil {
				h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.lockout_duration_invalid"))
				return
			}
		}
	}
	if h.cfg.Server.Compliance.HIPAA || h.cfg.Server.Compliance.SOC2 || h.cfg.Server.Compliance.PCIDSS {
		minLength, _ := strconv.Atoi(pairs["security.pwd_min_length"])
		maxAge, _ := strconv.Atoi(pairs["security.pwd_max_age_days"])
		historyCount, _ := strconv.Atoi(pairs["security.pwd_history_count"])
		if minLength < 12 || maxAge < 90 || historyCount < 12 || pairs["security.pwd_require_upper"] != "true" || pairs["security.pwd_require_number"] != "true" || pairs["security.pwd_require_special"] != "true" {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	for k, v := range pairs {
		if err := h.store.SetConfigValue(k, v, username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.authentication"), "/security/auth", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	h.cfg.Server.Session.Timeout = pairs["session.timeout"]
	h.cfg.Server.Session.Admin.IdleTimeout = int(sessionTimeout / time.Second)
	h.cfg.Server.Session.User.IdleTimeout = int(sessionTimeout / time.Second)
	if h.authService != nil {
		h.authService.SetSessionIdleTimeout(sessionTimeout)
	}
	password := &h.cfg.Server.Security.Password
	password.MinLength, _ = strconv.Atoi(pairs["security.pwd_min_length"])
	password.RequireUppercase = pairs["security.pwd_require_upper"] == "true"
	password.RequireLowercase = pairs["security.pwd_require_lower"] == "true"
	password.RequireNumber = pairs["security.pwd_require_number"] == "true"
	password.RequireSpecial = pairs["security.pwd_require_special"] == "true"
	password.MaxAgeDays, _ = strconv.Atoi(pairs["security.pwd_max_age_days"])
	password.HistoryCount, _ = strconv.Atoi(pairs["security.pwd_history_count"])
	if h.authService != nil {
		h.authService.SetPasswordPolicy(config.EffectivePasswordPolicy(*password, h.cfg.Server.Compliance))
	}
	lockout := &h.cfg.Server.Security.AccountLockout
	lockout.SoftLockAttempts, _ = strconv.Atoi(pairs["security.account_lockout.soft_lock_attempts"])
	lockout.SoftLockWindow = pairs["security.account_lockout.soft_lock_window"]
	lockout.SoftLockDuration = pairs["security.account_lockout.soft_lock_duration"]
	lockout.HardLockAttempts, _ = strconv.Atoi(pairs["security.account_lockout.hard_lock_attempts"])
	lockout.HardLockWindow = pairs["security.account_lockout.hard_lock_window"]
	lockout.HardLockDuration = pairs["security.account_lockout.hard_lock_duration"]
	lockout.PermanentLockAttempts, _ = strconv.Atoi(pairs["security.account_lockout.permanent_lock_attempts"])
	lockout.PermanentLockWindow = pairs["security.account_lockout.permanent_lock_window"]
	policy := service.DefaultAccountLockoutPolicy()
	policy.SoftAttempts = lockout.SoftLockAttempts
	policy.HardAttempts = lockout.HardLockAttempts
	policy.PermanentAttempts = lockout.PermanentLockAttempts
	policy.SoftWindow, _ = time.ParseDuration(lockout.SoftLockWindow)
	policy.SoftDuration, _ = time.ParseDuration(lockout.SoftLockDuration)
	policy.HardWindow, _ = time.ParseDuration(lockout.HardLockWindow)
	policy.HardDuration, _ = time.ParseDuration(lockout.HardLockDuration)
	policy.PermanentWindow, _ = time.ParseDuration(lockout.PermanentLockWindow)
	h.authService.SetAccountLockoutPolicy(policy)
	http.Redirect(w, r, h.basePath()+"/security/auth?saved=1", http.StatusFound)
}

// AdminSecuritySettingsAPI exposes the shared lockout and IP-block policy to
// authenticated administrator API clients.
// --------------------------------------------------------------------------
// Security — API Tokens
// --------------------------------------------------------------------------

// ConfigSecurityTokens handles GET /server/{adminPath}/security/tokens
func (h *AdminHandler) ConfigSecurityTokens(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("revoked") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.token_revoked")
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.api_tokens"), "/security/tokens", "", "", i18n.Tr(r, "admin_config.session_expired"))
		return
	}
	h.renderTokensPage(w, r, admin, "", flash, "")
}

// renderTokensPage renders the admin API-tokens page. When newToken is
// non-empty it is displayed once in a reveal box (the plaintext is never
// persisted and never returned again), so create renders this page directly
// rather than redirecting — a secret must never travel in a URL or cookie.
func (h *AdminHandler) renderTokensPage(w http.ResponseWriter, r *http.Request, admin *service.Admin, newToken, flash, errMsg string) {
	tokens, _ := h.tokenService.ListTokens(r.Context(), "admin", admin.ID)

	reveal := ""
	if newToken != "" {
		reveal = fmt.Sprintf(`
<div class="card" >
  <h2>Token Rotated</h2>
  <p >
    Copy this replacement token now — it is shown only once and cannot be retrieved later.
  </p>
  <pre tabindex="0" ><code>%s</code></pre>
</div>`, template.HTMLEscapeString(newToken))
	}

	rows := ""
	for _, t := range tokens {
		rotationNotice := ""
		if reminder := h.tokenService.RotationReminder(); reminder > 0 && time.Since(t.CreatedAt) >= reminder {
			rotationNotice = fmt.Sprintf(`<span class="badge badge-warning">%s</span>`, template.HTMLEscapeString(i18n.Tr(r, "pages.rotate_token")))
		}
		rows += fmt.Sprintf(`
      <tr>
        <td>%s <span class="badge badge-blue">%s</span> %s</td>
        <td>%s</td><td>%s</td><td>%s</td><td>%s</td>
        <td>
          <form method="POST" action="%s/security/tokens/%d/rotate">
            <input type="hidden" name="csrf_token" value="%s">
            <button type="submit" class="btn btn-sm">%s</button>
          </form>
          <form method="POST" action="%s/security/tokens/%d/revoke" data-confirm="%s">
            <input type="hidden" name="csrf_token" value="%s">
            <button type="submit" class="btn btn-danger btn-sm">%s</button>
          </form>
        </td>
      </tr>`,
			template.HTMLEscapeString(t.Name),
			template.HTMLEscapeString(t.Scope),
			rotationNotice,
			template.HTMLEscapeString(t.Masked()),
			formatTokenTime(r, &t.CreatedAt),
			formatTokenTime(r, t.ExpiresAt),
			formatTokenTime(r, t.LastUsedAt),
			h.basePath(), t.ID, template.HTMLEscapeString(csrfToken(r)), template.HTMLEscapeString(i18n.Tr(r, "pages.rotate_token")),
			h.basePath(), t.ID, template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.revoke_token_confirm")), template.HTMLEscapeString(csrfToken(r)),
			template.HTMLEscapeString(i18n.Tr(r, "pages.revoke")),
		)
	}
	if rows == "" {
		rows = `<tr><td colspan="6" >No admin API tokens yet.</td></tr>`
	}

	content := fmt.Sprintf(`
<h1 class="page-title">API Tokens</h1>%s
<div class="card">
  <h2>Admin API Tokens</h2>
  <p>Bearer tokens (adm_) for API access. Tokens are stored as SHA-256 hashes; replacement values are shown once.</p>
  <table>
    <thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Expires</th><th>Last Used</th><th>Actions</th></tr></thead>
    <tbody>%s</tbody>
  </table>
</div>`, reveal, rows)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.api_tokens"), "/security/tokens", template.HTML(localizeAdminHeadings(r, content)), flash, errMsg)
}

// formatTokenTime renders a token timestamp for display, or "Never" for nil.
func formatTokenTime(r *http.Request, t *time.Time) string {
	if t == nil || t.IsZero() {
		return i18n.Tr(r, "admin_config.ui.never")
	}
	return requestTimestamp(r, *t)
}

// ConfigSecurityTokensAction handles declared browser token revoke and rotate actions.
func (h *AdminHandler) ConfigSecurityTokensAction(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.api_tokens"), "/security/tokens", "", "", i18n.Tr(r, "admin_config.session_expired"))
		return
	}
	tokenID, err := strconv.ParseInt(strings.TrimSpace(chi.URLParam(r, "id")), 10, 64)
	if err != nil || tokenID < 1 {
		h.renderTokensPage(w, r, admin, "", "", i18n.Tr(r, "admin_config.token_id_invalid"))
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/revoke"):
		if err := h.tokenService.RevokeToken(r.Context(), tokenID, "admin", admin.ID); err != nil {
			h.renderTokensPage(w, r, admin, "", "", i18n.Tr(r, "admin_config.token_not_found"))
			return
		}
		id := admin.ID
		h.recordAudit(r, &id, "token.revoke", fmt.Sprintf("token #%d", tokenID), "admin API token revoked")
		http.Redirect(w, r, h.basePath()+"/security/tokens?revoked=1", http.StatusSeeOther)
	case strings.HasSuffix(r.URL.Path, "/rotate"):
		plaintext, token, err := h.tokenService.RotateToken(r.Context(), tokenID, "admin", admin.ID)
		if errors.Is(err, service.ErrTokenNotFound) {
			h.renderTokensPage(w, r, admin, "", "", i18n.Tr(r, "admin_config.token_not_found"))
			return
		}
		if err != nil {
			h.renderTokensPage(w, r, admin, "", "", i18n.Tr(r, "admin_config.token_create_failed"))
			return
		}
		id := admin.ID
		h.recordAudit(r, &id, "token.rotate", fmt.Sprintf("token #%d", token.ID), "admin API token rotated")
		h.renderTokensPage(w, r, admin, plaintext, "", "")
	default:
		http.NotFound(w, r)
	}
}

// --------------------------------------------------------------------------
// Security — Rate Limiting
// --------------------------------------------------------------------------

// ConfigSecurityRateLimit handles GET /server/{adminPath}/security/ratelimit
func (h *AdminHandler) ConfigSecurityRateLimit(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.rate_saved")
	}
	fields := rateLimitFormFields(h.cfg.RateLimit)
	var content strings.Builder
	fmt.Fprintf(&content, `<h1 class="page-title">%s</h1><form method="post" action="%s/security/ratelimit"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(i18n.Tr(r, "admin_config.rate_limit_title")), h.basePath(), template.HTMLEscapeString(csrfToken(r)))
	for _, group := range []struct{ name, title string }{
		{"read", i18n.Tr(r, "admin_config.rate_limit_read")}, {"write", i18n.Tr(r, "admin_config.rate_limit_write")},
		{"health", i18n.Tr(r, "admin_config.rate_limit_health")}, {"strict", i18n.Tr(r, "admin_config.rate_limit_strict")},
		{"auth_failures", i18n.Tr(r, "admin_config.rate_limit_auth_failures")}, {"file_upload", i18n.Tr(r, "admin_config.rate_limit_file_upload")},
	} {
		fmt.Fprintf(&content, `<section class="card"><h2>%s</h2>`, template.HTMLEscapeString(group.title))
		for _, field := range fields {
			if !strings.HasPrefix(field.path, group.name+".") {
				continue
			}
			maxValue := config.MaxRateLimitRequests
			if strings.HasSuffix(field.path, ".window") {
				maxValue = config.MaxRateLimitWindow
			}
			name := "limit." + field.path
			fmt.Fprintf(&content, `<div class="form-group"><label for="rate-%s">%s</label><input class="input" id="rate-%s" type="number" name="%s" value="%d" min="1" max="%d" required></div>`, template.HTMLEscapeString(name), template.HTMLEscapeString(rateLimitFieldLabel(r, field.path, field.label)), template.HTMLEscapeString(name), template.HTMLEscapeString(name), field.value, maxValue)
		}
		content.WriteString(`</section>`)
	}
	fmt.Fprintf(&content, `<section class="card"><h2>%s</h2><div class="form-group"><label for="rate-limit-global-burst">%s</label><input class="input" id="rate-limit-global-burst" type="number" name="limit.global_burst" value="%d" min="1" max="%d" required></div></section><div><button type="submit" class="btn btn-primary">%s</button><a href="%s/security/ratelimit" class="btn btn-secondary">%s</a></div></form>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.rate_limit_global")), template.HTMLEscapeString(i18n.Tr(r, "admin_config.rate_limit_global_burst")), h.cfg.RateLimit.GlobalBurst,
		config.MaxRateLimitRequests, template.HTMLEscapeString(i18n.Tr(r, "admin_config.save_rate_limits")), h.basePath(), template.HTMLEscapeString(i18n.Tr(r, "admin_config.cancel")))
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.rate_limiting"), "/security/ratelimit", template.HTML(content.String()), flash, "")
}

// ConfigSecurityRateLimitSave handles POST /server/{adminPath}/security/ratelimit
func (h *AdminHandler) ConfigSecurityRateLimitSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.rate_limiting"), "/security/ratelimit", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	policy := h.cfg.RateLimit
	fields := rateLimitPolicyPointers(&policy)
	values := make(map[string]any, len(fields)+1)
	for path, target := range fields {
		value, err := strconv.ParseInt(r.FormValue("limit."+path), 10, 64)
		maximum := int64(config.MaxRateLimitRequests)
		if strings.HasSuffix(path, ".window") {
			maximum = int64(config.MaxRateLimitWindow)
		}
		if err != nil || value <= 0 || value > maximum {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.rate_limiting"), "/security/ratelimit", "", "", i18n.Tr(r, "admin_config.rate_limit_invalid"))
			return
		}
		*target = int(value)
		values["limit."+path] = int(value)
	}
	burst, err := strconv.ParseInt(r.FormValue("limit.global_burst"), 10, 64)
	if err != nil || burst <= 0 || burst > int64(config.MaxRateLimitRequests) {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.rate_limiting"), "/security/ratelimit", "", "", i18n.Tr(r, "admin_config.rate_limit_invalid"))
		return
	}
	policy.GlobalBurst = int(burst)
	values["limit.global_burst"] = int(burst)
	if err := config.SetDropInValues(h.configDir, "security.yml", values); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.rate_limiting"), "/security/ratelimit", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	h.cfg.RateLimit = policy
	if h.updateRateLimit != nil {
		h.updateRateLimit(policy)
	}
	if admin := h.getAdminFromSession(r); admin != nil {
		h.recordAudit(r, &admin.ID, "configuration.rate_limit_updated", "limit", "endpoint-class rate limits updated")
	}
	http.Redirect(w, r, h.basePath()+"/security/ratelimit?saved=1", http.StatusSeeOther)
}

type rateLimitFormField struct {
	path, label string
	value       int
}

func rateLimitFormFields(policy config.RateLimitConfig) []rateLimitFormField {
	return []rateLimitFormField{
		{"read.requests", "Requests", policy.Read.Requests}, {"read.window", "Window (seconds)", policy.Read.Window},
		{"write.requests", "Requests", policy.Write.Requests}, {"write.window", "Window (seconds)", policy.Write.Window},
		{"health.requests", "Requests", policy.Health.Requests}, {"health.window", "Window (seconds)", policy.Health.Window},
		{"strict.requests", "Requests", policy.Strict.Requests}, {"strict.window", "Window (seconds)", policy.Strict.Window},
		{"auth_failures.requests", "Per-IP failed requests", policy.AuthFailures.Requests}, {"auth_failures.window", "Window (seconds)", policy.AuthFailures.Window},
		{"auth_failures.prefix_requests", "Failed comparisons per token prefix", policy.AuthFailures.PrefixRequests}, {"auth_failures.global_requests", "Failed requests server-wide", policy.AuthFailures.GlobalRequests},
		{"file_upload.requests", "Requests", policy.FileUpload.Requests}, {"file_upload.window", "Window (seconds)", policy.FileUpload.Window},
	}
}

func rateLimitFieldLabel(r *http.Request, path, fallback string) string {
	if strings.HasSuffix(path, ".requests") {
		return i18n.Tr(r, "admin_config.rate_limit_requests")
	}
	if strings.HasSuffix(path, ".window") {
		return i18n.Tr(r, "admin_config.rate_limit_window")
	}
	if strings.HasSuffix(path, ".prefix_requests") {
		return i18n.Tr(r, "admin_config.rate_limit_prefix_requests")
	}
	if strings.HasSuffix(path, ".global_requests") {
		return i18n.Tr(r, "admin_config.rate_limit_global_requests")
	}
	return fallback
}

func rateLimitPolicyPointers(policy *config.RateLimitConfig) map[string]*int {
	return map[string]*int{
		"read.requests": &policy.Read.Requests, "read.window": &policy.Read.Window,
		"write.requests": &policy.Write.Requests, "write.window": &policy.Write.Window,
		"health.requests": &policy.Health.Requests, "health.window": &policy.Health.Window,
		"strict.requests": &policy.Strict.Requests, "strict.window": &policy.Strict.Window,
		"auth_failures.requests": &policy.AuthFailures.Requests, "auth_failures.window": &policy.AuthFailures.Window,
		"auth_failures.prefix_requests": &policy.AuthFailures.PrefixRequests, "auth_failures.global_requests": &policy.AuthFailures.GlobalRequests,
		"file_upload.requests": &policy.FileUpload.Requests, "file_upload.window": &policy.FileUpload.Window,
	}
}

// --------------------------------------------------------------------------
// Security — Firewall
// --------------------------------------------------------------------------

// ConfigSecurityFirewall handles GET /server/{adminPath}/security/firewall
func (h *AdminHandler) ConfigSecurityFirewall(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.firewall_saved")
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Firewall</h1>
<form method="POST" action="%s/security/firewall">
<div class="card">
  <h2>IP Block List</h2>
  <p >One IP or CIDR per line. Blocked IPs receive HTTP 403.</p>
  <div class="form-group">
    <textarea name="blocked_ips" rows="8" placeholder="192.168.1.100&#10;10.0.0.0/8"></textarea>
  </div>
</div>
<div class="card">
  <h2>Country Block List</h2>
  <p >
    ISO 3166-1 alpha-2 country codes (one per line). Requires GeoIP to be enabled.
    See <a href="%s/network/geoip" >GeoIP settings</a>.
  </p>
  <div class="form-group">
    <textarea name="blocked_countries" rows="4" placeholder="CN&#10;RU"></textarea>
  </div>
</div>
<div >
  <button type="submit" class="btn btn-primary">Save Firewall Rules</button>
  <a href="%s/security/firewall" class="btn btn-secondary">Cancel</a>
</div>
</form>`,
		h.basePath(), h.basePath(), h.basePath(),
	)
	ipEnabled := true
	escalation := true
	firstDuration := "1h"
	maxDuration := "168h"
	if value, ok, _ := h.store.GetConfigValue("security.ip_block.enabled"); ok {
		ipEnabled = !strings.EqualFold(value, "false")
	}
	if value, ok, _ := h.store.GetConfigValue("security.ip_block.escalation"); ok {
		escalation = !strings.EqualFold(value, "false")
	}
	if value, ok, _ := h.store.GetConfigValue("security.ip_block.first_duration"); ok {
		firstDuration = value
	}
	if value, ok, _ := h.store.GetConfigValue("security.ip_block.max_duration"); ok {
		maxDuration = value
	}
	ipSettings := fmt.Sprintf(`<div class="card"><h2>Automatic IP blocking</h2>
<label><input type="checkbox" name="ip_block_enabled"%s> Enable automatic blocking</label>
<label><input type="checkbox" name="ip_block_escalation"%s> Escalate repeat offenders</label>
<label>First block duration <input name="ip_block_first_duration" value="%s"></label>
<label>Maximum block duration <input name="ip_block_max_duration" value="%s"></label>
<p>Brute force is detected at 10 failed logins from one IP in five minutes.</p></div>`, checkedIf(ipEnabled), checkedIf(escalation), template.HTMLEscapeString(firstDuration), template.HTMLEscapeString(maxDuration))
	content = strings.Replace(content, `<div class="card">
  <h2>Country Block List</h2>`, ipSettings+`<div class="card">
  <h2>Country Block List</h2>`, 1)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.firewall"), "/security/firewall", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigSecurityFirewallSave handles POST /server/{adminPath}/security/firewall
func (h *AdminHandler) ConfigSecurityFirewallSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.firewall"), "/security/firewall", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	admin := h.getAdminFromSession(r)
	username := "unknown"
	if admin != nil {
		username = admin.Username
	}
	pairs := map[string]string{
		"firewall.blocked_ips":             r.FormValue("blocked_ips"),
		"firewall.blocked_countries":       r.FormValue("blocked_countries"),
		"security.ip_block.enabled":        boolFormValue(r, "ip_block_enabled"),
		"security.ip_block.escalation":     boolFormValue(r, "ip_block_escalation"),
		"security.ip_block.first_duration": strings.TrimSpace(r.FormValue("ip_block_first_duration")),
		"security.ip_block.max_duration":   strings.TrimSpace(r.FormValue("ip_block_max_duration")),
	}
	for _, key := range []string{"security.ip_block.first_duration", "security.ip_block.max_duration"} {
		if _, err := time.ParseDuration(pairs[key]); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.firewall"), "/security/firewall", "", "", i18n.Tr(r, "admin_config.ip_block_duration_invalid"))
			return
		}
	}
	for k, v := range pairs {
		if err := h.store.SetConfigValue(k, v, username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.firewall"), "/security/firewall", "", "", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	http.Redirect(w, r, h.basePath()+"/security/firewall?saved=1", http.StatusFound)
}

// --------------------------------------------------------------------------
// Security — Allowlist
// --------------------------------------------------------------------------

// ConfigSecurityAllowlist handles GET /server/{adminPath}/security/allowlist
func (h *AdminHandler) ConfigSecurityAllowlist(w http.ResponseWriter, r *http.Request) {
	flash := ""
	checkIP := strings.TrimSpace(r.URL.Query().Get("check_ip"))
	checkResult := ""
	checkError := ""
	if r.URL.Query().Get("check") == "1" {
		address, err := netip.ParseAddr(checkIP)
		if err != nil {
			checkError = i18n.Tr(r, "admin.allowlist.invalid_cidr")
		} else {
			entries, loadErr := h.loadAllowlistEntries(r.Context())
			if loadErr != nil {
				checkError = i18n.Tr(r, "admin.allowlist.load_failed")
			} else if entry, allowed := allowlistMatch(entries, address); allowed {
				checkResult = i18n.Trf(r, "admin.allowlist.check_result_allowed", "ip", address.String(), "cidr", entry.CIDR, "description", entry.Description)
			} else {
				checkResult = i18n.Trf(r, "admin.allowlist.check_result_not_allowed", "ip", address.String())
			}
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.allowlist_saved")
	}
	entries, err := h.loadAllowlistEntries(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", "", "", i18n.Tr(r, "admin.allowlist.load_failed"))
		return
	}
	lang := i18n.LangFromContext(r.Context())
	var content strings.Builder
	content.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.title")) + `</h1><p>` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.description")) + `</p>`)
	content.WriteString(`<section class="section-card"><h2>` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.current_entries")) + `</h2><div class="table-wrap" tabindex="0"><table><thead><tr><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.cidr")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.description_label")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.source")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.actions")) + `</th></tr></thead><tbody>`)
	if len(entries) == 0 {
		content.WriteString(`<tr><td colspan="4">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.empty")) + `</td></tr>`)
	}
	for _, entry := range entries {
		source := i18n.T(lang, "admin.allowlist.source_admin")
		action := "—"
		if entry.AddedBy == "config" {
			source = i18n.T(lang, "admin.allowlist.source_config")
		} else {
			action = fmt.Sprintf(`<form method="post" action="%s/security/allowlist/%s/delete"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">%s</button></form>`, template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(entry.ID), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.remove")))
		}
		fmt.Fprintf(&content, `<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>`, template.HTMLEscapeString(entry.CIDR), template.HTMLEscapeString(entry.Description), template.HTMLEscapeString(source), action)
	}
	content.WriteString(`</tbody></table></div></section><section class="section-card"><h2>` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.check_ip")) + `</h2><form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/allowlist/check") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><label for="allowlist-check-ip">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.check_ip")) + `</label><input class="input" id="allowlist-check-ip" name="ip" value="` + template.HTMLEscapeString(checkIP) + `" required><button class="btn btn-secondary" type="submit">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.check")) + `</button></form>`)
	if checkError != "" {
		content.WriteString(`<p role="alert">` + template.HTMLEscapeString(checkError) + `</p>`)
	}
	if checkResult != "" {
		content.WriteString(`<p role="status">` + template.HTMLEscapeString(checkResult) + `</p>`)
	}
	content.WriteString(`</section><section class="section-card"><h2>` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.add_entry")) + `</h2><form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/allowlist") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><label for="allowlist-cidr">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.cidr")) + `</label><input class="input" id="allowlist-cidr" name="cidr" placeholder="` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.cidr_placeholder")) + `" required><label for="allowlist-note">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.description_label")) + `</label><input class="input" id="allowlist-note" name="note" maxlength="200"><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(i18n.T(lang, "admin.allowlist.add")) + `</button></form></section>`)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", template.HTML(content.String()), flash, "")
}

func (h *AdminHandler) ConfigSecurityAllowlistCheck(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		r = r.Clone(r.Context())
		requestURL := *r.URL
		requestURL.RawQuery = url.Values{"check": {"1"}}.Encode()
		r.URL = &requestURL
		h.ConfigSecurityAllowlist(w, r)
		return
	}
	r = r.Clone(r.Context())
	r.Method = http.MethodGet
	requestURL := *r.URL
	requestURL.RawQuery = url.Values{"check": {"1"}, "check_ip": {r.FormValue("ip")}}.Encode()
	r.URL = &requestURL
	h.ConfigSecurityAllowlist(w, r)
}

// ConfigSecurityAllowlistSave handles POST /server/{adminPath}/security/allowlist
func (h *AdminHandler) ConfigSecurityAllowlistSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	payload, err := json.Marshal(map[string]string{"cidr": r.FormValue("cidr"), "description": r.FormValue("note")})
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodPost
	request.Header.Set("Content-Type", "application/json")
	request.Body = io.NopCloser(bytes.NewReader(payload))
	recorder := httptest.NewRecorder()
	h.APIAllowlist(recorder, request)
	if recorder.Code != http.StatusCreated {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/allowlist?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigSecurityAllowlistDeletePageAction(w http.ResponseWriter, r *http.Request) {
	recorder := httptest.NewRecorder()
	request := r.Clone(r.Context())
	request.Method = http.MethodDelete
	h.APIAllowlist(recorder, request)
	if recorder.Code != http.StatusOK {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.allowlist"), "/security/allowlist", "", "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/allowlist?saved=1", http.StatusSeeOther)
}

// --------------------------------------------------------------------------
// Network — Tor
// --------------------------------------------------------------------------

// ConfigNetworkTor handles GET /server/{adminPath}/network/tor
func (h *AdminHandler) ConfigNetworkTor(w http.ResponseWriter, r *http.Request) {
	torMgr := h.getTorManager()
	status := `<span class="badge badge-red">` + i18n.Tr(r, "admin_config.ui.not_running") + `</span>`
	onionAddr := "—"
	processInfo := i18n.Tr(r, "admin_config.ui.tor_unavailable")
	if torMgr != nil {
		current := torMgr.AdminStatus()
		label := current.Status
		switch current.Status {
		case "healthy":
			label = i18n.Tr(r, "admin.tor.state_connected")
		case "starting":
			label = i18n.Tr(r, "admin.tor.state_starting")
		case "disabled":
			label = i18n.Tr(r, "common.disabled")
		case "unavailable":
			label = i18n.Tr(r, "admin_config.ui.tor_state_unavailable")
		}
		if current.Status == "healthy" {
			status = `<span class="badge badge-green">` + template.HTMLEscapeString(label) + `</span>`
		} else {
			status = `<span class="badge badge-red">` + template.HTMLEscapeString(label) + `</span>`
		}
		if current.Hostname != "" {
			onionAddr = current.Hostname
		}
		processInfo = i18n.Trf(r, "admin_config.ui.tor_process_info", "binary", current.BinaryPath, "version", current.BinaryVersion, "uptime", strconv.FormatInt(current.UptimeSeconds, 10), "circuits", strconv.FormatInt(current.Circuits, 10))
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Tor Hidden Service</h1>
<section class="section-card" aria-labelledby="tor-status-heading">
  <h2 id="tor-status-heading">Status</h2>
  <div class="info-row"><span class="info-label">Tor Status</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">.onion Address</span><span class="info-value break-all">%s</span></div>
  <p>%s</p>
</section>
<section class="section-card" aria-labelledby="tor-config-heading">
  <h2 id="tor-config-heading">Configuration</h2>
  <p>Tor hidden service starts automatically when a Tor binary is available.</p>
  <div class="info-row"><span class="info-label">Virtual Port</span><span class="info-value">%d</span></div>
  <div class="info-row"><span class="info-label">Bandwidth Rate</span><span class="info-value">%s</span></div>
</section>`,
		status,
		template.HTMLEscapeString(onionAddr),
		template.HTMLEscapeString(processInfo),
		h.cfg.Server.Tor.VirtualPort,
		template.HTMLEscapeString(h.cfg.Server.Tor.BandwidthRate),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.tor"), "/network/tor", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// --------------------------------------------------------------------------
// Network — GeoIP
// --------------------------------------------------------------------------

// ConfigNetworkGeoIP handles GET /server/{adminPath}/network/geoip
func (h *AdminHandler) ConfigNetworkGeoIP(w http.ResponseWriter, r *http.Request) {
	h.renderGeoIPPolicyPage(w, r, "", "")
}

// ConfigNetworkGeoIPSave handles POST /server/{adminPath}/network/geoip
func (h *AdminHandler) ConfigNetworkGeoIPSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	allowed := map[string]struct{}{
		"csrf_token": {}, "deny_countries": {}, "allow_countries": {}, "unknown": {}, "tor": {},
		"content_restrictions": {}, "presets": {}, "preset_name": {}, "preset_source": {},
		"action": {}, "selected_preset": {}, "preset_apply_source": {},
	}
	for key := range r.PostForm {
		if _, ok := allowed[key]; !ok {
			w.WriteHeader(http.StatusBadRequest)
			h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	switch r.FormValue("action") {
	case "load_preset":
		policy := h.cfg.Server.GeoIP
		preset, exists := policy.Presets[strings.TrimSpace(r.FormValue("selected_preset"))]
		if !exists || (r.FormValue("preset_apply_source") != "deny" && r.FormValue("preset_apply_source") != "allow") {
			h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
		if r.FormValue("preset_apply_source") == "deny" {
			policy.DenyCountries = append([]string{}, preset...)
		} else {
			policy.AllowCountries = append([]string{}, preset...)
		}
		h.renderGeoIPPolicy(w, r, policy, "", "")
		return
	case "", "save":
	default:
		w.WriteHeader(http.StatusBadRequest)
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	current := h.cfg.Server.GeoIP
	policy := current
	policy.DenyCountries = splitGeoIPCodes(r.FormValue("deny_countries"))
	policy.AllowCountries = splitGeoIPCodes(r.FormValue("allow_countries"))
	policy.UnknownBehavior = r.FormValue("unknown")
	policy.TorBehavior = r.FormValue("tor")
	var parseErr error
	policy.ContentRestrictions, parseErr = parseGeoIPRestrictions(r.FormValue("content_restrictions"))
	if parseErr != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	policy.Presets, parseErr = parseGeoIPPresets(r.FormValue("presets"))
	if parseErr != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	presetName, presetSource := strings.TrimSpace(r.FormValue("preset_name")), r.FormValue("preset_source")
	if presetName != "" {
		if presetSource != "deny" && presetSource != "allow" {
			h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
		if policy.Presets == nil {
			policy.Presets = map[string][]string{}
		}
		policy.Presets[presetName] = append([]string(nil), policy.DenyCountries...)
		if presetSource == "allow" {
			policy.Presets[presetName] = append([]string(nil), policy.AllowCountries...)
		}
	}
	if err := validateGeoIPPolicy(policy); err != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	if err := h.saveGeoIPPolicy(r, policy); err != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/network/geoip?saved=1", http.StatusSeeOther)
}

// --------------------------------------------------------------------------
// Network — Blocklists
// --------------------------------------------------------------------------

// ConfigNetworkBlocklists handles GET /server/{adminPath}/network/blocklists
func (h *AdminHandler) ConfigNetworkBlocklists(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin.blocklists_page.settings_saved")
	}
	h.renderBlocklistsPage(w, r, flash, "")
}

// ConfigNetworkBlocklistsSave handles the CSRF-protected blocklist page actions.
func (h *AdminHandler) ConfigNetworkBlocklistsSave(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "settings", "")
}

func (h *AdminHandler) ConfigNetworkBlocklistsUpdateAll(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "update-all", "")
}

func (h *AdminHandler) ConfigNetworkBlocklistSourceAdd(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "add-source", "")
}

func (h *AdminHandler) ConfigNetworkBlocklistSourceUpdate(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "toggle-source", chi.URLParam(r, "id"))
}

func (h *AdminHandler) ConfigNetworkBlocklistSourceRemove(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "remove-source", chi.URLParam(r, "id"))
}

func (h *AdminHandler) ConfigNetworkBlocklistUpdateSource(w http.ResponseWriter, r *http.Request) {
	h.saveBlocklistsPage(w, r, "update-source", chi.URLParam(r, "id"))
}

// --------------------------------------------------------------------------
// User Invites
// --------------------------------------------------------------------------

// ConfigUsersInvites handles GET /server/{adminPath}/users/invites
func (h *AdminHandler) ConfigUsersInvites(w http.ResponseWriter, r *http.Request) {
	acceptURL := ""
	if admin := h.getAdminFromSession(r); admin != nil {
		var deliveryErr error
		acceptURL, _, deliveryErr = h.consumeDeliveryView(w, r, "admin", admin.ID, h.basePath()+"/users/invites")
		if deliveryErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			h.renderUsersInvites(w, r, i18n.Tr(r, "admin_config.invite_load_failed"), "")
			return
		}
	}
	h.renderUsersInvites(w, r, "", acceptURL)
}

// renderUsersInvites renders the user-registration invite management page: a
// create form, an optional one-time acceptance link for a just-created invite,
// and the full invitation history (PART 34). acceptURL is the single-
// use link shown exactly once immediately after creation.
func (h *AdminHandler) renderUsersInvites(w http.ResponseWriter, r *http.Request, flash, acceptURL string) {
	tr := func(key string) string {
		return template.HTMLEscapeString(i18n.Tr(r, key))
	}
	invites, err := h.inviteService.ListInviteHistoryByKind(r.Context(), service.InviteKindUserRegistration)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.invites"), "/users/invites", "", "", i18n.Tr(r, "admin_config.invite_load_failed"))
		return
	}
	roles, err := h.userRoleService.List(r.Context())
	if err != nil || len(roles) == 0 {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.invites"), "/users/invites", "", "", i18n.Tr(r, "admin_config.invite_load_failed"))
		return
	}

	created := ""
	if acceptURL != "" {
		esc := template.HTMLEscapeString(acceptURL)
		inviteUsername := ""
		if parsed, err := url.Parse(acceptURL); err == nil {
			pathParts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
			if len(pathParts) > 0 {
				if invite, err := h.inviteService.ValidateInvite(r.Context(), pathParts[len(pathParts)-1], service.InviteKindUserRegistration); err == nil {
					inviteUsername = invite.Username
				}
			}
		}
		if inviteUsername == "" {
			inviteUsername = "—"
		}
		created = fmt.Sprintf(`<section class="section-card" aria-labelledby="invite-created-title"><h2 id="invite-created-title">%s</h2><p>%s</p><p>%s</p><label for="invite-link">%s</label><input id="invite-link" type="text" readonly value="%s" class="break-anywhere"></section>`,
			tr("admin_config.ui.invite_created_title"),
			template.HTMLEscapeString(i18n.Tf(i18n.LangFromContext(r.Context()), "admin_config.ui.invite_created_username", "username", inviteUsername)),
			tr("admin_config.ui.share_invite"), tr("admin_config.ui.invite_link"), esc)
	}

	var rows strings.Builder
	roleOptions := strings.Builder{}
	defaultRole := "user"
	for _, role := range roles {
		selected := ""
		if role.ID == defaultRole {
			selected = " selected"
		}
		_, _ = fmt.Fprintf(&roleOptions, `<option value="%s"%s>%s</option>`, template.HTMLEscapeString(role.ID), selected, template.HTMLEscapeString(role.Name))
	}
	if len(invites) == 0 {
		rows.WriteString(`<tr><td colspan="6">` + tr("admin_config.no_active_invites") + `</td></tr>`)
	} else {
		now := time.Now().UTC()
		for _, inv := range invites {
			uses := fmt.Sprintf("%d / %d", inv.UseCount, inv.MaxUses)
			if inv.MaxUses == 0 {
				uses = fmt.Sprintf("%d / ∞", inv.UseCount)
			}
			status := adminInviteStatus(inv, now)
			action := ""
			if status == "active" {
				action = fmt.Sprintf(`<form method="POST" action="%s/users/invites/%d/revoke"><input type="hidden" name="csrf_token" value="%s"><button type="submit" class="btn btn-danger">%s</button></form>`,
					template.HTMLEscapeString(h.basePath()), inv.ID, template.HTMLEscapeString(csrfToken(r)), tr("admin_config.ui.revoke"))
			}
			_, _ = fmt.Fprintf(&rows, `<tr>
      <td>%s</td>
      <td>%s</td>
      <td>%s</td>
      <td>%s</td>
      <td>%s</td>
      <td>%s</td>
    </tr>`,
				template.HTMLEscapeString(inv.Username),
				template.HTMLEscapeString(inv.Role),
				template.HTMLEscapeString(requestTimestamp(r, inv.ExpiresAt)),
				template.HTMLEscapeString(uses),
				tr("admin.admins.invite_status_"+status), action)
		}
	}

	selectedExpiration := h.cfg.Server.Users.Registration.NormalizedInviteExpiration()
	content := fmt.Sprintf(`
<h1 class="page-title">%s</h1>%s
<section class="section-card">
  <h2>%s</h2>
  <form method="POST" action="%s/users/invites">
    <input type="hidden" name="csrf_token" value="%s">
    <div class="form-group">
      <label for="invite-username">%s</label>
      <input id="invite-username" type="text" name="username" required minlength="2" maxlength="39" autocomplete="username">
    </div>
    <div class="form-group">
      <label for="invite-expires-in">%s</label>
      <select id="invite-expires-in" name="expires_in">
        <option value="1h"%s>%s</option>
        <option value="6h"%s>%s</option>
        <option value="24h"%s>%s</option>
        <option value="48h"%s>%s</option>
		<option value="7d"%s>%s</option>
      </select>
    </div>
    <div class="form-group">
      <label for="invite-role">%s</label>
      <select id="invite-role" name="role">%s</select>
    </div>
    <button type="submit" class="btn btn-primary">%s</button>
  </form>
 </section>
<section class="section-card">
  <h2>%s</h2>
  <div class="table-wrapper"><table>
    <thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead>
    <tbody>
      %s
    </tbody>
	</table></div>
</section>`,
		tr("admin_config.ui.user_invites_title"), created, tr("admin_config.ui.create_invite"),
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfToken(r)),
		tr("admin.user_list.username"), tr("admin_config.ui.expires_in"),
		selectedIf(selectedExpiration == "1h"),
		template.HTMLEscapeString(i18n.Pluralize(i18n.LangFromContext(r.Context()), "plurals.duration.hours", 1)),
		selectedIf(selectedExpiration == "6h"),
		template.HTMLEscapeString(i18n.Pluralize(i18n.LangFromContext(r.Context()), "plurals.duration.hours", 6)),
		selectedIf(selectedExpiration == "24h"),
		template.HTMLEscapeString(i18n.Pluralize(i18n.LangFromContext(r.Context()), "plurals.duration.hours", 24)),
		selectedIf(selectedExpiration == "48h"),
		template.HTMLEscapeString(i18n.Pluralize(i18n.LangFromContext(r.Context()), "plurals.duration.hours", 48)),
		selectedIf(selectedExpiration == "7d"), template.HTMLEscapeString(i18n.Pluralize(i18n.LangFromContext(r.Context()), "plurals.duration.days", 7)),
		tr("admin.user_detail.role"), roleOptions.String(),
		tr("admin_config.ui.generate_invite"), tr("admin_config.ui.active_invites"),
		tr("admin.user_list.username"), tr("admin.user_detail.role"), tr("admin_config.ui.expires"),
		tr("admin_config.ui.invite_uses"), tr("common.status"), tr("common.actions"), rows.String())
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.invites"), "/users/invites", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigUsersInvitesAction handles POST /server/{adminPath}/users/invites
func (h *AdminHandler) ConfigUsersInvitesAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "username", "expires_in", "expires_at", "role") {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderUsersInvites(w, r, i18n.Tr(r, "admin_config.invalid_form"), "")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	if err := validate.ValidateUsernameWithCustomNames(username, false, h.cfg.Server.Users.ReservedNames); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderUsersInvites(w, r, localizedRegistrationValidationError(r, err), "")
		return
	}
	roleID := strings.TrimSpace(r.PostFormValue("role"))
	if roleID == "" {
		roleID = "user"
	}
	if _, err := h.userRoleService.Get(r.Context(), roleID); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderUsersInvites(w, r, i18n.Tr(r, "admin_config.invalid_form"), "")
		return
	}
	ttlValue := strings.TrimSpace(r.PostFormValue("expires_in"))
	ttl := time.Duration(0)
	expiresAtValue := strings.TrimSpace(r.PostFormValue("expires_at"))
	if ttlValue == "" && expiresAtValue == "" {
		ttlValue = h.cfg.Server.Users.Registration.NormalizedInviteExpiration()
	}
	if ttlValue != "" && expiresAtValue != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderUsersInvites(w, r, i18n.Tr(r, "admin_config.invalid_form"), "")
		return
	}
	var expiresAt *time.Time
	if expiresAtValue != "" {
		parsed, err := time.Parse(time.RFC3339, expiresAtValue)
		if err != nil || !parsed.After(time.Now()) || parsed.After(time.Now().Add(7*24*time.Hour)) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			h.renderUsersInvites(w, r, "Choose an invite expiry within the next seven days.", "")
			return
		}
		expiresAt = &parsed
	} else {
		switch ttlValue {
		case "1h":
			ttl = time.Hour
		case "6h":
			ttl = 6 * time.Hour
		case "24h":
			ttl = 24 * time.Hour
		case "48h":
			ttl = 48 * time.Hour
		case "7d":
			ttl = 7 * 24 * time.Hour
		default:
			w.WriteHeader(http.StatusUnprocessableEntity)
			h.renderUsersInvites(w, r, "Choose one of the supported invite expiry periods.", "")
			return
		}
	}

	var createdBy int64
	if admin := h.getAdminFromSession(r); admin != nil {
		createdBy = admin.ID
	}

	plaintext, inv, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind:      service.InviteKindUserRegistration,
		Username:  username,
		Role:      roleID,
		CreatedBy: createdBy,
		TTL:       ttl,
		ExpiresAt: expiresAt,
		MaxUses:   1,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		h.renderUsersInvites(w, r, i18n.Tr(r, "admin_config.invite_load_failed"), "")
		return
	}

	h.recordAudit(r, &createdBy, "audit.user_invite_token_issued", fmt.Sprintf("invite:%d", inv.ID), "kind=user_registration")
	acceptURL := requestBaseURL(r, h.cfg) + "/server/auth/invite/user/" + url.PathEscape(plaintext)
	deliveryPath := h.basePath() + "/users/invites"
	if err := h.createDeliveryView(w, r, "admin", createdBy, deliveryPath, acceptURL); err != nil {
		_ = h.inviteService.RevokeInvite(r.Context(), inv.ID)
		w.WriteHeader(http.StatusInternalServerError)
		h.renderUsersInvites(w, r, "", "")
		return
	}
	http.Redirect(w, r, deliveryPath, http.StatusSeeOther)
}

// ConfigUsersInvitesRevoke handles POST /server/{adminPath}/users/invites/{id}/revoke
func (h *AdminHandler) ConfigUsersInvitesRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.invites"), "/users/invites", "", "", i18n.Tr(r, "admin_config.invite_id_invalid"))
		return
	}
	if err := h.inviteService.RevokeInvite(r.Context(), id); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.invites"), "/users/invites", "", "", i18n.Tr(r, "admin_config.invite_revoke_failed"))
		return
	}
	var actorID int64
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = admin.ID
	}
	h.recordAudit(r, &actorID, "user_invite_revoke", fmt.Sprintf("invite:%d", id), "")
	http.Redirect(w, r, h.basePath()+"/users/invites", http.StatusSeeOther)
}

// --------------------------------------------------------------------------
// Org Creation Invites
// --------------------------------------------------------------------------

// ConfigOrgsInvites handles GET /server/{adminPath}/orgs/invites
func (h *AdminHandler) ConfigOrgsInvites(w http.ResponseWriter, r *http.Request) {
	h.renderOrgsInvites(w, r, "", "")
}

// renderOrgsInvites renders the org-creation invite management page: a create
// form, an optional one-time acceptance link for a just-created invite, and the
// list of currently-active invites (PART 35 invite mode). acceptURL is the
// single-use link shown exactly once immediately after creation.
func (h *AdminHandler) renderOrgsInvites(w http.ResponseWriter, r *http.Request, flash, acceptURL string) {
	invites, err := h.inviteService.ListInvitesByKind(r.Context(), service.InviteKindOrgCreation, 0)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.org_invites"), "/orgs/invites", "", "", i18n.Tr(r, "admin_config.invite_load_failed"))
		return
	}

	created := ""
	if acceptURL != "" {
		esc := template.HTMLEscapeString(acceptURL)
		created = fmt.Sprintf(`
<div class="card" >
  <h2>Invite Created</h2>
  <p >
    Share this single-use link with the user who may create an organization. It is shown only once.
  </p>
  <input type="text" readonly value="%s" onclick="this.select()"
         >
</div>`, esc)
	}

	var rows strings.Builder
	if len(invites) == 0 {
		rows.WriteString(`<tr><td colspan="4" >` + i18n.Tr(r, "admin_config.no_active_invites") + `</td></tr>`)
	} else {
		for _, inv := range invites {
			email := inv.Email
			if email == "" {
				email = "(any)"
			}
			uses := fmt.Sprintf("%d / %d", inv.UseCount, inv.MaxUses)
			if inv.MaxUses == 0 {
				uses = fmt.Sprintf("%d / ∞", inv.UseCount)
			}
			_, _ = fmt.Fprintf(&rows, `<tr>
      <td>%s</td>
      <td>%s</td>
      <td>%s</td>
      <td><form method="POST" action="%s/orgs/invites/%d/revoke" >
        <button type="submit" class="btn btn-danger">Revoke</button></form></td>
    </tr>`,
				template.HTMLEscapeString(email),
				template.HTMLEscapeString(requestTimestamp(r, inv.ExpiresAt)),
				template.HTMLEscapeString(uses),
				h.basePath(), inv.ID)
		}
	}

	content := fmt.Sprintf(`
<h1 class="page-title">Org Creation Invites</h1>%s
<div class="card">
  <h2>Create Invite</h2>
  <form method="POST" action="%s/orgs/invites">
    <div class="form-group">
      <label>Email (optional — binds the invite to this address)</label>
      <input type="email" name="email" placeholder="e.g. jane@caslink.test">
    </div>
    <div class="form-group">
      <label>Expires In</label>
      <select name="expires_in">
        <option value="1h">1 hour</option>
        <option value="6h">6 hours</option>
        <option value="24h">24 hours</option>
        <option value="48h">48 hours</option>
        <option value="168h" selected>7 days</option>
      </select>
    </div>
    <div class="form-group">
      <label>Max Uses (0 = unlimited)</label>
      <input type="number" name="max_uses" value="1" min="0">
    </div>
    <button type="submit" class="btn btn-primary">Generate Invite</button>
  </form>
</div>
<div class="card">
  <h2>Active Invites</h2>
  <table>
    <thead><tr><th>Email</th><th>Expires</th><th>Uses</th><th>Actions</th></tr></thead>
    <tbody>
      %s
    </tbody>
  </table>
</div>`, created, h.basePath(), rows.String())
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.org_invites"), "/orgs/invites", template.HTML(localizeAdminHeadings(r, content)), flash, "")
}

// ConfigOrgsInvitesAction handles POST /server/{adminPath}/orgs/invites
func (h *AdminHandler) ConfigOrgsInvitesAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.org_invites"), "/orgs/invites", "", "", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}

	email := strings.TrimSpace(r.PostFormValue("email"))
	ttl := time.Duration(0)
	if d, perr := time.ParseDuration(strings.TrimSpace(r.PostFormValue("expires_in"))); perr == nil {
		ttl = d
	}
	maxUses := 1
	if v, perr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_uses"))); perr == nil {
		maxUses = v
	}

	var createdBy int64
	if admin := h.getAdminFromSession(r); admin != nil {
		createdBy = admin.ID
	}

	plaintext, inv, err := h.inviteService.CreateInvite(r.Context(), service.CreateInviteParams{
		Kind:      service.InviteKindOrgCreation,
		Email:     email,
		CreatedBy: createdBy,
		TTL:       ttl,
		MaxUses:   maxUses,
	})
	if err != nil {
		h.renderOrgsInvites(w, r, "", "")
		return
	}

	h.recordAudit(r, &createdBy, "org_invite_create", fmt.Sprintf("invite:%d", inv.ID), "kind=org_creation")
	acceptURL := requestBaseURL(r, h.cfg) + "/orgs/new?invite=" + url.QueryEscape(plaintext)
	h.renderOrgsInvites(w, r, i18n.Tr(r, "admin_config.invite_created"), acceptURL)
}

// ConfigOrgsInvitesRevoke handles POST /server/{adminPath}/orgs/invites/{id}/revoke
func (h *AdminHandler) ConfigOrgsInvitesRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.org_invites"), "/orgs/invites", "", "", i18n.Tr(r, "admin_config.invite_id_invalid"))
		return
	}
	if err := h.inviteService.RevokeInvite(r.Context(), id); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.org_invites"), "/orgs/invites", "", "", i18n.Tr(r, "admin_config.invite_revoke_failed"))
		return
	}
	var actorID int64
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = admin.ID
	}
	h.recordAudit(r, &actorID, "org_invite_revoke", fmt.Sprintf("invite:%d", id), "")
	http.Redirect(w, r, h.basePath()+"/orgs/invites", http.StatusFound)
}

// --------------------------------------------------------------------------
// Admin-initiated Org Creation (PART 35 admin_only mode)
// --------------------------------------------------------------------------

// ConfigOrgsCreate handles GET /server/{adminPath}/orgs/create
func (h *AdminHandler) ConfigOrgsCreate(w http.ResponseWriter, r *http.Request) {
	h.renderOrgsCreate(w, r, "", "", "", "", nil)
}

// createdOrgResult carries the just-created org's identity so renderOrgsCreate
// can show a success card with a link to it (rendered inside the trusted content
// HTML; the layout's Flash field is plain-text-escaped and cannot carry a link).
type createdOrgResult struct {
	Name  string
	Slug  string
	Owner string
}

// renderOrgsCreate renders the admin org-creation form. name/slug/owner are
// echoed back to preserve input on validation failure; errMsg carries an error;
// created (when non-nil) renders a success card (PART 35 admin_only: an
// administrator provisions an organization and assigns an existing user as its
// initial owner).
func (h *AdminHandler) renderOrgsCreate(w http.ResponseWriter, r *http.Request, name, slug, owner, errMsg string, created *createdOrgResult) {
	success := ""
	if created != nil {
		success = fmt.Sprintf(`
<div class="card" >
  <h2>Organization Created</h2>
  <p >
    %s <a href="/orgs/%s/">View organization</a>.
  </p>
</div>`,
			i18n.Trf(r, "admin_config.ui.organization_created", "name", template.HTMLEscapeString(created.Name), "owner", template.HTMLEscapeString(created.Owner)),
			template.HTMLEscapeString(created.Slug))
	}

	content := fmt.Sprintf(`
<h1 class="page-title">Create Organization</h1>%s
<div class="card">
  <p >
    Provision an organization and assign an existing user as its initial owner.
    The owner may be given by username or email.
  </p>
  <form method="POST" action="%s/orgs/create">
    <div class="form-group">
      <label>Organization Name</label>
      <input type="text" name="name" value="%s" required minlength="3" maxlength="40">
    </div>
    <div class="form-group">
      <label>Slug (optional — generated from the name when blank)</label>
      <input type="text" name="slug" value="%s" placeholder="e.g. acme-corp">
    </div>
    <div class="form-group">
      <label>Initial Owner (username or email)</label>
      <input type="text" name="owner" value="%s" required placeholder="e.g. jane or jane@caslink.test">
    </div>
    <button type="submit" class="btn btn-primary">Create Organization</button>
  </form>
</div>`,
		success,
		h.basePath(),
		template.HTMLEscapeString(name),
		template.HTMLEscapeString(slug),
		template.HTMLEscapeString(owner))
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.create_org"), "/orgs/create", template.HTML(localizeAdminHeadings(r, content)), "", errMsg)
}

// ConfigOrgsCreateAction handles POST /server/{adminPath}/orgs/create
func (h *AdminHandler) ConfigOrgsCreateAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderOrgsCreate(w, r, "", "", "", i18n.Tr(r, "admin_config.invalid_form"), nil)
		return
	}

	name := strings.TrimSpace(r.PostFormValue("name"))
	slug := strings.TrimSpace(r.PostFormValue("slug"))
	owner := strings.TrimSpace(r.PostFormValue("owner"))

	ownerUser, err := h.authService.GetUserByIdentifier(r.Context(), owner)
	if err != nil {
		h.renderOrgsCreate(w, r, name, slug, owner, i18n.Tr(r, "admin_config.user_not_found"), nil)
		return
	}

	if len(name) < 3 || len(name) > 40 {
		h.renderOrgsCreate(w, r, name, slug, owner, i18n.Tr(r, "admin_config.org_name_invalid"), nil)
		return
	}

	if err := validate.ValidateOrgSlug(slug); err != nil {
		h.renderOrgsCreate(w, r, name, slug, owner, i18n.Tr(r, "admin_config.org_slug_invalid"), nil)
		return
	}

	orgService := service.NewOrgService(h.store)

	// Enforce the target owner's per-user ownership limit (max_per_user, 0 =
	// unlimited). The admin bypasses the creation-mode gate, never the limit.
	if max := h.cfg.Server.Orgs.MaxPerUser; max > 0 {
		count, cerr := orgService.CountOwnedOrgs(r.Context(), ownerUser.ID)
		if cerr != nil {
			h.renderOrgsCreate(w, r, name, slug, owner, i18n.Tr(r, "admin_config.owner_limit_check_failed"), nil)
			return
		}
		if count >= max {
			h.renderOrgsCreate(w, r, name, slug, owner, i18n.Trf(r, "admin_config.owner_limit_reached", "max", strconv.Itoa(max)), nil)
			return
		}
	}

	org, err := orgService.CreateOrganization(r.Context(), ownerUser.ID, name, slug)
	if err != nil {
		h.renderOrgsCreate(w, r, name, slug, owner, i18n.Tr(r, "admin_config.org_create_failed"), nil)
		return
	}

	var actorID int64
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = admin.ID
	}
	h.recordAudit(r, &actorID, "org_admin_create", fmt.Sprintf("org:%d", org.ID), fmt.Sprintf("owner=%d", ownerUser.ID))

	h.renderOrgsCreate(w, r, "", "", "", "", &createdOrgResult{
		Name:  org.Name,
		Slug:  org.Slug,
		Owner: ownerUser.Username,
	})
}

// --------------------------------------------------------------------------
// User Moderation
// --------------------------------------------------------------------------

// ConfigModerationUsers handles GET /server/{adminPath}/moderation/users
func (h *AdminHandler) ConfigModerationUsers(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	users, total, err := h.userAdminService.ListUsers(r.Context(), page, 50, search)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", "", "", i18n.Tr(r, "admin_config.ui.request_failed"))
		return
	}
	var rows strings.Builder
	for _, user := range users {
		status := i18n.Tr(r, "admin.user_list.active")
		statusAction := "disable"
		actionLabel := i18n.Tr(r, "admin.user_list.suspend")
		if user.Suspended {
			status = i18n.Tr(r, "admin.user_list.suspended")
			statusAction = "enable"
			actionLabel = i18n.Tr(r, "admin.user_list.activate")
		}
		var stateAction string
		if user.Deleted {
			status = i18n.Tr(r, "users.moderation.delete_user")
		} else {
			stateAction = fmt.Sprintf(`<form method="post" action="%s/moderation/users/%d/%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-primary" type="submit">%s</button></form>`, template.HTMLEscapeString(h.basePath()), user.ID, statusAction, template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(actionLabel))
		}
		_, _ = fmt.Fprintf(&rows, `<tr>
  <td>%s</td><td>%s</td><td>%s</td>
  <td><a class="btn btn-ghost" href="%s/moderation/users/%d">%s</a>
    %s
  </td>
		</tr>`, template.HTMLEscapeString(user.Username), template.HTMLEscapeString(status), template.HTMLEscapeString(requestTimestamp(r, user.CreatedAt)), h.basePath(), user.ID, template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.view")), stateAction)
	}
	var emptyState strings.Builder
	if len(users) == 0 {
		title := i18n.Tr(r, "admin.user_list.empty")
		message := i18n.Tr(r, "admin.user_list.empty_message")
		action := i18n.Tr(r, "admin.user_list.invite_first_user")
		href := h.basePath() + "/users/invites"
		if search != "" {
			title = strings.ReplaceAll(i18n.Tr(r, "admin.user_list.no_results_for"), "{query}", search)
			message = i18n.Tr(r, "admin.user_list.no_results_message")
			action = i18n.Tr(r, "admin.user_list.clear_search")
			href = h.basePath() + "/moderation/users"
		}
		emptyState.WriteString(`<section class="empty-state" aria-labelledby="moderation-users-empty-title"><svg class="empty-state-icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path fill="currentColor" d="M12 2 2 21h20L12 2zm0 5.2 6.1 11.3H5.9L12 7.2zm-1 3.3v4h2v-4h-2zm0 5v2h2v-2h-2z"/></svg><h2 class="empty-state-title" id="moderation-users-empty-title">` + template.HTMLEscapeString(title) + `</h2><p class="empty-state-message">` + template.HTMLEscapeString(message) + `</p><a class="btn btn-secondary" href="` + template.HTMLEscapeString(href) + `">` + template.HTMLEscapeString(action) + `</a></section>`)
	}
	pageCount := (total + 49) / 50
	var pagination strings.Builder
	if pageCount > 1 && len(users) > 0 {
		for number := 1; number <= pageCount; number++ {
			href := fmt.Sprintf("%s/moderation/users?page=%d", h.basePath(), number)
			if search != "" {
				href += "&q=" + url.QueryEscape(search)
			}
			if number == page {
				_, _ = fmt.Fprintf(&pagination, `<span aria-current="page">%d</span> `, number)
			} else {
				_, _ = fmt.Fprintf(&pagination, `<a href="%s">%d</a> `, template.HTMLEscapeString(href), number)
			}
		}
	}
	paginationNav := ""
	if pagination.Len() > 0 {
		paginationNav = `<nav aria-label="` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.title")) + `">` + pagination.String() + `</nav>`
	}
	tableContent := emptyState.String()
	if len(users) > 0 {
		tableContent = `<div class="table-wrapper"><table class="data-table"><caption>` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.title")) + `</caption><thead><tr><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.username")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.status")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.created")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.actions")) + `</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div>`
	}
	content := fmt.Sprintf(`
<h1 class="page-title">%s</h1>
<div class="card">
  <form method="get" action="%s/moderation/users" role="search">
    <label for="moderation-search">%s</label>
    <input id="moderation-search" type="search" name="q" value="%s">
    <button class="btn btn-primary" type="submit">%s</button>
  </form>
  %s
  %s
</div>`, template.HTMLEscapeString(i18n.Tr(r, "admin.nav.moderation")), h.basePath(), template.HTMLEscapeString(i18n.Tr(r, "admin.user_list.search_placeholder")), template.HTMLEscapeString(search), template.HTMLEscapeString(i18n.Tr(r, "common.search")), tableContent, paginationNav)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.moderation"), "/moderation/users", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// --------------------------------------------------------------------------
// Cluster
// --------------------------------------------------------------------------

// ConfigClusterNodes handles GET /server/{adminPath}/nodes
func (h *AdminHandler) ConfigClusterNodes(w http.ResponseWriter, r *http.Request) {
	reportHTML := h.consumeClusterLeaveReport(w, r)
	pending := 0
	nodeRows := `<tr><td colspan="5">No cluster nodes have reported a heartbeat.</td></tr>`
	currentNode := "unknown"
	if name, err := os.Hostname(); err == nil && name != "" {
		currentNode = name
	}
	if h.clusterService != nil {
		if toks, err := h.clusterService.ListJoinTokens(r.Context(), 200); err == nil {
			for _, t := range toks {
				if t.Status() == "pending" {
					pending++
				}
			}
		}
		if nodes, err := h.clusterService.ListNodes(r.Context()); err == nil && len(nodes) > 0 {
			var rows strings.Builder
			for _, node := range nodes {
				uptime := commonformat.Duration(i18n.LangFromContext(r.Context()), time.Duration(max(node.UptimeSeconds, 0))*time.Second)
				rows.WriteString(`<tr><td><a href="` + template.HTMLEscapeString(h.basePath()+"/nodes/"+url.PathEscape(node.ID)) + `">` + template.HTMLEscapeString(node.Hostname) + `</a></td><td>` + template.HTMLEscapeString(node.Status) + `</td><td>` + template.HTMLEscapeString(uptime) + `</td><td>` + template.HTMLEscapeString(node.Version) + `</td><td>` + template.HTMLEscapeString(node.LastHeartbeat.UTC().Format(time.RFC3339)) + `</td></tr>`)
			}
			nodeRows = rows.String()
		}
	}
	content := fmt.Sprintf(`
<h1 class="page-title">Cluster Nodes</h1>
<div class="card">
  <h2>Current Node</h2>
  <div class="info-row"><span class="info-label">Node ID</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Cluster Status</span><span class="info-value"><span class="badge badge-blue">%s</span></span></div>
  <div class="info-row"><span class="info-label">Pending Join Tokens</span><span class="info-value">%d</span></div>
</div>
%s
%s
%s
<section class="card">
  <h2>Cluster Nodes</h2>
  <p >
    Use <a href="%s/nodes/add" >Add Node</a>
    to generate a single-use join token for a new node.
  </p>
  <table>
    <thead><tr><th>Node</th><th>Status</th><th>Uptime</th><th>Version</th><th>Last Seen</th></tr></thead>
    <tbody>
      %s
    </tbody>
  </table>
 </section>
	`, template.HTMLEscapeString(currentNode), (map[bool]string{true: "Cluster", false: "Standalone"})[h.store != nil && h.store.ClusterEnabled()], pending, reportHTML, func() string {
		if h.store != nil && h.store.ClusterEnabled() {
			return fmt.Sprintf(`<div class="card"><h2>%s</h2><p>%s</p><a class="btn btn-danger" href="%s/nodes/remove">%s</a></div>`,
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_title")),
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_security_warning")),
				template.HTMLEscapeString(h.basePath()),
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.remove_node")))
		}
		return ""
	}(), h.clusterAPIKeyPanel(r), h.basePath(), nodeRows)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.cluster"), "/nodes", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func (h *AdminHandler) consumeClusterLeaveReport(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie("caslink_cluster_leave_report")
	if err != nil || len(cookie.Value) > 8192 {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: h.basePath() + "/nodes", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	data, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return ""
	}
	compressed, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return ""
	}
	data, err = io.ReadAll(io.LimitReader(compressed, 64*1024+1))
	_ = compressed.Close()
	if err != nil || len(data) > 64*1024 {
		return ""
	}
	var report struct {
		Exported []store.ClusterExportCount     `json:"exported"`
		Excluded []service.ClusterLeaveExcluded `json:"excluded"`
	}
	if err := json.Unmarshal(data, &report); err != nil || len(report.Exported)+len(report.Excluded) == 0 {
		return ""
	}
	var rows strings.Builder
	for _, item := range report.Exported {
		rows.WriteString(`<tr><td>` + template.HTMLEscapeString(item.Table) + `</td><td>` + strconv.FormatInt(item.Rows, 10) + `</td><td>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_exported")) + `</td></tr>`)
	}
	for _, item := range report.Excluded {
		destination := "admin_config.cluster_leave_report_none"
		if item.Destination == "file" {
			destination = "admin_config.cluster_leave_report_file"
		}
		rows.WriteString(`<tr><td>` + template.HTMLEscapeString(item.Table) + `</td><td>—</td><td>` + template.HTMLEscapeString(i18n.Tr(r, destination)) + `</td></tr>`)
	}
	return `<div class="card" role="status"><h2>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_title")) + `</h2><div class="table-wrapper"><table><caption>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_caption")) + `</caption><thead><tr><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_table")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_rows")) + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_leave_report_result")) + `</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div></div>`
}

// ConfigClusterRemoveSelf removes only the current node and returns it to local storage.
func (h *AdminHandler) ConfigClusterRemoveSelf(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil || h.store == nil || !h.store.ClusterEnabled() {
		if r.Method == http.MethodGet {
			content := fmt.Sprintf(`<h1 class="page-title">%s</h1><p>%s</p>`,
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_title")),
				template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_unavailable")))
			h.adminLayout(w, r, i18n.Tr(r, "admin_config.cluster_remove_title"), "/nodes", template.HTML(localizeAdminHeadings(r, content)), "", "")
			return
		}
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		h.renderClusterRemovalConfirmation(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if r.FormValue("confirm") != "LEAVE" {
		h.redirectClusterRemovalError(w, r, "confirm")
		return
	}
	if !h.beginClusterLeave() {
		h.redirectClusterRemovalError(w, r, "in_progress")
		return
	}
	defer h.endClusterLeave()
	if !h.clusterService.BeginClusterLeave() {
		h.redirectClusterRemovalError(w, r, "in_progress")
		return
	}
	defer h.clusterService.EndClusterLeave()
	adminID := (*int64)(nil)
	if admin := h.getAdminFromSession(r); admin != nil {
		id := admin.ID
		adminID = &id
	}
	export, step, _, err := h.prepareAndRemoveClusterNode(r.Context())
	if err != nil {
		h.redirectClusterRemovalError(w, r, step)
		return
	}
	completed, err := h.clusterService.CompletePendingClusterLeave()
	if err != nil || !completed {
		h.restartAfterClusterRemoval()
		h.redirectClusterRemovalError(w, r, "local")
		return
	}
	h.recordAudit(r, adminID, "cluster.removed_self_cleanup", "cluster node", "standalone SQLite export installed")
	h.setClusterLeaveReportCookie(w, export)
	http.Redirect(w, r, h.basePath()+"/nodes", http.StatusSeeOther)
	h.restartAfterClusterRemoval()
}

func (h *AdminHandler) renderClusterRemovalConfirmation(w http.ResponseWriter, r *http.Request) {
	identity := h.clusterService.LocalIdentity()
	nodeName := strings.TrimSpace(identity.DisplayName)
	if nodeName == "" {
		nodeName, _ = os.Hostname()
	}
	if nodeName == "" {
		nodeName = identity.ID
	}
	errorMessage := ""
	switch r.URL.Query().Get("error") {
	case "confirm":
		errorMessage = i18n.Tr(r, "admin_config.cluster_remove_confirm_required")
	case "in_progress":
		errorMessage = i18n.Tr(r, "admin_config.cluster_remove_in_progress")
	case "shared":
		errorMessage = i18n.Tr(r, "admin_config.cluster_remove_failed")
	case "export", "files":
		errorMessage = i18n.Tr(r, "admin_config.cluster_remove_failed")
	case "local":
		errorMessage = i18n.Tr(r, "admin_config.cluster_config_save_failed")
	}
	content := fmt.Sprintf(`<dialog open aria-labelledby="cluster-remove-title">
<h1 class="page-title" id="cluster-remove-title">%s</h1>
%s
<p>%s</p>
<p>%s</p>
<ul><li>%s</li><li>%s</li><li>%s</li></ul>
<form method="post" action="%s/nodes/remove">
<input type="hidden" name="csrf_token" value="%s">
<label for="cluster-leave-confirm">%s</label>
<input id="cluster-leave-confirm" name="confirm" type="text" autocomplete="off" required>
<button class="btn btn-danger" type="submit">%s</button>
<a class="btn btn-secondary" href="%s/nodes">%s</a>
</form>
</dialog>`,
		template.HTMLEscapeString(i18n.Trf(r, "admin_config.cluster_remove_confirm_question", nodeName)),
		func() string {
			if errorMessage == "" {
				return ""
			}
			return `<p class="alert alert-error" role="alert">` + template.HTMLEscapeString(errorMessage) + `</p>`
		}(),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_security_warning")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_rotate_steps")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_rotate_installation")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_rotate_password")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_rotate_pgp")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_confirm_word")),
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.Tr(r, "admin_config.cluster_remove_confirm_button")),
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(i18n.Tr(r, "common.cancel")))
	h.adminLayout(w, r, i18n.Tr(r, "admin_config.cluster_remove_title"), "/nodes", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

func (h *AdminHandler) redirectClusterRemovalError(w http.ResponseWriter, r *http.Request, code string) {
	location := h.basePath() + "/nodes/remove?error=" + url.QueryEscape(code)
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// APIClusterLeave removes the authenticated node itself from shared cluster state.
func (h *AdminHandler) APIClusterLeave(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil || h.store == nil || !h.store.ClusterEnabled() {
		respondErrorCode(w, http.StatusConflict, "NOT_CLUSTERED", i18n.Tr(r, "admin_config.not_clustered"))
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	bodyReader := r.Body
	if bodyReader == nil {
		bodyReader = http.NoBody
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, bodyReader, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Confirm != "LEAVE" {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !h.beginClusterLeave() {
		respondErrorCode(w, http.StatusConflict, "LEAVE_IN_PROGRESS", i18n.Tr(r, "admin_config.cluster_remove_in_progress"))
		return
	}
	defer h.endClusterLeave()
	if !h.clusterService.BeginClusterLeave() {
		respondErrorCode(w, http.StatusConflict, "LEAVE_IN_PROGRESS", i18n.Tr(r, "admin_config.cluster_remove_in_progress"))
		return
	}
	defer h.clusterService.EndClusterLeave()
	export, step, table, err := h.prepareAndRemoveClusterNode(r.Context())
	if err != nil {
		details := map[string]string{"step": step}
		if table != "" {
			details["table"] = table
		}
		respondErrorWithDetails(w, http.StatusInternalServerError, "SERVER_ERROR", i18n.Tr(r, "admin_config.cluster_remove_failed"), details)
		return
	}
	completed, err := h.clusterService.CompletePendingClusterLeave()
	if err != nil || !completed {
		h.restartAfterClusterRemoval()
		respondErrorWithDetails(w, http.StatusInternalServerError, "SERVER_ERROR", i18n.Tr(r, "admin_config.cluster_config_save_failed"), map[string]string{"step": "local"})
		return
	}
	h.recordAudit(r, nil, "cluster.removed_self_cleanup", "cluster node", "standalone SQLite export installed")
	respondJSON(w, http.StatusOK, ClusterLeaveResponse{
		NodeID: service.ClusterNodeID(), Mode: "standalone", Exported: export.Exported, Excluded: export.Excluded,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	h.restartAfterClusterRemoval()
}

func (h *AdminHandler) prepareAndRemoveClusterNode(ctx context.Context) (service.ClusterLeaveExport, string, string, error) {
	export, err := h.clusterService.PrepareStandaloneExport(ctx)
	if err != nil {
		log.Printf("[cluster] self-removal export preparation failed: %v", err)
		var countErr *store.ClusterCountCheckError
		if errors.As(err, &countErr) {
			return service.ClusterLeaveExport{}, "count_check", countErr.Table, err
		}
		if strings.Contains(err.Error(), "read shared export files") || strings.Contains(err.Error(), "stage standalone") {
			return service.ClusterLeaveExport{}, "files", "", err
		}
		return service.ClusterLeaveExport{}, "export", "", err
	}
	if err := h.clusterService.MarkClusterLeaveRemovalStarted(); err != nil {
		_ = h.clusterService.DiscardClusterLeaveStage()
		return service.ClusterLeaveExport{}, "files", "", err
	}
	if err := h.clusterService.RemoveSelf(ctx, service.ClusterNodeID()); err != nil {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		var remaining int
		checkErr := h.store.ServerDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM srv_nodes WHERE id=?`, service.ClusterNodeID()).Scan(&remaining)
		cancelQuery()
		if checkErr == nil && remaining > 0 {
			_ = config.ClearClusterLeavePending(h.configDir)
			_ = h.clusterService.DiscardClusterLeaveStage()
		} else if h.clusterRemovalGate != nil {
			h.clusterRemovalGate()
			h.restartAfterClusterRemoval()
		}
		return service.ClusterLeaveExport{}, "shared", "", err
	}
	if h.clusterRemovalGate != nil {
		h.clusterRemovalGate()
	}
	return export, "", "", nil
}

func (h *AdminHandler) setClusterLeaveReportCookie(w http.ResponseWriter, result service.ClusterLeaveExport) {
	data, err := json.Marshal(map[string]any{
		"exported": result.Exported,
		"excluded": result.Excluded,
	})
	if err != nil {
		return
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		return
	}
	if err := writer.Close(); err != nil || compressed.Len() > 3000 {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "caslink_cluster_leave_report", Value: base64.RawURLEncoding.EncodeToString(compressed.Bytes()),
		Path: h.basePath() + "/nodes", MaxAge: 60, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (h *AdminHandler) beginClusterLeave() bool {
	h.clusterLeaveMu.Lock()
	defer h.clusterLeaveMu.Unlock()
	if h.clusterLeaveInProgress {
		return false
	}
	h.clusterLeaveInProgress = true
	return true
}

func (h *AdminHandler) endClusterLeave() {
	h.clusterLeaveMu.Lock()
	h.clusterLeaveInProgress = false
	h.clusterLeaveMu.Unlock()
}

func (h *AdminHandler) restartAfterClusterRemoval() {
	if h.restartServer != nil {
		go func() { time.Sleep(500 * time.Millisecond); h.restartServer() }()
	}
}

const clusterJoinTokenDeliveryCookie = "caslink_join_token_delivery"

// renderClusterAddPage renders the join-token page. The plaintext is supplied
// only by the one-use delivery cookie after the token-creation redirect.
func (h *AdminHandler) renderClusterAddPage(w http.ResponseWriter, r *http.Request, newToken, flash, errMsg string) {
	reveal := ""
	if newToken != "" {
		reveal = fmt.Sprintf(`
<div class="card" >
  <h2>New Join Token</h2>
  <p >
    Copy this token now — it is shown only once, is single-use, and expires in 15 minutes.
  </p>
  <pre tabindex="0" ><code>%s</code></pre>
</div>`, template.HTMLEscapeString(newToken))
	}

	rows := ""
	if h.clusterService != nil {
		toks, _ := h.clusterService.ListJoinTokens(r.Context(), 50)
		for _, t := range toks {
			badge := "badge-blue"
			statusLabel := t.Status()
			switch t.Status() {
			case "pending":
				statusLabel = i18n.Tr(r, "admin_config.ui.join_status_pending")
			case "used":
				badge = "badge-green"
				statusLabel = i18n.Tr(r, "admin_config.ui.join_status_used")
			case "expired":
				badge = "badge-gray"
				statusLabel = i18n.Tr(r, "admin_config.ui.join_status_expired")
			}
			revokeCell := `<span>—</span>`
			if t.Status() == "pending" {
				confirmJS := template.HTMLEscapeString("return confirm(" + strconv.Quote(i18n.Tr(r, "admin_config.ui.revoke_join_confirm")) + ")")
				revokeCell = fmt.Sprintf(`
          <form method="POST" action="%s/nodes/add" onsubmit="%s">
            <input type="hidden" name="action" value="revoke">
            <input type="hidden" name="token_id" value="%s">
            <button type="submit" class="btn btn-danger btn-sm">Revoke</button>
			  </form>`, h.basePath(), confirmJS, template.HTMLEscapeString(t.ID))
			}
			label := t.Label
			if label == "" {
				label = "—"
			}
			rows += fmt.Sprintf(`
      <tr>
        <td>%s</td><td>%s</td><td>%s</td>
        <td><span class="badge %s">%s</span></td>
        <td>%s</td><td>%s</td><td>%s</td>
      </tr>`,
				template.HTMLEscapeString(label),
				template.HTMLEscapeString(t.Hostname),
				template.HTMLEscapeString(t.CreatedBy),
				badge, statusLabel,
				formatTokenTime(r, &t.CreatedAt),
				formatTokenTime(r, &t.ExpiresAt),
				revokeCell,
			)
		}
	}
	if rows == "" {
		rows = `<tr><td colspan="7" >No join tokens generated yet.</td></tr>`
	}

	content := fmt.Sprintf(`
<h1 class="page-title">Add Cluster Node</h1>%s
<div class="card">
  <h2>Join This Node to a Cluster</h2>
  <form method="POST" action="%s/nodes/add/join">
    <label>Cluster base URL <input type="url" name="primary_url" required></label>
    <label>Single-use join token <input type="password" name="join_token" required autocomplete="off"></label>
    <input type="hidden" name="action" value="join">
    <button type="submit" class="btn btn-primary">Join Cluster</button>
  </form>
</div>
<div class="card">
  <h2>Generate Join Token</h2>
  <p >
    A join token authorizes a new node to join this cluster. Tokens are single-use,
    expire in 15 minutes, and are locked out from reuse for 90 days once redeemed.
    Only the token's SHA-256 hash is stored; the raw token is shown once on creation.
  </p>
  <form method="POST" action="%s/nodes/add">
    <div class="form-group">
      <label>%s</label>
      <input type="text" name="hostname" required maxlength="253" autocomplete="off">
    </div>
    <div class="form-group">
      <label>Node Label (optional)</label>
      <input type="text" name="label" placeholder="e.g. eu-west-1">
    </div>
    <input type="hidden" name="action" value="generate">
    <button type="submit" class="btn btn-primary">Generate Join Token</button>
  </form>
  <table >
    <thead><tr><th>Label</th><th>%s</th><th>Created by</th><th>Status</th><th>Created</th><th>Expires</th><th>Actions</th></tr></thead>
    <tbody>%s</tbody>
  </table>
</div>`, reveal, h.basePath(), h.basePath(), i18n.Tr(r, "admin_cluster.hostname"), i18n.Tr(r, "admin_cluster.hostname"), rows)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.add_node"), "/nodes/add", template.HTML(localizeAdminHeadings(r, content)), flash, errMsg)
}

// ConfigClusterAdd handles GET /server/{adminPath}/nodes/add
func (h *AdminHandler) ConfigClusterAdd(w http.ResponseWriter, r *http.Request) {
	flash := ""
	newToken := ""
	switch r.URL.Query().Get("status") {
	case "revoked":
		flash = i18n.Tr(r, "admin_config.join_token_revoked")
	case "joined":
		flash = i18n.Tr(r, "admin_config.cluster_config_saved")
	case "token":
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if cookie, err := r.Cookie(clusterJoinTokenDeliveryCookie); err == nil {
			newToken = cookie.Value
			http.SetCookie(w, &http.Cookie{Name: clusterJoinTokenDeliveryCookie, Value: "", Path: h.basePath() + "/nodes/add", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		}
	}
	h.renderClusterAddPage(w, r, newToken, flash, "")
}

// ConfigClusterAddAction handles POST /server/{adminPath}/nodes/add
func (h *AdminHandler) ConfigClusterAddAction(w http.ResponseWriter, r *http.Request) {
	h.configClusterAddAction(w, r, false)
}

func (h *AdminHandler) ConfigClusterJoinPageAction(w http.ResponseWriter, r *http.Request) {
	h.configClusterAddAction(w, r, true)
}

func (h *AdminHandler) configClusterAddAction(w http.ResponseWriter, r *http.Request, allowJoin bool) {
	if h.clusterService == nil {
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.invalid_request"))
		return
	}

	var adminID *int64
	if admin := h.getAdminFromSession(r); admin != nil {
		id := admin.ID
		adminID = &id
	}

	if r.FormValue("action") == "revoke" {
		tokenID := strings.TrimSpace(r.FormValue("token_id"))
		if err := h.clusterService.RevokeJoinToken(r.Context(), tokenID); err != nil {
			h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.join_token_not_found"))
			return
		}
		h.recordAudit(r, adminID, "cluster.token_revoked", "cluster join token", "join token revoked")
		http.Redirect(w, r, h.basePath()+"/nodes/add?status=revoked", http.StatusSeeOther)
		return
	}
	if r.FormValue("action") == "join" {
		if !allowJoin {
			http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
			return
		}
		if err := h.joinCluster(r); err != nil {
			h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.cluster_join_failed"))
			return
		}
		h.recordAudit(r, adminID, "cluster.node_joined", "cluster node", "node joined cluster")
		http.Redirect(w, r, h.basePath()+"/nodes/add?status=joined", http.StatusSeeOther)
		if h.restartServer != nil {
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			go func() { time.Sleep(500 * time.Millisecond); h.restartServer() }()
		}
		return
	}

	label := strings.TrimSpace(r.FormValue("label"))
	createdBy := "primary"
	if admin := h.getAdminFromSession(r); admin != nil {
		createdBy = admin.Username
	}
	hostname, err := service.ValidateJoinHostname(r.FormValue("hostname"))
	if err != nil || len([]rune(label)) > 80 {
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.join_token_request_invalid"))
		return
	}
	if h.store == nil || !h.store.ClusterEnabled() {
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	plaintext, err := h.clusterService.GenerateJoinToken(r.Context(), hostname, label, createdBy)
	if err != nil {
		h.renderClusterAddPage(w, r, "", "", i18n.Tr(r, "admin_config.join_token_failed"))
		return
	}
	h.recordAudit(r, adminID, "cluster.token_generated", "cluster join token", "join token generated (label: "+label+")")
	http.SetCookie(w, &http.Cookie{Name: clusterJoinTokenDeliveryCookie, Value: plaintext, Path: h.basePath() + "/nodes/add", MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, h.basePath()+"/nodes/add?status=token", http.StatusSeeOther)
}

func (h *AdminHandler) joinCluster(r *http.Request) error {
	rawURL := strings.TrimSpace(r.FormValue("primary_url"))
	token := strings.TrimSpace(r.FormValue("join_token"))
	base, err := url.Parse(rawURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Scheme != "https" && (base.Scheme != "http" || !strings.HasSuffix(strings.ToLower(base.Hostname()), ".onion"))) {
		return errors.New("a secure cluster URL is required")
	}
	if !strings.HasPrefix(token, "node_") || len(token) != 37 {
		return errors.New("join token format is invalid")
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return errors.New("local node identity is unavailable")
	}
	identity := h.clusterService.LocalIdentity()
	if !service.ValidNodeIdentityID(identity.ID) {
		return errors.New("set a valid node ID in Node Identity before joining")
	}
	if strings.TrimSpace(identity.DisplayName) == "" || len([]rune(identity.DisplayName)) > 80 {
		return errors.New("set a valid display name in Node Identity before joining")
	}
	if err := service.ValidateNodePublicURL(r.Context(), identity.PublicURL); err != nil {
		return fmt.Errorf("set a valid Node Identity Public URL before joining: %w", err)
	}
	endpoint := strings.TrimRight(base.String(), "/") + h.cfg.Server.APIBasePath() + "/server/" + url.PathEscape(h.adminPath) + "/nodes/join"
	requestBody, _ := json.Marshal(map[string]string{"token": token, "hostname": hostname, "version": h.version})
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(string(requestBody)))
	if err != nil {
		return errors.New("cluster URL is invalid")
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := httpretry.DoRequest(client, request, 3, time.Second)
	if err != nil {
		return errors.New("cluster server could not be reached")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return errors.New("cluster rejected this node or token")
	}
	var envelope struct {
		OK   bool                            `json:"ok"`
		Data service.ClusterBootstrapPayload `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&envelope); err != nil || !envelope.OK {
		return errors.New("cluster returned an invalid bootstrap payload")
	}
	return h.applyClusterBootstrap(r.Context(), envelope.Data, token, hostname, h.clusterService.LocalIdentity())
}

func (h *AdminHandler) applyClusterBootstrap(ctx context.Context, payload service.ClusterBootstrapPayload, token, hostname string, identity service.NodeIdentity) error {
	if payload.Cluster.ID == "" || payload.TokenID == "" && len(token) == 37 && strings.HasPrefix(token, "node_") {
		return errors.New("cluster bootstrap payload is missing its identity")
	}
	if !service.ValidNodeIdentityID(identity.ID) || strings.TrimSpace(identity.DisplayName) == "" || len([]rune(identity.DisplayName)) > 80 {
		return errors.New("local node identity is invalid")
	}
	if err := service.ValidateNodePublicURL(ctx, identity.PublicURL); err != nil {
		return fmt.Errorf("set a valid Node Identity Public URL before joining: %w", err)
	}
	hostname, err := service.ValidateJoinHostname(hostname)
	if err != nil {
		return errors.New("local node hostname is invalid; set a valid node hostname before joining")
	}
	decrypt := func(value, field string) ([]byte, error) {
		return service.DecryptClusterValue(token, value, payload.Cluster.ID, hostname, field)
	}
	sharedSecrets := make(map[string]any)
	databaseJSON, _ := json.Marshal(payload.Database)
	var database map[string]any
	_ = json.Unmarshal(databaseJSON, &database)
	delete(database, "password_encrypted")
	if payload.Database.PasswordEncrypted != "" {
		password, err := decrypt(payload.Database.PasswordEncrypted, "database.password_encrypted")
		if err != nil {
			return errors.New("database credential could not be decrypted")
		}
		setClusterSecret(sharedSecrets, "db.password", string(password))
	}
	if payload.Database.URLEncrypted != "" {
		connection, err := decrypt(payload.Database.URLEncrypted, "database.url_encrypted")
		if err != nil {
			return errors.New("database connection could not be decrypted")
		}
		setClusterSecret(sharedSecrets, "db.url", string(connection))
		delete(database, "url_encrypted")
	}
	cacheJSON, _ := json.Marshal(payload.Cache)
	var cache map[string]any
	_ = json.Unmarshal(cacheJSON, &cache)
	delete(cache, "password_encrypted")
	if payload.Cache.PasswordEncrypted != "" {
		password, err := decrypt(payload.Cache.PasswordEncrypted, "cache.password_encrypted")
		if err != nil {
			return errors.New("cache credential could not be decrypted")
		}
		setClusterSecret(sharedSecrets, "db.cache.password", string(password))
	}
	if payload.Cache.URLEncrypted != "" {
		connection, err := decrypt(payload.Cache.URLEncrypted, "cache.url_encrypted")
		if err != nil {
			return errors.New("cache connection could not be decrypted")
		}
		setClusterSecret(sharedSecrets, "db.cache.url", string(connection))
		delete(cache, "url_encrypted")
	}
	key, err := decrypt(payload.Encryption.KeyEncrypted, "encryption.key_encrypted")
	if err != nil || len(key) != 32 {
		return errors.New("cluster encryption key is invalid")
	}
	setClusterSecret(sharedSecrets, "security.encryption_key", string(key))
	setClusterSecret(sharedSecrets, "security.encryption_key_version", payload.Encryption.KeyVersion)
	tlsJSON, err := decrypt(payload.TLSFiles.Encrypted, "tls_files.encrypted")
	if err != nil {
		return errors.New("connection TLS files could not be decrypted")
	}
	var encodedTLS map[string]string
	if err := json.Unmarshal(tlsJSON, &encodedTLS); err != nil {
		return errors.New("connection TLS payload is invalid")
	}
	tlsFiles := make(map[string][]byte, len(encodedTLS))
	for name, content := range encodedTLS {
		decoded, err := config.DecodeClusterTLSFile(content)
		if err != nil {
			return errors.New("connection TLS payload is invalid")
		}
		tlsFiles[name] = decoded
	}
	databaseConfig := config.DatabaseConfig{
		Driver: payload.Database.Driver, Host: payload.Database.Host, Port: payload.Database.Port,
		Name: payload.Database.Name, Username: payload.Database.User,
		TLS: &config.DatabaseTLSConfig{Mode: payload.Database.TLS.Mode, CA: payload.Database.TLS.CA, Cert: payload.Database.TLS.Cert, Key: payload.Database.TLS.Key},
	}
	if payload.Database.PasswordEncrypted != "" {
		password, err := decrypt(payload.Database.PasswordEncrypted, "database.password_encrypted")
		if err != nil {
			return errors.New("database credential could not be decrypted")
		}
		databaseConfig.Password = string(password)
	}
	if payload.Database.URLEncrypted != "" {
		connection, err := decrypt(payload.Database.URLEncrypted, "database.url_encrypted")
		if err != nil {
			return errors.New("database connection could not be decrypted")
		}
		databaseConfig.URL = string(connection)
	}
	cacheConfig := config.CacheConfig{
		Type: payload.Cache.Type, Host: payload.Cache.Host, Port: payload.Cache.Port,
		Username: payload.Cache.User, DB: payload.Cache.DB,
		TLSSettings: &config.CacheTLSConfig{Mode: payload.Cache.TLS.Mode, CA: payload.Cache.TLS.CA, Cert: payload.Cache.TLS.Cert, Key: payload.Cache.TLS.Key},
		PoolSize:    payload.Cache.PoolSize, Timeout: payload.Cache.Timeout, KeyPrefix: payload.Cache.KeyPrefix,
		ClusterNodes: payload.Cache.ClusterNodes,
	}
	if payload.Cache.PasswordEncrypted != "" {
		password, err := decrypt(payload.Cache.PasswordEncrypted, "cache.password_encrypted")
		if err != nil {
			return errors.New("cache credential could not be decrypted")
		}
		cacheConfig.Password = string(password)
	}
	if payload.Cache.URLEncrypted != "" {
		connection, err := decrypt(payload.Cache.URLEncrypted, "cache.url_encrypted")
		if err != nil {
			return errors.New("cache connection could not be decrypted")
		}
		cacheConfig.URL = string(connection)
	}
	if h.cfg == nil || strings.TrimSpace(h.cfg.Paths.Data) == "" {
		return errors.New("joining node data directory is unavailable")
	}
	joinTempRoot := filepath.Join(h.cfg.Paths.Data, "tmp")
	if err := os.MkdirAll(joinTempRoot, 0700); err != nil {
		return errors.New("could not prepare private cluster join files")
	}
	joinTempDir, err := os.MkdirTemp(joinTempRoot, "cluster-join-")
	if err != nil {
		return errors.New("could not prepare private cluster join files")
	}
	defer func() { _ = os.RemoveAll(joinTempDir) }()
	if err := os.Chmod(joinTempDir, 0700); err != nil {
		return errors.New("could not secure private cluster join files")
	}
	for name, content := range tlsFiles {
		clean := filepath.Clean(name)
		if filepath.IsAbs(name) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return errors.New("connection TLS payload contains an invalid path")
		}
		path := filepath.Join(joinTempDir, "ssl", clean)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return errors.New("could not prepare connection TLS files")
		}
		if err := os.WriteFile(path, content, 0600); err != nil {
			return errors.New("could not prepare connection TLS files")
		}
	}
	remoteStore, err := store.OpenStoreWithResetCheck(databaseConfig, cacheConfig, joinTempDir, h.cfg.Paths.Data, h.cfg.Paths.Backup)
	if err != nil {
		return errors.New("could not connect to the cluster database and cache")
	}
	clusterSecrets, err := remoteStore.ListClusterSecrets(ctx)
	if err != nil {
		_ = remoteStore.Close()
		return errors.New("could not read shared cluster secrets")
	}
	for _, secret := range clusterSecrets {
		switch secret.Key {
		case "security.encryption_key", "db.password", "db.token", "db.url", "db.cache.password", "db.cache.url":
			continue
		}
		value, err := config.DecryptSecretValue(key, secret.ValueEnc)
		if err != nil {
			_ = remoteStore.Close()
			return errors.New("shared cluster secret could not be decrypted")
		}
		var decoded any
		if err := yaml.Unmarshal([]byte(value), &decoded); err != nil {
			_ = remoteStore.Close()
			return errors.New("shared cluster secret is invalid")
		}
		setClusterSecret(sharedSecrets, secret.Key, decoded)
	}
	remoteCluster := service.NewClusterService(remoteStore)
	configRecords, err := remoteStore.ListConfigRecords(ctx)
	if err != nil {
		_ = remoteStore.Close()
		return errors.New("could not read shared cluster configuration")
	}
	configValues := make(map[string]string, len(configRecords))
	for _, record := range configRecords {
		configValues[record.Key] = record.Value
	}
	sharedFiles, err := config.BuildClusterSharedFiles(configValues)
	if err != nil {
		_ = remoteStore.Close()
		return errors.New("shared cluster configuration is invalid")
	}
	var registerErr error
	if payload.TokenID == "" {
		remoteCluster.SetConfigDir(h.configDir)
		remoteCluster.SetDataDir(h.cfg.Paths.Data)
		registerErr = remoteCluster.RegisterAutomatedJoinedNodeWithRuntime(ctx, identity, hostname, h.version, "", h.startedAt)
	} else {
		remoteCluster.SetConfigDir(h.configDir)
		remoteCluster.SetDataDir(h.cfg.Paths.Data)
		registerErr = remoteCluster.RegisterJoinedNodeWithRuntime(ctx, payload.TokenID, identity, hostname, h.version, "", h.startedAt)
	}
	closeErr := remoteStore.Close()
	if registerErr != nil {
		if errors.Is(registerErr, service.ErrClusterNodeExists) {
			return errors.New("node ID or hostname already exists in the cluster; change Node Identity and retry with a new token")
		}
		return errors.New("could not register this node in the cluster")
	}
	if closeErr != nil {
		return errors.New("could not close the cluster database connection")
	}
	if err := config.ApplyClusterConfigurationWithDirectories(h.configDir, h.cfg.Paths.Data, database, cache, sharedSecrets, tlsFiles, sharedFiles); err != nil {
		return errors.New("could not securely save cluster configuration")
	}
	if h.restartServer != nil {
		h.restartServer()
	}
	return nil
}

// ApplyAutomatedClusterBootstrap applies a tokenless API-key bootstrap through
// the same configuration and registration path used by a manual join.
func (h *AdminHandler) ApplyAutomatedClusterBootstrap(ctx context.Context, payload service.ClusterBootstrapPayload, apiKey, hostname string) error {
	return h.applyClusterBootstrap(ctx, payload, apiKey, hostname, h.clusterService.LocalIdentity())
}

func setClusterSecret(root map[string]any, dotted string, value any) {
	parts := strings.Split(dotted, ".")
	current := root
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

// --------------------------------------------------------------------------
// Help
// --------------------------------------------------------------------------

// AdminHelp handles GET /server/{adminPath}/help
func (h *AdminHandler) AdminHelp(w http.ResponseWriter, r *http.Request) {
	content := fmt.Sprintf(`
<h1 class="page-title">Admin Help</h1>
<section class="section-card">
  <h2>Documentation</h2>
  <ul >
    <li><a href="/server/help"  target="_blank">Public Help Page</a> — User-facing help and API examples</li>
    <li><a href="/server/docs/swagger"  target="_blank">API Documentation (Swagger)</a> — Interactive REST API docs</li>
    <li><a href="/server/about"  target="_blank">About Caslink</a> — Version and feature information</li>
  </ul>
</section>
<section class="section-card">
  <h2>CLI Reference</h2>
  <pre tabindex="0">caslink --help
caslink --version
caslink --status
caslink --service start
caslink --service stop
caslink --service --install
caslink --maintenance backup
caslink --maintenance restore {file}
caslink --maintenance setup
caslink --update check
caslink --update yes</pre>
</section>
<section class="section-card">
  <h2>Server Information</h2>
  <div class="info-row"><span class="info-label">Version</span><span class="info-value">%s</span></div>
  <div class="info-row"><span class="info-label">Mode</span><span class="info-value">%s</span></div>
  <div class="info-row">
    <span class="info-label">Full Server Info</span>
    <span class="info-value"><a href="%s/info" >View →</a></span>
  </div>
</section>`,
		template.HTMLEscapeString(h.version),
		template.HTMLEscapeString(h.mode),
		h.basePath(),
	)
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.help"), "/help", template.HTML(localizeAdminHeadings(r, content)), "", "")
}

// --------------------------------------------------------------------------
// API endpoints
// --------------------------------------------------------------------------

// APIConfigSettings handles GET /api/v1/server/{adminPath}/settings
func (h *AdminHandler) APIConfigSettings(w http.ResponseWriter, r *http.Request) {
	cfg := h.cfg.Server
	jsonAdminOK(w, map[string]any{
		"settings": map[string]any{"server": map[string]any{
			"port": adminPortValue(cfg.Port, cfg.HTTPSPort), "address": cfg.Address,
			"mode": cfg.Mode, "daemonize": cfg.Daemonize, "pid_file": cfg.PIDFile,
		}},
	})
}

// APIConfigSettingsSave handles PATCH /api/v1/server/{adminPath}/settings
func (h *AdminHandler) APIConfigSettingsSave(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || body == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	serverRaw, ok := body["server"]
	if !ok || len(body) != 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.unknown_setting"))
		return
	}
	var serverBody map[string]json.RawMessage
	if err := json.Unmarshal(serverRaw, &serverBody); err != nil || serverBody == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	values := make(map[string]string, len(serverBody))
	for field, raw := range serverBody {
		key := "server." + field
		switch field {
		case "port", "address", "mode":
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			values[key] = strings.TrimSpace(value)
		case "daemonize", "pid_file":
			var value bool
			if err := json.Unmarshal(raw, &value); err != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			values[key] = strconv.FormatBool(value)
		default:
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.unknown_setting"))
			return
		}
	}
	for key, value := range values {
		switch key {
		case "server.port":
			if !validAdminSettingsPort(value) {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
		case "server.address":
			if !validAdminSettingsAddress(value) {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
		case "server.mode":
			if value != "production" && value != "development" && value != "debug" {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
		}
	}
	restartRequired := adminSettingsChanged(h.cfg.Server, values)
	for key, value := range values {
		if err := h.store.SetConfigValue(key, value, "api"); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	if err := persistAdminSettings(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	h.markRestartSettings(adminListenerRestartKeys(h.cfg.Server, values)...)
	jsonAdminOK(w, map[string]any{"saved": true, "restart_required": restartRequired})
	if restartRequired {
		h.scheduleServerRestart()
	}
}

// APIConfigBranding handles GET /api/v1/server/{adminPath}/branding
func (h *AdminHandler) APIConfigBranding(w http.ResponseWriter, r *http.Request) {
	b := h.cfg.Server.Branding
	seo := h.cfg.Server.SEO
	jsonAdminOK(w, adminBrandingResponse(b, seo))
}

func adminBrandingResponse(b config.BrandingConfig, seo config.SEOConfig) map[string]any {
	return map[string]any{
		"branding": map[string]any{"title": b.Title, "tagline": b.Tagline, "description": b.Description, "logo": b.LogoURL, "favicon": b.FaviconURL, "theme": b.DefaultTheme, "accent": b.PrimaryColor},
		"seo": map[string]any{
			"keywords": seo.Keywords, "author": seo.Author, "title_separator": seo.TitleSeparator,
			"meta_tags": seo.MetaTags, "canonical_url": seo.CanonicalURL, "noindex": seo.NoIndex,
			"opengraph":    map[string]any{"enabled": seo.OpenGraph.Enabled, "image": seo.OpenGraph.Image, "site_name": seo.OpenGraph.SiteName},
			"twitter":      map[string]any{"enabled": seo.Twitter.Enabled, "card": seo.Twitter.Card, "site": seo.Twitter.Site, "creator": seo.Twitter.Creator},
			"verification": map[string]any{"google": seo.Verification.Google, "bing": seo.Verification.Bing, "yandex": seo.Verification.Yandex, "baidu": seo.Verification.Baidu, "pinterest": seo.Verification.Pinterest, "facebook": seo.Verification.Facebook, "custom": seo.Verification.Custom},
			"feed":         map[string]any{"title": seo.Feed.Title},
		},
	}
}

// APIConfigBrandingSave handles PATCH /api/v1/server/{adminPath}/branding
func (h *AdminHandler) APIConfigBrandingSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&body); err != nil || body == nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	values := make(map[string]any)
	for section, raw := range body {
		if section != "branding" && section != "seo" {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_FIELD", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
			return
		}
		if err := flattenBrandingAPIValues(section, fields, values); err != nil {
			status, code := http.StatusUnprocessableEntity, "VALIDATION_FAILED"
			if strings.Contains(err.Error(), "unknown branding key") {
				status, code = http.StatusBadRequest, "INVALID_FIELD"
			}
			jsonAdminErr(w, status, code, i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	if err := validateBrandingValues(values, h.cfg.Paths.Data); err != nil {
		if strings.Contains(err.Error(), "256 KiB") {
			jsonAdminErr(w, http.StatusRequestEntityTooLarge, "IMAGE_TOO_LARGE", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	if len(values) == 0 {
		response := adminBrandingResponse(h.cfg.Server.Branding, h.cfg.Server.SEO)
		response["saved"] = true
		jsonAdminOK(w, response)
		return
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	applyBrandingValues(&h.cfg.Server.Branding, &h.cfg.Server.SEO, values)
	response := adminBrandingResponse(h.cfg.Server.Branding, h.cfg.Server.SEO)
	response["saved"] = true
	jsonAdminOK(w, response)
}

func flattenBrandingAPIValues(section string, fields map[string]json.RawMessage, result map[string]any) error {
	for name, raw := range fields {
		key := section + "." + name
		if section == "seo" && (name == "opengraph" || name == "twitter" || name == "verification" || name == "feed") {
			var nested map[string]json.RawMessage
			if err := json.Unmarshal(raw, &nested); err != nil || nested == nil {
				return errors.New("invalid nested section")
			}
			for child, childRaw := range nested {
				path := key + "." + child
				value, err := parseBrandingAPIValue(path, childRaw)
				if err != nil {
					return err
				}
				result[path] = value
			}
			continue
		}
		value, err := parseBrandingAPIValue(key, raw)
		if err != nil {
			return err
		}
		result[key] = value
	}
	return nil
}

func parseBrandingAPIValue(key string, raw json.RawMessage) (any, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("null branding value")
	}
	switch key {
	case "branding.title", "branding.tagline", "branding.description", "branding.logo", "branding.favicon", "branding.theme", "branding.accent",
		"seo.author", "seo.title_separator", "seo.canonical_url", "seo.opengraph.image", "seo.opengraph.site_name", "seo.twitter.card", "seo.twitter.site", "seo.twitter.creator",
		"seo.verification.google", "seo.verification.bing", "seo.verification.yandex", "seo.verification.baidu", "seo.verification.pinterest", "seo.verification.facebook", "seo.feed.title":
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		return value, nil
	case "seo.noindex", "seo.opengraph.enabled", "seo.twitter.enabled":
		var value bool
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		return value, nil
	case "seo.keywords":
		var value []string
		if err := json.Unmarshal(raw, &value); err != nil || value == nil {
			return nil, errors.New("invalid keywords")
		}
		return value, nil
	case "seo.meta_tags":
		var value map[string]string
		if err := json.Unmarshal(raw, &value); err != nil || value == nil {
			return nil, errors.New("invalid meta tags")
		}
		return value, nil
	case "seo.verification.custom":
		var value []map[string]string
		if err := json.Unmarshal(raw, &value); err != nil || value == nil {
			return nil, errors.New("invalid custom tags")
		}
		return value, nil
	default:
		return nil, errors.New("unknown branding key")
	}
}

func applyBrandingValues(b *config.BrandingConfig, seo *config.SEOConfig, values map[string]any) {
	for key, value := range values {
		text, _ := value.(string)
		switch key {
		case "branding.title":
			b.Title = text
		case "branding.tagline":
			b.Tagline = text
		case "branding.description":
			b.Description = text
		case "branding.logo":
			b.LogoURL = text
		case "branding.favicon":
			b.FaviconURL = text
		case "branding.theme":
			b.DefaultTheme = text
		case "branding.accent":
			b.PrimaryColor = text
		case "seo.author":
			seo.Author = text
		case "seo.title_separator":
			seo.TitleSeparator = text
		case "seo.canonical_url":
			seo.CanonicalURL = text
		case "seo.opengraph.image":
			seo.OpenGraph.Image = text
		case "seo.opengraph.site_name":
			seo.OpenGraph.SiteName = text
		case "seo.opengraph.enabled":
			seo.OpenGraph.Enabled, _ = value.(bool)
		case "seo.twitter.card":
			seo.Twitter.Card = text
		case "seo.twitter.site":
			seo.Twitter.Site = text
		case "seo.twitter.creator":
			seo.Twitter.Creator = text
		case "seo.twitter.enabled":
			seo.Twitter.Enabled, _ = value.(bool)
		case "seo.noindex":
			seo.NoIndex, _ = value.(bool)
		case "seo.keywords":
			seo.Keywords, _ = value.([]string)
		case "seo.meta_tags":
			seo.MetaTags, _ = value.(map[string]string)
		case "seo.verification.custom":
			seo.Verification.Custom, _ = value.([]map[string]string)
		case "seo.verification.google":
			seo.Verification.Google = text
		case "seo.verification.bing":
			seo.Verification.Bing = text
		case "seo.verification.yandex":
			seo.Verification.Yandex = text
		case "seo.verification.baidu":
			seo.Verification.Baidu = text
		case "seo.verification.pinterest":
			seo.Verification.Pinterest = text
		case "seo.verification.facebook":
			seo.Verification.Facebook = text
		case "seo.feed.title":
			seo.Feed.Title = text
		}
	}
}

// APIConfigInfo handles GET /api/v1/server/{adminPath}/info
func (h *AdminHandler) APIConfigInfo(w http.ResponseWriter, r *http.Request) {
	jsonAdminOK(w, map[string]any{
		"version":    h.version,
		"mode":       h.mode,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
		"cpus":       runtime.NumCPU(),
		"address":    h.cfg.Server.Address,
		"port":       h.cfg.Server.Port,
		"fqdn":       h.cfg.Server.FQDN,
		"db_driver":  h.cfg.Server.Database.Driver,
	})
}

// taskViewJSON converts an engine TaskView into the API's JSON object.
func taskViewJSON(v scheduler.TaskView) map[string]any {
	m := map[string]any{
		"id":            v.ID,
		"name":          v.Name,
		"type":          v.Type,
		"schedule":      v.Schedule,
		"enabled":       v.Enabled,
		"running":       v.Running,
		"non_skippable": v.NonSkippable,
		"last_status":   v.LastStatus,
		"last_error":    v.LastError,
		"run_count":     v.RunCount,
		"fail_count":    v.FailCount,
	}
	if !v.NextRun.IsZero() {
		m["next_run"] = v.NextRun.UTC().Format(time.RFC3339)
	}
	if !v.LastRun.IsZero() {
		m["last_run"] = v.LastRun.UTC().Format(time.RFC3339)
	}
	return m
}

// apiSchedulerErr maps engine sentinel errors to an HTTP status + API error code.
func apiSchedulerErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, scheduler.ErrTaskNotFound):
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_config.task_not_found"))
	case errors.Is(err, scheduler.ErrTaskRunning):
		jsonAdminErr(w, http.StatusConflict, "CONFLICT", i18n.Tr(r, "admin_config.task_running"))
	case errors.Is(err, scheduler.ErrTaskNotSkippable):
		jsonAdminErr(w, http.StatusForbidden, "FORBIDDEN", i18n.Tr(r, "admin_config.task_critical"))
	default:
		jsonAdminErr(w, http.StatusInternalServerError, "SERVER_ERROR", i18n.Tr(r, "admin_config.save_failed"))
	}
}

// APIConfigScheduler handles GET /api/v1/server/{adminPath}/scheduler
func (h *AdminHandler) APIConfigScheduler(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	views := h.scheduler.ListTasks(r.Context())
	tasks := make([]map[string]any, 0, len(views))
	for _, v := range views {
		tasks = append(tasks, taskViewJSON(v))
	}
	jsonAdminOK(w, map[string]any{"tasks": tasks})
}

// APIConfigSchedulerTask handles GET /api/v1/server/{adminPath}/scheduler/{id}
func (h *AdminHandler) APIConfigSchedulerTask(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	v, err := h.scheduler.TaskByID(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	jsonAdminOK(w, taskViewJSON(v))
}

// APIConfigSchedulerUpdate handles PATCH /api/v1/server/{adminPath}/scheduler/{id}.
// Only the schedule is mutable here; enabled state has dedicated routes.
func (h *AdminHandler) APIConfigSchedulerUpdate(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	id := chi.URLParam(r, "id")
	var body struct {
		Schedule *string `json:"schedule"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	if body.Schedule == nil {
		jsonAdminErr(w, http.StatusBadRequest, "BAD_REQUEST", i18n.Tr(r, "admin_config.mutable_field_required"))
		return
	}
	if err := h.updateSchedulerConfig(r.Context(), id, "schedule", *body.Schedule, "api", func() error {
		return h.scheduler.SetTaskSchedule(r.Context(), id, *body.Schedule)
	}); err != nil {
		if errors.Is(err, scheduler.ErrInvalidSchedule) {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SCHEDULE", err.Error())
			return
		}
		apiSchedulerErr(w, r, err)
		return
	}
	h.recordAudit(r, adminActorID(r), "scheduler_update", "scheduler:"+id, "schedule="+*body.Schedule)
	v, err := h.scheduler.TaskByID(r.Context(), id)
	if err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	jsonAdminOK(w, taskViewJSON(v))
}

// APIConfigSchedulerRun handles POST /api/v1/server/{adminPath}/scheduler/{id}/run
func (h *AdminHandler) APIConfigSchedulerRun(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	id := chi.URLParam(r, "id")
	if err := h.scheduler.RunNow(id); err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	h.recordAudit(r, adminActorID(r), "scheduler_run", "scheduler:"+id, "")
	jsonAdminOK(w, map[string]any{"queued": true, "id": id})
}

// APIConfigSchedulerEnable handles POST /api/v1/server/{adminPath}/scheduler/{id}/enable
func (h *AdminHandler) APIConfigSchedulerEnable(w http.ResponseWriter, r *http.Request) {
	h.apiSchedulerSetEnabled(w, r, true)
}

// APIConfigSchedulerDisable handles POST /api/v1/server/{adminPath}/scheduler/{id}/disable
func (h *AdminHandler) APIConfigSchedulerDisable(w http.ResponseWriter, r *http.Request) {
	h.apiSchedulerSetEnabled(w, r, false)
}

// apiSchedulerSetEnabled is the shared body of the enable/disable POST endpoints.
func (h *AdminHandler) apiSchedulerSetEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	id := chi.URLParam(r, "id")
	if err := h.updateSchedulerConfig(r.Context(), id, "enabled", enabled, "api", func() error {
		return h.scheduler.SetTaskEnabled(r.Context(), id, enabled)
	}); err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	action := "scheduler_disable"
	if enabled {
		action = "scheduler_enable"
	}
	h.recordAudit(r, adminActorID(r), action, "scheduler:"+id, "")
	v, err := h.scheduler.TaskByID(r.Context(), id)
	if err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	jsonAdminOK(w, taskViewJSON(v))
}

// APIConfigSchedulerHistory handles GET /api/v1/server/{adminPath}/scheduler/{id}/history
func (h *AdminHandler) APIConfigSchedulerHistory(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "MAINTENANCE", i18n.Tr(r, "admin_config.scheduler_unavailable"))
		return
	}
	id := chi.URLParam(r, "id")
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			limit = n
		}
	}
	entries, err := h.scheduler.TaskHistory(r.Context(), id, limit)
	if err != nil {
		apiSchedulerErr(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		row := map[string]any{
			"status":      e.Status,
			"error":       e.Error,
			"duration_ms": e.DurationMs,
		}
		if !e.StartedAt.IsZero() {
			row["started_at"] = e.StartedAt.UTC().Format(time.RFC3339)
		}
		if !e.FinishedAt.IsZero() {
			row["finished_at"] = e.FinishedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, row)
	}
	jsonAdminOK(w, map[string]any{"history": out})
}

// APIConfigMaintenance handles GET /api/v1/server/{adminPath}/maintenance
func (h *AdminHandler) APIConfigMaintenance(w http.ResponseWriter, r *http.Request) {
	enabled, _, _ := h.store.GetConfigValue("maintenance.enabled")
	msg, _, _ := h.store.GetConfigValue("maintenance.message")
	jsonAdminOK(w, map[string]any{
		"enabled": enabled == "true",
		"message": msg,
	})
}

// APIConfigMaintenanceSave handles PATCH /api/v1/server/{adminPath}/maintenance
func (h *AdminHandler) APIConfigMaintenanceSave(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	for k, v := range body {
		if err := h.store.SetConfigValue("maintenance."+k, v, "api"); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
			return
		}
	}
	jsonAdminOK(w, map[string]any{"saved": true})
}

// APIConfigNetworkTor handles GET /api/v1/server/{adminPath}/network/tor
func (h *AdminHandler) APIConfigNetworkTor(w http.ResponseWriter, r *http.Request) {
	h.APIConfigNetworkTorFull(w, r)
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// selectedIf returns ` selected` when cond is true (for <option> elements).
func selectedIf(cond bool) template.HTML {
	if cond {
		return " selected"
	}
	return ""
}

// checkedIf returns ` checked` when cond is true (for <input type="checkbox">).
func checkedIf(cond bool) template.HTML {
	if cond {
		return " checked"
	}
	return ""
}

// boolFormValue returns "true" if the named checkbox was present in the form,
// otherwise "false". HTML checkboxes are only included in POST data when checked.
func boolFormValue(r *http.Request, name string) string {
	if r.FormValue(name) != "" {
		return "true"
	}
	return "false"
}

func localizeAdminHeadings(r *http.Request, content string) string {
	for _, heading := range []struct{ text, key string }{
		{"Server Settings", "settings"}, {"Branding", "branding"}, {"SSL / TLS", "ssl_tls"}, {"Audit Log", "logs"},
		{"Scheduler", "scheduler"}, {"Email", "email"}, {"Logs", "logs"}, {"Backup", "backup"},
		{"Maintenance", "maintenance"}, {"Server Info", "info"}, {"Metrics", "metrics"},
		{"Authentication", "authentication"}, {"API Tokens", "api_tokens"}, {"Rate Limiting", "rate_limiting"},
		{"Firewall", "firewall"}, {"Allowlist", "allowlist"}, {"Tor", "tor"}, {"GeoIP", "geoip"},
		{"Blocklists", "blocklists"}, {"Invites", "invites"}, {"Org Invites", "org_invites"},
		{"Create Org", "create_org"}, {"Create Organization", "create_org"}, {"Organization Created", "create_org"},
		{"Server Information", "info"}, {"Backup &amp; Restore", "backup"}, {"User Moderation", "moderation"},
		{"Cluster Nodes", "cluster"}, {"Trusted IP Allowlist", "allowlist"}, {"IP/Domain Blocklists", "blocklists"},
		{"Org Creation Invites", "org_invites"}, {"Organization creation codes", "org_invites"}, {"Creation code issued", "org_invites"}, {"Add Cluster Node", "add_node"}, {"Admin Help", "help"},
		{"Moderation", "moderation"}, {"Help", "help"},
	} {
		content = strings.ReplaceAll(content, "<h1 class=\"page-title\">"+heading.text+"</h1>", "<h1 class=\"page-title\">"+i18n.Tr(r, "admin.nav."+heading.key)+"</h1>")
	}
	return localizeAdminCopy(r, content)
}

func localizeAdminCopy(r *http.Request, content string) string {
	translations := map[string]string{
		"Create organization": "admin.nav.create_org", "Slug": "pages.slug", "Owner username": "pages.owner",
		"Manage organization creation codes": "admin.nav.org_invites", "ID": "admin.user_list.id",
		"Disable organization": "admin_config.ui.disable", "Enable organization": "admin_config.ui.enable", "Delete organization": "common.delete",
		"Confirm deletion": "common.confirm", "Reason (10–500 characters)": "admin_config.ui.reason", "Label": "admin_config.ui.name",
		"Expires in days": "admin_config.ui.expires_in", "Issue code": "admin_config.ui.generate_invite",
		"Profile": "users.profile.title", "Bio": "users.profile.bio", "Role": "admin.user_detail.role",
		"Regular User":            "admin.user_detail.regular_user",
		"Back to user moderation": "admin.nav.moderation", "Active sessions": "pages.active_sessions",
		"No active sessions.": "pages.no_sessions", "Email verified": "admin.user_detail.email_verified",
		"Two-factor authentication": "admin.user_detail.totp_enabled", "Security": "users.profile.security",
		"General": "admin.settings.general", "Port": "admin.settings.port", "Address": "admin_config.ui.address", "Mode": "admin.settings.mode",
		"Production": "admin_config.ui.production", "Development": "admin_config.ui.development", "Debug": "admin_config.ui.debug", "Admin Panel": "admin_config.ui.admin_panel", "Admin Path": "admin_config.ui.admin_path",
		"Save Settings": "common.save", "Cancel": "common.cancel", "Identity": "admin_config.ui.identity", "Site Name": "admin_config.ui.site_name", "Tagline": "admin.branding.tagline",
		"Logo URL": "admin_config.ui.logo_url", "Favicon URL": "admin_config.ui.favicon_url", "Theme": "admin_config.ui.theme", "Default Theme": "admin_config.ui.default_theme",
		"Dark": "theme.dark", "Light": "theme.light", "Auto (follows OS preference)": "theme.auto", "Primary Colour (hex)": "admin_config.ui.primary_colour",
		"Save Branding": "common.save", "SSL Status": "admin_config.ui.ssl_status", "SSL Enabled": "admin_config.ui.ssl_enabled",
		"Certificate File Path": "admin_config.ui.cert_file_path", "Key File Path": "admin_config.ui.key_file_path", "Let's Encrypt": "admin.ssl.lets_encrypt",
		"Let's Encrypt Enabled": "admin_config.ui.le_enabled", "Email (for renewal notices)": "admin_config.ui.renewal_email", "Domains (one per line)": "admin_config.ui.domains",
		"Domains to obtain certificates for.": "admin_config.ui.domains_help", "Challenge Type": "admin_config.ui.challenge_type",
		"Save SSL Settings": "common.save", "HTTP-01": "admin.ssl.http01", "DNS-01": "admin_config.ui.dns01",
		"The scheduler engine is not available in this context.": "admin_config.scheduler_unavailable", "Scheduled Tasks": "admin_config.ui.scheduled_tasks",
		"Task": "admin.scheduler.task_name", "Type": "admin_config.ui.type", "Schedule": "admin.scheduler.schedule", "Last Run": "admin.scheduler.last_run",
		"Next Run": "admin.scheduler.next_run", "Enabled": "common.enabled", "Status": "admin_config.ui.status", "Actions": "common.actions",
		"Critical task — cannot be disabled": "admin_config.ui.critical_task_locked", "locked": "admin_config.ui.locked", "running": "admin_config.ui.running",
		"success": "admin_config.ui.success", "failed": "admin_config.ui.failed", "skipped": "admin_config.ui.skipped", "pending": "admin_config.ui.pending",
		"Disable": "admin_config.ui.disable", "Enable": "admin_config.ui.enable", "Run Now": "admin.scheduler.run_now",
		"Built-in scheduler (no external cron dependency). Enable/disable and run tasks on demand below. Critical tasks are locked on and cannot be disabled. Run counts and history are recorded in server.db.": "admin_config.ui.scheduler_description",
		"SMTP not configured. Email features are disabled.": "admin_config.ui.smtp_unconfigured", "Configure SMTP": "admin_config.ui.configure_smtp",
		"Sender": "admin_config.ui.sender", "From Address": "admin.email_settings.sender_email", "From Name": "admin.email_settings.sender_name",
		"SMTP Configuration": "admin_config.ui.smtp_configuration", "SMTP Host": "admin.email_settings.smtp_server", "SMTP Port": "admin.email_settings.smtp_port",
		"Username": "auth.username", "Password": "auth.password", "Leave blank to keep existing password.": "admin_config.ui.password_keep_help",
		"TLS mode": "admin.email_settings.tls_mode", "Auto": "admin_config.ui.auto", "Require STARTTLS": "admin_config.ui.require_starttls",
		"Implicit TLS": "admin_config.ui.implicit_tls", "Plain SMTP": "admin_config.ui.plain_smtp", "Save Email Settings": "common.save",
		"Send Test Email": "admin.email_settings.test_connection", "Sends a [TEST] email to your own admin address to verify SMTP actually works.": "admin_config.ui.test_email_help",
		"Log Configuration": "admin_config.ui.log_configuration", "Log Level": "admin_config.ui.log_level", "Log Format": "admin_config.ui.log_format",
		"Log Dir": "admin_config.ui.log_dir", "Log Files": "admin_config.ui.log_files", "Log files are written to the configured log directory.": "admin_config.ui.log_files_help",
		"View Audit Log →": "admin_config.ui.view_audit_log", "Failed to load audit log:": "admin_config.ui.failed_load_audit",
		"Time": "admin_config.ui.time", "Source": "admin_config.ui.source", "Actor": "admin_config.ui.actor", "Action": "admin_config.ui.action",
		"Resource": "admin_config.ui.resource", "IP": "admin_config.ui.ip", "Details": "common.details", "All admin actions are recorded in the append-only audit log.": "admin_config.ui.audit_description",
		"Manual Backup": "admin_config.ui.manual_backup", "Creates a timestamped backup of all databases to the backup directory.": "admin_config.ui.backup_help",
		"Scheduled backups run automatically via the": "admin_config.ui.scheduled_backup_help", "Create Backup Now": "admin_config.ui.create_backup_now",
		"Restore": "admin_config.ui.restore", "Restoring a backup will overwrite all current data. This action cannot be undone.": "admin_config.ui.restore_warning",
		"Web-based restore is not available for safety reasons.": "admin_config.ui.restore_help",
		"Maintenance Mode": "admin_config.ui.maintenance_mode", "When enabled, all public routes return HTTP 503 with a maintenance page. Admin panel remains accessible.": "admin_config.ui.maintenance_help",
		"Disabled (normal operation)": "admin_config.ui.maintenance_disabled", "Enabled (maintenance mode)": "admin_config.ui.maintenance_enabled",
		"Maintenance Message": "admin_config.ui.maintenance_message", "Estimated End Time (optional)": "admin_config.ui.estimated_end",
		"Save":        "common.save",
		"Application": "admin_config.ui.server_application", "Runtime": "admin_config.ui.runtime", "Database": "admin_config.ui.database",
		"Prometheus Endpoint": "admin_config.ui.prometheus_endpoint", "Prometheus metrics are available at this endpoint. Configure your scraper to collect them.": "admin_config.ui.metrics_intro",
		"Included Metric Groups": "admin_config.ui.metric_groups", "Password Policy": "admin.security.title", "Minimum Length": "admin.security.min_password_length",
		"Require uppercase letter": "admin.security.require_uppercase", "Require lowercase letter": "admin_config.ui.require_lowercase",
		"Require number": "admin.security.require_number", "Require special character": "admin.security.require_special",
		"Session": "admin_config.ui.session", "Session Timeout": "auth.session_timeout",
		"Multi-Factor Authentication": "admin_config.ui.mfa", "TOTP Issuer Name": "admin_config.ui.totp_issuer", "WebAuthn Display Name": "admin_config.ui.webauthn_display",
		"Save Auth Settings": "admin_config.ui.save_auth", "Account Lockout": "admin.security.account_lockout",
		"Soft lock attempts": "admin.security.soft_lock_attempts", "Soft lock window": "admin_config.ui.soft_lock_window", "Soft lock duration": "admin_config.ui.soft_lock_duration",
		"Hard lock attempts": "admin.security.hard_lock_attempts", "Hard lock window": "admin_config.ui.hard_lock_window", "Hard lock duration": "admin_config.ui.hard_lock_duration",
		"Permanent lock attempts": "admin_config.ui.permanent_lock_attempts", "Permanent lock window": "admin_config.ui.permanent_lock_window",
		"New Token Created": "admin_config.ui.new_token_created", "Copy this token now. It will not be shown again.": "admin_config.ui.token_created_help",
		"Revoke": "admin_config.ui.revoke", "Admin API Tokens": "admin_config.ui.admin_api_tokens",
		"Create scoped tokens for administrative API access. Store each token securely after creation.": "admin_config.ui.admin_api_tokens_help",
		"Token Name / Description": "admin_config.ui.token_name_description", "Scope": "admin_config.ui.scope", "Global": "admin_config.ui.global",
		"Read/Write": "admin_config.ui.read_write", "Read-only": "admin_config.ui.read_only", "Expires In": "admin_config.ui.expires_in",
		"Never": "admin_config.ui.never", "24 hours": "admin_config.ui.hours_24", "7 days": "admin_config.ui.days_7",
		"30 days": "admin_config.ui.hours_30_days", "1 year": "admin_config.ui.year_1", "Generate Token": "admin_config.ui.generate_token",
		"Name": "admin_config.ui.name", "Prefix": "admin_config.ui.prefix", "Created": "admin_config.ui.created", "Expires": "admin_config.ui.expires", "Last Used": "admin_config.ui.last_used",
		"Global Rate Limits": "admin_config.ui.global_rate_limits", "Requests per Minute (per IP)": "admin_config.ui.requests_per_minute",
		"Burst Size": "admin_config.ui.burst_size", "Auth Endpoint Limits": "admin_config.ui.auth_endpoint_limits",
		"Max Login Attempts per 15 min": "admin_config.ui.max_login_attempts", "Max Password Reset per Hour": "admin_config.ui.max_password_resets",
		"Save Rate Limits": "common.save", "IP Block List": "admin_config.ui.ip_block_list", "One IP or CIDR per line. Blocked IPs receive HTTP 403.": "admin_config.ui.ip_block_help",
		"Country Block List": "admin_config.ui.country_block_list", "GeoIP settings": "admin.geoip_page.title", "Save Firewall Rules": "common.save",
		"Automatic IP blocking": "admin_config.ui.automatic_ip_blocking", "Enable automatic blocking": "admin_config.ui.enable_auto_blocking",
		"Escalate repeat offenders": "admin_config.ui.escalate_repeat_offenders", "First block duration": "admin.security.first_block_duration",
		"Maximum block duration": "admin_config.ui.maximum_block_duration", "Brute force is detected at 10 failed logins from one IP in five minutes.": "admin_config.ui.brute_force_help",
		"Allowlisted IPs / CIDRs": "admin.allowlist.current_entries", "Save Allowlist": "common.save",
		"Tor Hidden Service": "admin.nav.tor", "Tor hidden service starts automatically when a Tor binary is available.": "admin_config.ui.tor_auto_start",
		"GeoIP Database": "admin.geoip_page.databases", "Database Directory": "admin_config.ui.database_directory", "Country Filtering": "admin_config.ui.country_filtering",
		"GeoIP is used as a risk signal only, never the sole access gate.": "admin_config.ui.geoip_risk_signal",
		"Deny Countries (ISO 3166-1 alpha-2, one per line)":                "admin.geoip_page.deny_countries", "Allow Countries (override deny list, one per line)": "admin.geoip_page.allow_countries",
		"Databases": "admin.geoip_page.databases", "Country database": "admin.geoip_page.database_country", "City database": "admin.geoip_page.database_city", "ASN database": "admin.geoip_page.database_asn",
		"Save GeoIP Settings": "common.save", "Blocklist Directory": "admin_config.ui.blocklist_directory", "Storage Directory": "admin_config.ui.storage_directory",
		"View the": "admin_config.ui.view_the", "Add Custom Blocklist": "admin_config.ui.add_custom_blocklist", "IP addresses": "admin_config.ui.ip_addresses", "Domains": "admin_config.ui.domains", "Mixed": "admin_config.ui.mixed",
		"Add Source": "admin.blocklists_page.add_source", "Invite Created": "admin_config.ui.invite_created_title", "Create Invite": "admin_config.ui.create_invite",
		"Email (optional — binds the invite to this address)": "admin_config.ui.invite_email",
		"1 hour": "admin.admins.1_hour", "6 hours": "admin.admins.6_hours", "48 hours": "admin.admins.48_hours",
		"Max Uses (0 = unlimited)": "admin_config.ui.max_uses", "Generate Invite": "admin_config.ui.generate_invite", "Active Invites": "admin_config.ui.active_invites",
		"Organization Created": "admin_config.ui.organization_created_title", "Provision an organization and assign an existing user as its initial owner. The owner may be given by username or email.": "admin_config.ui.org_create_help",
		"Organization Name": "admin_config.ui.organization_name", "Slug (optional — generated from the name when blank)": "admin_config.ui.organization_slug",
		"Initial Owner (username or email)": "admin_config.ui.initial_owner", "Create Organization": "admin.nav.create_org",
		"Moderation Queue": "admin_config.ui.moderation_queue", "Users flagged for review appear here.": "admin_config.ui.moderation_help",
		"User List": "admin.nav.user_list", "Flagged At": "admin_config.ui.flagged_at", "Reason": "admin_config.ui.reason",
		"Current Node": "admin_config.ui.current_node", "Cluster Nodes": "admin_config.ui.cluster_nodes", "Node": "admin_config.ui.node",
		"Version": "admin.setup.legacy_version", "Last Seen": "admin_config.ui.last_seen", "Remove this node from cluster": "admin_config.ui.remove_node",
		"Join This Node to a Cluster": "admin_config.ui.join_node", "Cluster base URL": "admin_config.ui.cluster_base_url", "Single-use join token": "admin_config.ui.single_use_token",
		"Join Cluster": "admin_config.ui.join_cluster", "Generate Join Token": "admin_config.ui.generate_join_token", "Node Label (optional)": "admin_config.ui.node_label",
		"New Join Token": "admin_config.ui.new_join_token", "Public Help Page": "admin_config.ui.public_help_page", "— User-facing help and API examples": "admin_config.ui.user_help_description",
		"API Documentation (Swagger)": "admin_config.ui.api_documentation", "— Interactive REST API docs": "admin_config.ui.interactive_api_docs",
		"About Caslink": "admin_config.ui.about_app", "— Version and feature information": "admin_config.ui.version_info", "CLI Reference": "admin_config.ui.cli_reference",
		"Server Information": "admin_config.ui.server_information", "View →": "common.view",
		"Go Version": "admin_config.ui.go_version", "OS/Arch": "admin_config.ui.os_arch", "CPUs": "admin_config.ui.cpus", "FQDN": "admin.settings.fqdn",
		"Driver": "admin_config.ui.driver", "Server DB": "admin_config.ui.server_db", "Users DB": "admin_config.ui.users_db",
		"Endpoint": "admin_config.ui.endpoint", "Authentication": "admin_config.ui.authentication", "System metrics": "admin_config.ui.system_metrics",
		"Go runtime metrics": "admin_config.ui.go_runtime_metrics", "HTTP, Database, Auth": "admin_config.ui.http_database_auth", "Always included": "admin_config.ui.always_included",
		"Prometheus-format metrics for scraping. This endpoint is internal only — restrict it with a firewall, NetworkPolicy, or reverse-proxy allowlist.": "admin_config.ui.metrics_page_help",
		"Enable metrics": "admin_config.ui.metrics_enabled", "Enable root aliases": "admin_config.ui.metrics_root_aliases",
		"Include system metrics": "admin_config.ui.system_metrics", "Include Go runtime metrics": "admin_config.ui.go_runtime_metrics",
		"Service Authentication": "admin_config.ui.metrics_service_auth", "Current values are masked. Leave a field as <code>xxxxx</code> to keep it; clear it to rotate the token, or enter an <code>mtr_</code> token with 32 base62 characters.": "admin_config.ui.metrics_tokens_help",
		"Prometheus token": "admin_config.ui.metrics_prometheus_token", "Grafana token": "admin_config.ui.metrics_grafana_token", "Loki token": "admin_config.ui.metrics_loki_token",
		"Remote Loki delivery": "admin_config.ui.metrics_loki_title", "Enable Loki forwarding": "admin_config.ui.metrics_loki_enabled",
		"Push URL": "admin_config.ui.metrics_loki_url", "Tenant ID": "admin_config.ui.metrics_loki_tenant",
		"Environment label": "admin_config.ui.metrics_loki_environment", "Forward debug logs": "admin_config.ui.metrics_loki_debug",
		"Use a full push URL ending in <code>/loki/api/v1/push</code>. HTTP is allowed only for loopback or private-network destinations. Set either a bearer token or a complete Basic-authentication pair.": "admin_config.ui.metrics_loki_help",
		"Push bearer token": "admin_config.ui.metrics_loki_push_token", "Basic-auth username": "admin_config.ui.metrics_loki_username",
		"Basic-auth password": "admin_config.ui.metrics_loki_password",
		"Allow unauthenticated access on a firewalled internal network":                                  "admin_config.ui.metrics_allow_unauthenticated",
		"Unauthenticated access is disabled by default. Never enable it on a publicly reachable server.": "admin_config.ui.metrics_unauthenticated_warning",
		"Save Metrics Settings":     "admin_config.ui.metrics_save",
		"Metric names use the":      "admin_config.ui.metric_name_prefix",
		"None (network-restricted)": "admin_config.ui.auth_none", "Bearer token required": "admin_config.ui.auth_bearer_required",
		"No users in moderation queue.": "admin_config.ui.no_moderation_users", "No admin API tokens yet. Generate one above.": "admin_config.ui.no_admin_tokens",
		"Revoke this token? Any client using it will stop working.":                                       "admin_config.ui.revoke_token_confirm",
		"Share this single-use link with the new user. It is shown only once.":                            "admin_config.ui.user_invite_link_help",
		"Share this single-use link with the user who may create an organization. It is shown only once.": "admin_config.ui.org_invite_link_help",
		"Copy this token now — it is shown only once and cannot be retrieved later.":                      "admin_config.ui.token_created_help",
		"Copy this token now — it is shown only once, is single-use, and expires in 15 minutes.":          "admin_config.ui.join_token_reveal",
		"No join tokens generated yet.": "admin_config.ui.no_join_tokens", "Revoke this join token? A node still holding it will be unable to join.": "admin_config.ui.revoke_join_confirm",
		"Tor Status": "admin_config.ui.tor_status", ".onion Address": "admin_config.ui.onion_address", "View organization": "admin_config.ui.view_organization",
		"Virtual Port": "admin_config.ui.virtual_port", "Bandwidth Rate": "admin_config.ui.bandwidth_rate", "Not Running": "admin_config.ui.not_running",
		"Tor process is unavailable.":          "admin_config.ui.tor_unavailable",
		"Leave blank to use the default path.": "admin_config.ui.default_path_help", "Allow list wins if a country appears in both lists.": "admin_config.ui.allowlist_wins",
		"Backup encryption": "admin.backup.encryption_title", "New backups are unencrypted until an encryption password is set.": "admin.backup.encryption_status_new",
		"Backup encryption is enabled. The saved password is never displayed.":                      "admin.backup.encryption_status_enabled",
		"Compliance mode requires encrypted backups, so the encryption password cannot be removed.": "admin.backup.compliance_remove",
		"Current admin password": "admin.backup.current_admin_password", "New backup password": "admin.backup.new_backup_password",
		"Confirm new backup password": "admin.backup.confirm_new_backup_password", "Remove Encryption Password": "admin.backup.remove_encryption_password",
		"Save Encryption Password": "admin.backup.save_encryption_password", "Backup retention and hourly schedule": "admin.backup.retention_title",
		"Daily full backups to keep": "admin.backup.daily_full_to_keep", "Weekly backups to keep": "admin.backup.weekly_backups_to_keep",
		"Monthly backups to keep": "admin.backup.monthly_backups_to_keep", "Yearly backups to keep": "admin.backup.yearly_backups_to_keep",
		"Maximum total backup size (for example 10% or 50G)": "admin.backup.maximum_total_size",
		"Enable hourly incremental backups":                  "admin.backup.hourly_incremental", "Manual backup": "admin.backup.manual_title",
		"Optional archive password": "admin.backup.optional_archive_password", "Available backups": "admin.backup.available_title",
		"File": "admin.backup.file", "Bytes": "admin.backup.bytes", "Delete": "common.delete",
		"Type the backup file name to delete": "admin.backup.delete_confirm",
		"No backups available":                "admin.backup.none_available_option", "No backups are available.": "admin.backup.none_available",
		"Backup file to verify": "admin.backup.file_to_verify", "Archive password (encrypted backups)": "admin.backup.archive_password_encrypted",
		"Test Backup": "admin.backup.test_backup", "Restoring replaces the current configuration and data.": "admin.backup.restore_warning",
		"Backup file": "admin.backup.backup_file", "New scheduled-backup password (encrypted archives)": "admin.backup.new_scheduled_password",
		"Type RESTORE to confirm": "admin.backup.type_restore", "Restore Backup": "admin.backup.restore_backup",
		"Updated automatically by the": "admin_config.ui.blocklist_update_help", "Note: Adding sources here records them in the database. Restart required to apply in scheduler.": "admin_config.ui.blocklist_add_note",
		"enabled": "common.enabled", "disabled": "common.disabled", "(any)": "admin_config.ui.any",
	}
	textNode := regexp.MustCompile(`>([^<>]*)<`)
	content = textNode.ReplaceAllStringFunc(content, func(node string) string {
		if len(node) < 2 {
			return node
		}
		value := node[1 : len(node)-1]
		trimmed := strings.TrimSpace(strings.Join(strings.Fields(value), " "))
		key, ok := translations[trimmed]
		if !ok {
			phrases := make([]string, 0, len(translations))
			for phrase := range translations {
				if len(phrase) >= 18 {
					phrases = append(phrases, phrase)
				}
			}
			sort.Slice(phrases, func(i, j int) bool { return len(phrases[i]) > len(phrases[j]) })
			for _, phrase := range phrases {
				if strings.Contains(trimmed, phrase) {
					trimmed = strings.ReplaceAll(trimmed, phrase, i18n.Tr(r, translations[phrase]))
				}
			}
			if trimmed == strings.TrimSpace(strings.Join(strings.Fields(value), " ")) {
				return node
			}
			value = trimmed
			key = ""
		}
		leading := value[:len(value)-len(strings.TrimLeft(value, " \t\r\n"))]
		trailing := value[len(strings.TrimRight(value, " \t\r\n")):]
		translated := value
		if key != "" {
			translated = i18n.Tr(r, key)
		}
		return ">" + leading + template.HTMLEscapeString(translated) + trailing + "<"
	})
	attribute := regexp.MustCompile(`((?:placeholder|title|data-confirm)=")([^"]*)(")`)
	content = attribute.ReplaceAllStringFunc(content, func(attr string) string {
		parts := attribute.FindStringSubmatch(attr)
		key, ok := translations[parts[2]]
		if !ok {
			return attr
		}
		return parts[1] + template.HTMLEscapeString(i18n.Tr(r, key)) + parts[3]
	})
	return content
}
