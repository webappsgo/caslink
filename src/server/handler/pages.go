package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/microcosm-cc/bluemonday"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/server/requestprivacy"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	servertracking "github.com/webappsgo/caslink/src/server/tracking"
	apktor "github.com/webappsgo/caslink/src/tor"
	"github.com/yuin/goldmark"
)

// PagesHandler handles the public server information pages: About, Help,
// Privacy, Contact, and Terms. Content is sourced from IDEA.md / spec baked
// into the binary — never generic placeholder text.
type PagesHandler struct {
	cfg                             *config.ServerConfig
	renderer                        *tmpl.Renderer
	version                         string
	buildDate                       string
	officialSite                    string
	healthStatusProvider            func() string
	getTorManager                   func() *apktor.TorManager
	getI2PManager                   func() *i2psvc.Manager
	store                           *store.Store
	notificationService             *service.NotificationService
	securityMu                      sync.RWMutex
	installationSecret              []byte
	previousInstallationSecret      []byte
	previousInstallationSecretUntil time.Time
	emailService                    *service.EmailService
	webhookDispatcher               *notify.WebhookDispatcher
	pgpManager                      *securitykey.Manager
	contactMu                       sync.Mutex
	usedContactReview               map[string]int64
	contactCounts                   map[string][]time.Time
	contactStrikes                  map[string][]time.Time
	contactBans                     map[string]time.Time
	contactDuplicates               map[string]time.Time
	contactRouteExists              func(string) bool
	contactMetrics                  *appmetrics.Metrics
	securityLogger                  *logger.Logger
	auditService                    *service.AuditService
	captchaWarned                   bool
}

// SetHealthStatusProvider supplies a live server status for shared page chrome.
func (h *PagesHandler) SetHealthStatusProvider(provider func() string) {
	h.healthStatusProvider = provider
}

// SetSecurityStorage attaches persistent storage and the cluster-wide secret used by security reports.
func (h *PagesHandler) SetSecurityStorage(db *store.Store, installationSecret []byte) {
	h.store = db
	h.auditService = service.NewAuditService(db)
	h.notificationService = service.NewNotificationService(db)
	h.securityMu.Lock()
	h.installationSecret = append([]byte(nil), installationSecret...)
	h.securityMu.Unlock()
}

// SetInstallationSecret refreshes the cluster-wide HMAC key without replacing
// the page handler's other storage services.
func (h *PagesHandler) SetInstallationSecret(secret []byte) {
	h.securityMu.Lock()
	h.installationSecret = append([]byte(nil), secret...)
	h.securityMu.Unlock()
}

// SetPreviousInstallationSecret enables validation of in-flight security IDs
// issued before a root installation-secret rotation.
func (h *PagesHandler) SetPreviousInstallationSecret(secret []byte, until time.Time) {
	h.securityMu.Lock()
	h.previousInstallationSecret = append([]byte(nil), secret...)
	h.previousInstallationSecretUntil = until
	h.securityMu.Unlock()
}

func (h *PagesHandler) installationSecretSnapshot() []byte {
	h.securityMu.RLock()
	defer h.securityMu.RUnlock()
	return append([]byte(nil), h.installationSecret...)
}

func (h *PagesHandler) installationSecretsSnapshot() ([]byte, []byte, time.Time) {
	h.securityMu.RLock()
	defer h.securityMu.RUnlock()
	return append([]byte(nil), h.installationSecret...), append([]byte(nil), h.previousInstallationSecret...), h.previousInstallationSecretUntil
}

// SetNotificationService shares the server's notification store with public pages.
func (h *PagesHandler) SetNotificationService(notifications *service.NotificationService) {
	h.notificationService = notifications
}

// SetPGPManager attaches the project security-report encryption key manager.
func (h *PagesHandler) SetPGPManager(manager *securitykey.Manager) { h.pgpManager = manager }

// SetI2PManager connects the help page to the live eepsite status.
func (h *PagesHandler) SetI2PManager(getter func() *i2psvc.Manager) { h.getI2PManager = getter }

// SetContactRouteExists connects report URL validation to the active router.
func (h *PagesHandler) SetContactRouteExists(check func(string) bool) { h.contactRouteExists = check }

// SetContactMetrics attaches the application metrics used for contact abuse
// accounting. The reason label is constrained to the public contract.
func (h *PagesHandler) SetContactMetrics(m *appmetrics.Metrics) { h.contactMetrics = m }

// SetSecurityLogger attaches the security event log for report receipt events.
func (h *PagesHandler) SetSecurityLogger(l *logger.Logger) { h.securityLogger = l }

// SetEmailService attaches the existing SMTP service for security report notices.
func (h *PagesHandler) SetEmailService(emailService *service.EmailService) {
	h.emailService = emailService
}

func (h *PagesHandler) SetWebhookDispatcher(dispatcher *notify.WebhookDispatcher) {
	h.webhookDispatcher = dispatcher
}

// NewPagesHandler creates a PagesHandler. getTorManager is called on each
// request so the handler sees the TorManager even though it is initialised
// after setupRoutes() runs (in Start()). Pass nil to disable Tor sections.
func NewPagesHandler(cfg *config.ServerConfig, renderer *tmpl.Renderer, version, buildDate, officialSite string, getTorManager func() *apktor.TorManager) *PagesHandler {
	handler := &PagesHandler{
		cfg:               cfg,
		renderer:          renderer,
		version:           version,
		buildDate:         buildDate,
		officialSite:      officialSite,
		getTorManager:     getTorManager,
		usedContactReview: make(map[string]int64),
	}
	operatorPageRenderers.Store(cfg, handler)
	return handler
}

func (h *PagesHandler) pageData(r *http.Request, title string, user *service.User) tmpl.Data {
	if user == nil {
		user, _ = getUserFromRequest(r)
	}
	data := notificationPageData(h.cfg, r, title, user, h.notificationService)
	data.OperatorContent = func(name string) template.HTML { return h.operatorHTML(r, name) }
	data.Version = h.version
	if h.healthStatusProvider != nil {
		data.ServerStatus = h.healthStatusProvider()
	}
	data.BuildDateTime = h.buildDate
	if parsed, err := time.Parse(time.RFC3339, h.buildDate); err == nil {
		data.BuildDateTime = requestTimestamp(r, parsed)
	} else if parsed, err := time.Parse("2006-01-02", h.buildDate); err == nil {
		data.BuildDateTime = requestTimestamp(r, parsed)
	}
	data.TorExposed = h.cfg != nil && h.cfg.Server.Tor.Expose
	if data.TorExposed && h.getTorManager != nil {
		if manager := h.getTorManager(); manager != nil && manager.IsRunning() {
			data.TorRunning = true
			data.OnionAddress = manager.OnionAddress()
		}
	}
	if h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning {
				data.I2PRunning = true
				data.I2PAddress = status.EepsiteAddress
			}
		}
	}
	return data
}

func publicTorAddress(exposed bool, address string) string {
	if !exposed {
		return ""
	}
	return address
}

func buildOnionLocation(exposed, running, onOverlay bool, address, requestPath string) string {
	address = strings.TrimSpace(address)
	if !exposed || !running || onOverlay || !strings.HasSuffix(strings.ToLower(address), ".onion") || !strings.HasPrefix(requestPath, "/") || strings.HasPrefix(requestPath, "//") {
		return ""
	}
	return "http://" + address + requestPath
}

func (h *PagesHandler) torRequest(r *http.Request) bool {
	if h.getTorManager == nil {
		return false
	}
	manager := h.getTorManager()
	if manager == nil || !manager.IsRunning() || manager.OnionAddress() == "" {
		return false
	}
	return requestHostMatches(r, manager.OnionAddress())
}

func requestHostMatches(r *http.Request, expected string) bool {
	if r == nil || expected == "" {
		return false
	}
	host := r.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if parsed, _, err := net.SplitHostPort(expected); err == nil {
		expected = parsed
	}
	return strings.EqualFold(strings.TrimSuffix(strings.Trim(host, "[]"), "."), strings.TrimSuffix(strings.Trim(expected, "[]"), "."))
}

func (h *PagesHandler) requestAuthority(r *http.Request, scheme string) string {
	if h.torRequest(r) && h.getTorManager != nil {
		if manager := h.getTorManager(); manager != nil {
			return strings.TrimSpace(manager.OnionAddress())
		}
	}
	if h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning && requestHostMatches(r, status.EepsiteAddress) {
				return strings.TrimSpace(status.EepsiteAddress)
			}
		}
	}
	return config.RequestAuthorityConfigured(r, h.cfg, h.cfg.Server.EffectivePortForProto(scheme))
}

func (h *PagesHandler) overlayRequest(r *http.Request) bool {
	if h.torRequest(r) {
		return true
	}
	host := r.Host
	if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(hostnameOnly(host), ".")), ".onion") || strings.HasSuffix(strings.ToLower(strings.TrimSuffix(hostnameOnly(host), ".")), ".i2p") {
		return true
	}
	if authority := h.requestAuthority(r, config.RequestProto(r)); authority != "" {
		host = authority
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasSuffix(host, ".i2p") {
		return true
	}
	if h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			if status := manager.Status(); status.EepsiteAddress != "" && strings.EqualFold(host, status.EepsiteAddress) {
				return true
			}
		}
	}
	return false
}

func (h *PagesHandler) trackingOutput(r *http.Request, baseURL string) (servertracking.Output, bool) {
	if h == nil || h.cfg == nil || !hasCurrentAnalyticsConsent(r, h.cfg) || h.overlayRequest(r) {
		return servertracking.Output{}, false
	}
	baseURL = strings.TrimRight(baseURL, "/")
	output, ok := servertracking.Build(h.cfg.Server.Tracking, baseURL+"/server/tracking.js")
	return output, ok
}

// TrackingJS serves the consent-gated provider script from the same origin.
func (h *PagesHandler) TrackingJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	output, ok := h.trackingOutput(r, strings.TrimRight(config.RequestBaseURL(r, h.cfg.Server.BaseURL), "/"))
	if !ok || output.Body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, output.Body)
}

func (h *PagesHandler) torResponseEmail(r *http.Request, fallback string) string {
	if h.torRequest(r) {
		return strings.TrimSpace(h.cfg.Server.Tor.ContactEmail)
	}
	return fallback
}

const caslinkGitHub = "https://github.com/webappsgo/caslink"

var operatorContentWarnings sync.Map
var operatorPageRenderers sync.Map

var operatorContactHref = regexp.MustCompile(`(?is)(<a\b[^>]*?\s+href=")([^"]*)("[^>]*>)`)
var operatorHeadingTag = regexp.MustCompile(`(?i)(</?)h([1-6])(\b[^>]*>)`)

func (h *PagesHandler) operatorConfig(name string) config.OperatorContentConfig {
	switch name {
	case "header":
		return h.cfg.Server.Branding.Content.Header
	case "about":
		return h.cfg.Server.Branding.Content.About
	case "privacy":
		return h.cfg.Server.Branding.Content.Privacy
	case "footer":
		return h.cfg.Server.Branding.Content.Footer
	case "terms":
		return h.cfg.Server.Branding.Content.Terms
	default:
		return config.OperatorContentConfig{}
	}
}

func (h *PagesHandler) operatorSource(r *http.Request, name string) (string, string, bool) {
	entry := h.operatorConfig(name)
	format := strings.ToLower(strings.TrimSpace(entry.Format))
	if format == "" {
		format = "md"
		if name == "header" || name == "footer" {
			format = "html"
		}
	}
	if format != "md" && format != "html" && format != "txt" {
		h.warnOperatorContent(name, "unknown format")
		return "", "", false
	}
	if (name == "header" || name == "footer") && format != "html" {
		h.warnOperatorContent(name, "header and footer require html format")
		return "", "", false
	}
	body, ok := resolveOperatorBody(entry.Body, i18n.LangFromContext(r.Context()))
	if !ok || strings.TrimSpace(body) == "" {
		return "", "", false
	}
	if len(body) > 256<<10 {
		h.warnOperatorContent(name, "body exceeds 256 KiB")
		return "", "", false
	}
	return h.replaceOperatorVariables(r, body), format, true
}

func resolveOperatorBody(value any, language string) (string, bool) {
	if body, ok := value.(string); ok {
		return body, true
	}
	var localized map[string]any
	switch values := value.(type) {
	case map[string]any:
		localized = values
	case map[any]any:
		localized = make(map[string]any, len(values))
		for key, item := range values {
			if text, ok := key.(string); ok {
				localized[text] = item
			}
		}
	case map[string]string:
		localized = make(map[string]any, len(values))
		for key, item := range values {
			localized[key] = item
		}
	default:
		return "", false
	}
	language = strings.ToLower(strings.TrimSpace(language))
	keys := []string{language}
	if idx := strings.IndexAny(language, "-_"); idx > 0 {
		keys = append(keys, language[:idx])
	}
	keys = append(keys, "default")
	for _, key := range keys {
		if value, exists := localized[key]; exists {
			body, ok := value.(string)
			if ok && strings.TrimSpace(body) != "" {
				return body, true
			}
		}
	}
	return "", false
}

func (h *PagesHandler) warnOperatorContent(name, reason string) {
	if _, loaded := operatorContentWarnings.LoadOrStore(name, struct{}{}); !loaded {
		log.Printf("WARN operator content branding.content.%s ignored: %s", name, reason)
	}
}

func (h *PagesHandler) replaceOperatorVariables(r *http.Request, body string) string {
	torAddress, i2pAddress := "", ""
	if h.cfg != nil && h.cfg.Server.Tor.Expose && h.getTorManager != nil {
		if manager := h.getTorManager(); manager != nil && manager.IsRunning() {
			torAddress = publicTorAddress(true, manager.OnionAddress())
		}
	}
	if h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning {
				i2pAddress = status.EepsiteAddress
			}
		}
	}
	buildDateTime := h.buildDate
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, h.buildDate); err == nil {
			buildDateTime = requestTimestamp(r, parsed)
			break
		}
	}
	return strings.NewReplacer(
		"{current_year}", strconv.Itoa(time.Now().UTC().Year()),
		"{project_name}", "caslink",
		"{project_org}", "webappsgo",
		"{project_version}", h.version,
		"{build_datetime}", buildDateTime,
		"{onion_address}", torAddress,
		"{i2p_address}", i2pAddress,
	).Replace(body)
}

func operatorAPIFormat(format string) string {
	switch format {
	case "md", "markdown":
		return "markdown"
	case "txt", "text":
		return "text"
	case "html":
		return "html"
	default:
		return "markdown"
	}
}

func (h *PagesHandler) operatorHTML(r *http.Request, name string) template.HTML {
	body, format, ok := h.operatorSource(r, name)
	if !ok {
		return ""
	}
	return h.renderOperatorContent(r, name, body, format)
}

func (h *PagesHandler) renderOperatorContent(r *http.Request, name, body, format string) template.HTML {
	var fragment string
	switch format {
	case "md":
		var rendered strings.Builder
		if err := goldmark.Convert([]byte(body), &rendered); err != nil {
			h.warnOperatorContent(name, "Markdown rendering failed")
			return ""
		}
		fragment = shiftOperatorHeadings(strings.ReplaceAll(rendered.String(), "<pre><code", "<pre tabindex=\"0\"><code"))
	case "txt":
		paragraphs := strings.Split(strings.TrimSpace(body), "\n\n")
		for _, paragraph := range paragraphs {
			if strings.TrimSpace(paragraph) != "" {
				fragment += "<p>" + template.HTMLEscapeString(strings.TrimSpace(paragraph)) + "</p>"
			}
		}
	default:
		fragment = shiftOperatorHeadings(body)
	}
	if name == "header" || name == "footer" {
		fragment = strictOperatorContentPolicy().Sanitize(fragment)
	} else {
		fragment = contentPolicy().Sanitize(fragment)
	}
	if name == "security_policy" {
		fragment = externalLinksAsText(fragment, hostnameOnly(h.requestAuthority(r, config.RequestProto(r))))
	}
	fragment = operatorContactHref.ReplaceAllStringFunc(fragment, func(anchor string) string {
		parts := operatorContactHref.FindStringSubmatch(anchor)
		if len(parts) != 4 {
			return anchor
		}
		target, err := url.Parse(html.UnescapeString(parts[2]))
		if err == nil && strings.EqualFold(strings.TrimRight(target.Path, "/"), "/server/contact") {
			prefix := parts[1][:strings.LastIndex(parts[1], `href="`)]
			return strings.TrimRight(prefix, " \t") + strings.TrimPrefix(parts[3], `"`)
		}
		return anchor
	})
	if h.overlayRequest(r) {
		fragment = overlaySafeOperatorHTML(fragment, hostnameOnly(h.requestAuthority(r, config.RequestProto(r))))
	}
	return template.HTML(fragment)
}

func shiftOperatorHeadings(fragment string) string {
	return operatorHeadingTag.ReplaceAllStringFunc(fragment, func(tag string) string {
		parts := operatorHeadingTag.FindStringSubmatch(tag)
		if len(parts) != 4 {
			return tag
		}
		level, _ := strconv.Atoi(parts[2])
		level += 2
		if level > 6 {
			level = 6
		}
		return parts[1] + "h" + strconv.Itoa(level) + parts[3]
	})
}

func contentPolicy() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("a", "img", "p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	return policy
}

func strictOperatorContentPolicy() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("a", "img", "p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	return policy
}

// caslinkFeatureCount is the number of translated About feature entries.
const caslinkFeatureCount = 10

func translatedAboutFeatures(lang string) []string {
	features := make([]string, caslinkFeatureCount)
	for n := range features {
		features[n] = i18n.T(lang, fmt.Sprintf("about.features.%d", n))
	}
	return features
}

// aboutData is the template context for the About page.
type aboutData struct {
	tmpl.Data
	Tagline         string
	Description     string
	Features        []string
	GitHubURL       string
	OfficialSite    string
	BuildDate       string
	AppVersion      string
	OperatorContent func(string) template.HTML
}

// helpSection groups a help topic with its content items.
type helpSection struct {
	Title string
	Items []helpItem
}

// helpItem holds a single help entry (question/answer or example).
type helpItem struct {
	Label   string
	Content string
	IsCode  bool
}

// helpData is the template context for the Help page.
type helpData struct {
	tmpl.Data
	Pages       []helpPageLink
	ContentHTML template.HTML
	TorEnabled  bool
	TorAddress  string
	I2PEnabled  bool
	I2PAddress  string
	APIBase     string
}

type helpPageLink struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Path        string `json:"path"`
}

// privacyData is the template context for the Privacy page.
type privacyData struct {
	tmpl.Data
	Privacy            config.PrivacyConfig
	DataCollection     string
	DataUsage          string
	DataSecurity       string
	DataCollectionHTML template.HTML
	DataUsageHTML      template.HTML
	DataSecurityHTML   template.HTML
	DPOEmail           string
	TLSActive          bool
	DataSold           bool
	CCPAOptedOut       bool
	AnalyticsEnabled   bool
	AnalyticsType      string
	PreferenceCookies  bool
	AnalyticsCookies   bool
	GeoIPEnabled       bool
	AnonymizeIPs       bool
	RetentionDays      int
	AccountsEnabled    bool
	OperatorContent    func(string) template.HTML
}

// contactData is the template context for the Contact page.
type contactData struct {
	tmpl.Data
	Sent            bool
	Name            string
	Email           string
	Subject         string
	Message         string
	Errors          []string
	SecurityMode    bool
	SecurityID      string
	TrackingID      string
	SuccessMessage  string
	CaptchaID       string
	CaptchaQuestion string
	Review          bool
	ReviewToken     string
	ReviewFields    map[string]string
	Fields          map[string]string
	Chooser         bool
	ContactType     string
	Types           []contactTypeOption
	FormToken       string
	AbuseEmail      string
	FQDN            string
	CaptchaProvider string
	CaptchaSiteKey  string
	HoneypotEnabled bool
}

type contactTypeOption struct{ Value, Label string }

// termsData is the template context for the Terms page.
type termsData struct {
	tmpl.Data
	OperatorContent func(string) template.HTML
}

type themedErrorData struct {
	tmpl.Data
	Code                      int
	Title                     string
	Message                   string
	Error                     string
	Maintenance               *maintenanceDashboardData
	MissingMaintenanceContact bool
}

type maintenanceDashboardData struct {
	Reason    string
	Since     string
	Exhausted bool
	Attempts  string
}

type healthPageData struct {
	tmpl.Data
	Project            ProjectInfo
	Status             string
	StatusClass        string
	StatusIcon         string
	StatusLabel        string
	CheckRows          []healthCheckPageRow
	PendingRestart     bool
	RestartReason      []string
	DegradedReasons    []string
	Version            string
	GoVersion          string
	Commit             string
	BuildDate          string
	BuildDateTime      string
	BuildDateDisplay   string
	Uptime             string
	UptimeDisplay      string
	Mode               string
	ClusterStatusClass string
	ClusterStatusIcon  string
	ClusterStatusLabel string
	TorStatusClass     string
	TorStatusIcon      string
	TorStatusLabel     string
	I2PStatusClass     string
	I2PStatusIcon      string
	I2PStatusLabel     string
	Timestamp          string
	TimestampDisplay   string
	Cluster            ClusterInfo
	Features           FeaturesInfo
	Checks             ChecksInfo
	Stats              StatsInfo
	Maintenance        *MaintenanceInfo
	HTTPStatus         int
}

type healthCheckPageRow struct {
	Key         string
	Label       string
	Value       string
	Status      string
	StatusClass string
	StatusIcon  string
}

func healthCheckPageRows(lang string, checks ChecksInfo) []healthCheckPageRow {
	rows := make([]healthCheckPageRow, 0, 12)
	add := func(key, value string) {
		if value == "" {
			return
		}
		class, icon := healthCheckStatusPresentation(value)
		rows = append(rows, healthCheckPageRow{
			Key: key, Label: healthCheckLabel(lang, key), Value: i18n.T(lang, "health.values."+value),
			Status: value, StatusClass: class, StatusIcon: icon,
		})
	}
	for _, check := range []struct{ key, value string }{
		{"database", checks.Database}, {"cache", checks.Cache}, {"disk", checks.Disk}, {"scheduler", checks.Scheduler},
		{"cluster", checks.Cluster}, {"config", checks.Config}, {"tor", checks.Tor}, {"i2p", checks.I2P},
	} {
		add(check.key, check.value)
	}
	values := dynamicHealthCheckValues(checks)
	for _, key := range dynamicHealthCheckNames(checks) {
		add(key, values[key])
	}
	return rows
}

func healthCheckStatusPresentation(status string) (string, string) {
	switch status {
	case "ok", "healthy":
		return "status-ok", "✅"
	case "degraded", "starting", "disabled":
		return "status-warning", "⚠️"
	default:
		return "status-error", "❌"
	}
}

func healthStatusPresentation(lang, status string) (string, string, string) {
	switch status {
	case "healthy":
		return "status-ok", "✅", i18n.T(lang, "health.all_operational")
	case "degraded":
		return "status-warning", "⚠️", i18n.T(lang, "health.degraded")
	case "restart_required":
		return "status-warning", "🔄", i18n.T(lang, "health.restart_required")
	case "maintenance":
		return "status-error", "🚧", i18n.T(lang, "health.maintenance")
	case "shutting_down":
		return "status-error", "🛑", i18n.T(lang, "health.shutting_down")
	default:
		return "status-error", "❌", i18n.T(lang, "health.unhealthy")
	}
}

func healthStatusCell(lang, status string) (string, string, string) {
	if status == "connected" {
		return "status-ok", "✅", i18n.T(lang, "health.connected")
	}
	if status == "disconnected" {
		return "status-warning", "⚠️", i18n.T(lang, "health.disconnected")
	}
	if status == "" {
		status = "disabled"
	}
	class, icon := healthCheckStatusPresentation(status)
	return class, icon, i18n.T(lang, "health.values."+status)
}

func healthBuildDate(value string) (string, string) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		parsed, err := time.Parse(layout, value)
		if err != nil {
			continue
		}
		parsed = parsed.UTC()
		return parsed.Format(time.RFC3339), parsed.Format("January 02, 2006 at 15:04:05 MST")
	}
	return value, value
}

func healthUptimeDisplay(lang, value string) string {
	var seconds int64
	units := map[byte]int64{'d': 24 * 60 * 60, 'h': 60 * 60, 'm': 60}
	for _, part := range strings.Fields(value) {
		if len(part) < 2 {
			return value
		}
		multiplier, ok := units[part[len(part)-1]]
		if !ok {
			return value
		}
		count, err := strconv.ParseInt(part[:len(part)-1], 10, 64)
		if err != nil || count < 0 {
			return value
		}
		seconds += count * multiplier
	}
	return commonformat.Duration(lang, time.Duration(seconds)*time.Second)
}

type preferencesPageData struct {
	tmpl.Data
	PreferenceCookies  bool
	AnalyticsCookies   bool
	PreferencesEnabled bool
	AnalyticsEnabled   bool
	CCPAOptOut         bool
	DataSold           bool
	Saved              bool
	Pages              []helpPageLink
}

type hubPageDefinition struct {
	Hub, Path, TitleKey, DescriptionKey string
	Order                               int
	Enabled                             func(*config.ServerConfig) bool
}

var hubPageRegistry = []hubPageDefinition{
	{Hub: "preferences", Path: "/server/preferences/sync", TitleKey: "preferences.sync_title", DescriptionKey: "preferences.sync_description", Order: 0, Enabled: func(*config.ServerConfig) bool { return true }},
	{Hub: "help", Path: "/server/help/mcp", TitleKey: "help.mcp.page_title", DescriptionKey: "help.mcp.page_intro", Order: 0, Enabled: func(*config.ServerConfig) bool { return true }},
}

func registeredHubPages(cfg *config.ServerConfig, hub, lang string) []helpPageLink {
	return registeredHubPagesFrom(hubPageRegistry, cfg, hub, lang)
}

func registeredHubPagesFrom(registry []hubPageDefinition, cfg *config.ServerConfig, hub, lang string) []helpPageLink {
	type orderedPage struct {
		page  helpPageLink
		order int
	}
	registered := make([]orderedPage, 0, len(registry))
	for _, page := range registry {
		if page.Hub != hub || page.Enabled == nil || !page.Enabled(cfg) {
			continue
		}
		registered = append(registered, orderedPage{
			page:  helpPageLink{Title: i18n.T(lang, page.TitleKey), Description: i18n.T(lang, page.DescriptionKey), Path: page.Path},
			order: page.Order,
		})
	}
	sort.SliceStable(registered, func(i, j int) bool { return registered[i].order < registered[j].order })
	pages := make([]helpPageLink, 0, len(registered))
	for _, entry := range registered {
		pages = append(pages, entry.page)
	}
	return pages
}

func RegisteredPreferencePages(cfg *config.ServerConfig, lang string) []helpPageLink {
	return registeredHubPages(cfg, "preferences", lang)
}

// RegisteredHubPageRegistries returns the enabled Help and Preferences child
// registries for composition into the server's global page registry.
func RegisteredHubPageRegistries(cfg *config.ServerConfig) ([]*routecontract.PageRegistry, error) {
	registries := []*routecontract.PageRegistry{
		routecontract.NewPageRegistry(),
		routecontract.NewPageRegistry(),
	}
	hubs := []string{"help", "preferences"}
	for index, hub := range hubs {
		for _, page := range hubPageRegistry {
			if page.Hub != hub || page.Enabled == nil || !page.Enabled(cfg) {
				continue
			}
			if err := registries[index].Add(routecontract.PageMetadata{
				Method:     http.MethodGet,
				Path:       page.Path,
				Title:      page.TitleKey,
				Summary:    page.DescriptionKey,
				Navigation: hub,
				Section:    hub,
				Order:      page.Order,
			}); err != nil {
				return nil, fmt.Errorf("register %s hub page %s: %w", hub, page.Path, err)
			}
		}
	}
	return registries, nil
}

// HubRootPageMetadata returns metadata for the rendered Help and Preferences
// hub pages registered directly in the global page registry.
func HubRootPageMetadata() []routecontract.PageMetadata {
	return []routecontract.PageMetadata{
		{Method: http.MethodGet, Path: "/server/help", Title: "help.title", Navigation: "help", Section: "help"},
		{Method: http.MethodGet, Path: "/server/preferences", Title: "preferences.title", Navigation: "preferences", Section: "preferences", Exclude: true},
	}
}

// PublicPageMetadata returns metadata for rendered public pages outside the
// Help and Preferences hubs. State-changing endpoints are deliberately absent.
func PublicPageMetadata(cfg *config.ServerConfig) []routecontract.PageMetadata {
	pages := []routecontract.PageMetadata{
		{Method: http.MethodGet, Path: "/", Title: "nav.home", Navigation: "public", Section: "home"},
		{Method: http.MethodGet, Path: "/server/about", Title: "about.title", Navigation: "public", Section: "about"},
		{Method: http.MethodGet, Path: "/server/privacy", Title: "privacy.title", Navigation: "public", Section: "privacy"},
		{Method: http.MethodGet, Path: "/server/terms", Title: "terms.title", Navigation: "public", Section: "terms"},
		{Method: http.MethodGet, Path: "/server/security", Title: "security.title", Navigation: "public", Section: "security"},
		{Method: http.MethodGet, Path: "/server/security/policy", Title: "security.policy_title", Navigation: "public", Section: "security"},
		{Method: http.MethodGet, Path: "/server/security/thanks", Title: "security.thanks_title", Navigation: "public", Section: "security"},
		{Method: http.MethodGet, Path: "/server/security/report/{tracking_id}", Title: "pages.security_report_status", Navigation: "public", Section: "security", Exclude: true},
		{Method: http.MethodGet, Path: "/server/dpo", Title: "security.dpo_title", Navigation: "public", Section: "privacy"},
		{Method: http.MethodGet, Path: "/server/healthz", Title: "health.title", Navigation: "public", Section: "health"},
		{Method: http.MethodGet, Path: "/healthz", Title: "health.title", Navigation: "public", Section: "health", MountedWhen: "healthz.root_alias"},
		{Method: http.MethodGet, Path: "/server/docs/swagger", Title: "swagger.title", Navigation: "public", Section: "documentation"},
		{Method: http.MethodGet, Path: "/server/docs/graphql", Title: "graphql.title", Navigation: "public", Section: "documentation"},
	}
	pages = append(pages, routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/federation", Title: "federation.public_title", Navigation: "public", Section: "federation"})
	if cfg != nil && cfg.Server.Pages.Contact.Enabled {
		pages = append(pages, routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/contact", Title: "contact.title", Navigation: "public", Section: "contact", Exclude: true})
	}
	return pages
}

// AuthPageMetadata returns rendered authentication pages enabled by config.
func AuthPageMetadata(_ *config.ServerConfig, _ bool) []routecontract.PageMetadata {
	pages := []routecontract.PageMetadata{
		{Method: http.MethodGet, Path: "/server/auth/login", Title: "auth.login", Navigation: "auth", Section: "login"},
		{Method: http.MethodGet, Path: "/server/auth/password/change-required", Title: "auth.login", Navigation: "auth", Section: "password"},
		{Method: http.MethodGet, Path: "/server/auth/passkey", Title: "pages.sign_in_with_passkey", Navigation: "auth", Section: "login"},
		{Method: http.MethodGet, Path: "/server/auth/invite/server/{token}", Title: "admin.admins.invite_title", Navigation: "auth", Section: "registration", Exclude: true},
		{Method: http.MethodGet, Path: "/server/auth/password/forgot", Title: "auth.reset_password", Navigation: "auth", Section: "password"},
		{Method: http.MethodGet, Path: "/server/auth/username/forgot", Title: "auth.forgot_username", Navigation: "auth", Section: "password"},
		{Method: http.MethodGet, Path: "/server/auth/password/reset/{token}", Title: "auth.set_new_password", Navigation: "auth", Section: "password"},
		{Method: http.MethodGet, Path: "/server/auth/2fa", Title: "auth.2fa_required", Navigation: "auth", Section: "two_factor"},
	}
	pages = append(pages,
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/register", Title: "auth.register", Navigation: "auth", Section: "registration"},
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/verify/{token}", Title: "auth.verify_email", Navigation: "auth", Section: "registration", Exclude: true},
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/invite/user/{token}", Title: "auth.invite_title", Navigation: "auth", Section: "registration", Exclude: true},
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/activate/{token}", Title: "auth.set_new_password", Navigation: "auth", Section: "registration", Exclude: true},
	)
	pages = append(pages,
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/external/username", Title: "auth.register", Navigation: "auth", Section: "registration", MountedWhen: routecontract.ConditionForPath("/server/auth/external/username")},
		routecontract.PageMetadata{Method: http.MethodGet, Path: "/server/auth/saml", Title: "auth.saml_choose_provider", Navigation: "auth", Section: "login", MountedWhen: routecontract.ConditionForPath("/server/auth/saml")},
	)
	return pages
}

// AdminPageMetadata returns metadata for the rendered admin pages. Redirects,
// file downloads and state-changing routes are intentionally omitted.
func AdminPageMetadata(cfg *config.ServerConfig, adminPath string) []routecontract.PageMetadata {
	adminBase := "/server/" + strings.Trim(adminPath, "/")
	if adminBase == "/server/" {
		adminBase += "administration"
	}
	pages := []struct{ path, title, section string }{
		{"/setup", "admin.setup.title", "setup"},
		{"", "Dashboard", "dashboard"},
		{"/admins", "admin.admins.title", "admins"},
		{"/users/roles", "admin.roles.title", "roles"},
		{"/users/roles/{id}", "admin.roles.title", "roles"},
		{"/{admin_username}/profile", "admin.profile.title", "profile"},
		{"/{admin_username}/profile/security", "admin.nav.security", "profile"},
		{"/{admin_username}/profile/security/totp/setup", "admin.nav.security", "profile"},
		{"/{admin_username}/profile/security/passkey/setup", "admin.nav.security", "profile"},
		{"/{admin_username}/preferences", "admin.preferences.title", "preferences"},
		{"/{admin_username}/notifications", "admin.notifications.title", "notifications"},
		{"/{admin_username}/notifications/preferences", "notifications.preferences_title", "notifications"},
		{"/settings", "admin.nav.settings", "settings"},
		{"/url", "admin.nav.settings", "settings"},
		{"/notifications", "admin.notifications.title", "notifications"},
		{"/contact", "admin.contact.title", "contact"},
		{"/announcements", "announcements.title", "announcements"},
		{"/branding", "admin.nav.branding", "branding"},
		{"/footer", "admin.operator_pages.title", "pages"},
		{"/web", "admin_config.ui.web_title", "web"},
		{"/web/robots", "admin_config.ui.web_robots_title", "web"},
		{"/web/security", "admin_config.ui.web_security_title", "web"},
		{"/web/well-known", "admin_config.ui.web_well_known_title", "web"},
		{"/privacy", "privacy.title", "privacy"},
		{"/compliance", "admin.compliance_dashboard.title", "compliance"},
		{"/compliance/breaches", "Breach Management", "compliance"},
		{"/compliance/breaches/{breach_id}", "Breach details", "compliance"},
		{"/compliance/breaches/{breach_id}/investigate", "Investigate breach", "compliance"},
		{"/tracking", "admin.tracking.title", "tracking"},
		{"/pages", "admin.operator_pages.title", "pages"},
		{"/pages/contact", "admin.operator_pages.contact", "pages"},
		{"/pages/{page:about|privacy|terms}", "admin.operator_pages.title", "pages"},
		{"/pages/help", "admin.nav.help", "pages"},
		{"/email/templates", "admin.email_templates.title", "email"},
		{"/ssl", "admin.nav.ssl_tls", "ssl"},
		{"/network", "admin.nav.network", "network"},
		{"/security", "admin.nav.security", "security"},
		{"/security/settings", "admin.nav.security", "security"},
		{"/scheduler", "admin.nav.scheduler", "scheduler"},
		{"/email", "admin.nav.email", "email"},
		{"/email/templates/{name}", "admin.email_templates.title", "email"},
		{"/logs", "admin.nav.logs", "logs"},
		{"/logs/settings", "admin.nav.logs", "logs"},
		{"/logs/security/fail2ban", "admin.logs.fail2ban.title", "logs"},
		{"/database", "admin.database_settings.title", "settings"},
		{"/logs/audit", "admin.logs.audit", "logs"},
		{"/logs/{type}", "admin.nav.logs", "logs"},
		{"/backup", "admin.nav.backup", "backup"},
		{"/maintenance", "admin.nav.maintenance", "maintenance"},
		{"/updates", "admin.nav.updates", "updates"},
		{"/info", "admin.nav.info", "info"},
		{"/metrics", "admin.nav.metrics", "metrics"},
		{"/security/auth", "admin.nav.authentication", "security"},
		{"/security/auth/oidc", "admin_auth_providers.title", "security"},
		{"/security/auth/oidc/new", "admin_auth_providers.title", "security"},
		{"/security/auth/oidc/{provider}", "admin_auth_providers.title", "security"},
		{"/security/auth/ldap", "admin_auth_providers.title", "security"},
		{"/security/auth/ldap/new", "admin_auth_providers.title", "security"},
		{"/security/auth/ldap/{provider}", "admin_auth_providers.title", "security"},
		{"/security/auth/saml", "admin_auth_providers.title", "security"},
		{"/security/auth/saml/new", "admin_auth_providers.title", "security"},
		{"/security/auth/saml/{provider}", "admin_auth_providers.title", "security"},
		{"/security/tokens", "admin.nav.api_tokens", "security"},
		{"/security/ratelimit", "admin.nav.rate_limiting", "security"},
		{"/security/firewall", "admin.nav.firewall", "security"},
		{"/security/blocked-ips", "admin.nav.firewall", "security"},
		{"/security/blocked-ips/{ip}", "admin.nav.firewall", "security"},
		{"/security/allowlist", "admin.nav.allowlist", "security"},
		{"/security/locked-accounts", "admin.nav.security", "security"},
		{"/security/keypair", "admin.security_keypair.title", "security"},
		{"/security/encryption", "admin.security_encryption.title", "security"},
		{"/security/thanks", "admin.security_thanks.title", "security"},
		{"/security/policy", "security.policy_title", "security"},
		{"/security/reports", "Security reports", "security"},
		{"/security/reports/{tracking_id}", "Security report", "security"},
		{"/network/tor", "admin.nav.tor", "network"},
		{"/network/i2p", "admin.i2p.title", "network"},
		{"/network/geoip", "admin.nav.geoip", "network"},
		{"/network/blocklists", "admin.nav.blocklists", "network"},
		{"/domains", "admin.domains.title", "domains"},
		{"/domains/{domain}", "admin.domains.title", "domains"},
		{"/users", "admin.nav.users", "users"},
		{"/users/invites", "admin.nav.invites", "users"},
		{"/orgs/{slug}/security/audit", "org_audit.title", "organizations"},
		{"/moderation/users", "admin.nav.moderation", "moderation"},
		{"/moderation/users/{id}", "admin.nav.moderation", "moderation"},
		{"/nodes", "admin.nav.cluster", "cluster"},
		{"/nodes/add", "admin.nav.add_node", "cluster"},
		{"/nodes/remove", "admin_config.cluster_remove_title", "cluster"},
		{"/nodes/settings", "admin_cluster.settings_title", "cluster"},
		{"/nodes/{node}", "admin.nav.cluster", "cluster"},
		{"/federation", "federation.admin_title", "federation"},
	}
	if cfg != nil && cfg.Server.Features.Billing.Enabled {
		pages = append(pages,
			struct{ path, title, section string }{"/billing", "billing.admin_ui.plans", "billing"},
			struct{ path, title, section string }{"/billing/plans", "billing.admin_ui.plans", "billing"},
			struct{ path, title, section string }{"/billing/providers", "billing.admin_ui.providers", "billing"},
			struct{ path, title, section string }{"/billing/invoices", "billing.invoices_title", "billing"},
			struct{ path, title, section string }{"/billing/tax-rates", "billing.admin_ui.tax_rules", "billing"},
			struct{ path, title, section string }{"/billing/webhooks", "billing.admin_ui.providers", "billing"},
			struct{ path, title, section string }{"/billing/accounts", "billing.admin_ui.customer_accounts_title", "billing"},
			struct{ path, title, section string }{"/billing/credit-notes", "billing.admin_ui.issue_credit_note", "billing"},
			struct{ path, title, section string }{"/billing/reports", "billing.admin_ui.billing_report", "billing"},
			struct{ path, title, section string }{"/billing/payment-attempts/unknown", "billing.admin_ui.unresolved_title", "billing"},
			struct{ path, title, section string }{"/billing/audit", "admin.logs.audit", "billing"},
		)
	}
	if cfg != nil && cfg.Server.Orgs.Enabled {
		pages = append(pages,
			struct{ path, title, section string }{"/moderation/orgs", "admin.nav.moderation", "moderation"},
			struct{ path, title, section string }{"/moderation/orgs/{slug}", "admin.nav.moderation", "moderation"},
		)
		if cfg.Server.Orgs.NormalizedCreationMode() != "disabled" {
			pages = append(pages, struct{ path, title, section string }{"/moderation/orgs/new", "admin.nav.create_org", "moderation"})
		}
		if cfg.Server.Orgs.NormalizedCreationMode() == "invite" {
			pages = append(pages, struct{ path, title, section string }{"/moderation/orgs/invites", "admin.nav.org_invites", "moderation"})
		}
	}
	metadata := make([]routecontract.PageMetadata, 0, len(pages))
	for _, page := range pages {
		metadata = append(metadata, routecontract.PageMetadata{
			Method: http.MethodGet, Path: adminBase + page.path, Title: page.title,
			Navigation: "admin", Section: page.section, Exclude: true,
		})
	}
	return metadata
}

type preferencesSyncData struct {
	tmpl.Data
	ExportURL  string
	ExportCode string
	Imported   bool
}

type securityPageData struct {
	tmpl.Data
	ReportURL          string
	PolicyURL          string
	ContactEmail       string
	Expires            time.Time
	SecurityContactURL string
	PGPAvailable       bool
}

type securityPolicyPageData struct {
	tmpl.Data
	Policy          template.HTML
	HasCustomPolicy bool
	ScopeHosts      []string
}

type dpoPageData struct {
	tmpl.Data
	Name  string
	Email string
}

type securityReportStatusData struct {
	tmpl.Data
	TrackingID, Status, Comment, DisclosureDate string
}

// ---- HTML handlers ----

// About renders the /server/about page.
func (h *PagesHandler) About(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	tagline := ""
	if h.cfg != nil {
		tagline = h.cfg.Server.Branding.Tagline
	}
	data := aboutData{
		Data:            h.pageData(r, i18n.T(lang, "about.title"), nil),
		Tagline:         tagline,
		Description:     i18n.T(lang, "about.description"),
		Features:        translatedAboutFeatures(lang),
		GitHubURL:       caslinkGitHub,
		OfficialSite:    h.officialSite,
		BuildDate:       h.buildDate,
		AppVersion:      h.version,
		OperatorContent: func(name string) template.HTML { return h.operatorHTML(r, name) },
	}
	h.renderer.Render(w, "template/page/server/about.tmpl", data)
}

// Home renders the public URL-shortener landing page.
func (h *PagesHandler) Home(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	allowAnonymousCreation := h.cfg != nil && h.cfg.Caslink.URL.AllowAnonymousCreation
	createdCode := r.URL.Query().Get("created")
	if !homepageShortCodePattern.MatchString(createdCode) {
		createdCode = ""
	}
	data := struct {
		tmpl.Data
		Tagline                string
		AllowAnonymousCreation bool
		CreatedShortCode       string
		CreationError          bool
	}{
		Data:                   h.pageData(r, i18n.T(lang, "nav.home"), nil),
		Tagline:                i18n.T(lang, "about.tagline"),
		AllowAnonymousCreation: allowAnonymousCreation,
		CreatedShortCode:       createdCode,
		CreationError:          r.URL.Query().Has("error"),
	}
	h.renderer.Render(w, "template/page/home.tmpl", data)
}

var homepageShortCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,50}$`)

// Help renders the /server/help page.
func (h *PagesHandler) Help(w http.ResponseWriter, r *http.Request) {
	apiBase := h.requestBaseURL(r)

	torEnabled := false
	torAddress := ""
	if h.cfg != nil && h.cfg.Server.Tor.Expose && h.getTorManager != nil {
		if tm := h.getTorManager(); tm != nil && tm.IsRunning() {
			torEnabled = true
			torAddress = publicTorAddress(true, tm.OnionAddress())
		}
	}

	data := helpData{
		Data:        h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "help.title"), nil),
		Pages:       registeredHelpPages(h.cfg, i18n.LangFromContext(r.Context())),
		TorEnabled:  torEnabled,
		TorAddress:  torAddress,
		APIBase:     apiBase,
		ContentHTML: renderHelpMarkdown(h.helpMarkdown(apiBase, i18n.LangFromContext(r.Context()))),
	}
	if h.cfg.Server.I2P.Enabled && h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning && status.EepsiteAddress != "" {
				data.I2PEnabled = true
				data.I2PAddress = status.EepsiteAddress
			}
		}
	}
	h.renderer.Render(w, "template/page/server/help.tmpl", data)
}

// buildHelpSections returns the structured help content using the real API base.
// apiBase is scheme+host (e.g. https://caslink.test); apiPath is the config-driven
// versioned API mount prefix (e.g. "/api/v1", PART 14).
func buildHelpSections(apiBase, apiPath string, languages ...string) []helpSection {
	lang := "en"
	if len(languages) > 0 && languages[0] != "" {
		lang = languages[0]
	}
	t := func(key string) string { return i18n.T(lang, key) }
	base := apiBase + apiPath
	return []helpSection{
		{Title: t("help.section.getting_started"), Items: []helpItem{
			{Label: t("help.item.create_short_link"), Content: `curl -s -X POST ` + base + `/urls \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://caslink.test/very/long/path"}'`, IsCode: true},
			{Label: t("help.item.create_custom_code"), Content: `curl -s -X POST ` + base + `/urls \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://caslink.test","custom_code":"mylink"}'`, IsCode: true},
			{Label: t("help.item.lookup_short_link"), Content: `curl -s ` + base + `/urls/mylink`, IsCode: true},
		}},
		{Title: t("help.section.authentication"), Items: []helpItem{
			{Label: t("help.item.login_session"), Content: `curl -s -X POST ` + base + `/server/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret"}'`, IsCode: true},
			{Label: t("help.item.generate_token"), Content: t("help.content.token_creation") + " " + apiBase + "/users/tokens.", IsCode: false},
		}},
		{Title: t("help.section.analytics"), Items: []helpItem{
			{Label: t("help.item.click_stats"), Content: `curl -s ` + base + `/urls/mylink/stats`, IsCode: true},
			{Label: t("help.item.tracked_data"), Content: t("help.content.tracked_data"), IsCode: false},
		}},
		{Title: t("help.section.qr_codes"), Items: []helpItem{
			{Label: t("help.item.download_qr"), Content: `curl -s ` + base + `/qr/mylink -o qr.png`, IsCode: true},
			{Label: t("help.item.request_svg"), Content: `curl -s "` + base + `/qr/mylink?format=svg" -o qr.svg`, IsCode: true},
		}},
		{Title: t("help.section.bulk_operations"), Items: []helpItem{
			{Label: t("help.item.import_csv"), Content: `curl -s -X POST ` + base + `/users/urls/import \
  -H "Authorization: Bearer <token>" \
  -F "file=@links.csv"`, IsCode: true},
			{Label: t("help.item.export_urls"), Content: `curl -s ` + base + `/users/urls/export \
  -H "Authorization: Bearer <token>" -o export.json`, IsCode: true},
		}},
		{Title: t("help.section.api_documentation"), Items: []helpItem{
			{Label: t("help.item.swagger_ui"), Content: apiBase + "/server/docs/swagger", IsCode: false},
			{Label: t("help.item.openapi_spec"), Content: base + "/server/swagger", IsCode: false},
			{Label: t("help.item.graphiql"), Content: apiBase + "/server/docs/graphql", IsCode: false},
		}},
		{Title: t("help.section.troubleshooting"), Items: []helpItem{
			{Label: t("help.item.health_check"), Content: `curl -s ` + apiBase + `/server/healthz`, IsCode: true},
			{Label: t("help.item.unauthorized"), Content: t("help.content.token_missing") + " " + apiBase + "/users/tokens.", IsCode: false},
			{Label: t("help.item.code_conflict"), Content: t("help.content.code_conflict"), IsCode: false},
			{Label: t("help.item.rate_limit"), Content: t("help.content.rate_limit"), IsCode: false},
		}},
	}
}

// Privacy renders the /server/privacy page.
func (h *PagesHandler) Privacy(w http.ResponseWriter, r *http.Request) {
	h.renderPrivacy(w, r, h.cfg.Server.Privacy.Data.Sold)
}

func (h *PagesHandler) renderPrivacy(w http.ResponseWriter, r *http.Request, dataSold bool) {
	privacy := h.cfg.Server.Privacy
	privacy.Data.Sold = dataSold
	privacy.ThirdParty.Services = privacyServicesWithTracking(privacy, h.cfg.Server.Tracking)
	consent := readConsentState(r)
	lang := i18n.LangFromContext(r.Context())
	dataCollection, dataUsage, dataSecurity := builtInPrivacyContent(lang, dataSold)
	data := privacyData{
		Data:               h.pageData(r, i18n.T(lang, "privacy.title"), nil),
		Privacy:            privacy,
		DataCollection:     dataCollection,
		DataUsage:          dataUsage,
		DataSecurity:       dataSecurity,
		DataCollectionHTML: renderBuiltInPrivacyMarkdown(dataCollection),
		DataUsageHTML:      renderBuiltInPrivacyMarkdown(dataUsage),
		DataSecurityHTML:   renderBuiltInPrivacyMarkdown(dataSecurity),
		DPOEmail:           h.cfg.Server.Contact.DPO.Email,
		TLSActive:          config.RequestProto(r) == "https",
		DataSold:           dataSold,
		CCPAOptedOut:       h.ccpaOptedOut(r),
		AnalyticsEnabled:   servertracking.Name(h.cfg.Server.Tracking.Type) != "" && h.cfg.Server.Privacy.Cookies.Analytics.Enabled,
		AnalyticsType:      servertracking.Name(h.cfg.Server.Tracking.Type),
		PreferenceCookies:  hasCurrentPreferenceConsent(r, h.cfg) && consent.Preferences,
		AnalyticsCookies:   hasCurrentPreferenceConsent(r, h.cfg) && consent.Analytics,
		GeoIPEnabled:       true,
		AnonymizeIPs:       h.cfg.Caslink.Analytics.AnonymizeIPs,
		RetentionDays:      h.cfg.Caslink.Analytics.RetentionDays,
		AccountsEnabled:    true,
		OperatorContent:    func(name string) template.HTML { return h.operatorHTML(r, name) },
	}
	data.DPOEmail = h.torResponseEmail(r, data.DPOEmail)
	h.renderer.Render(w, "template/page/server/privacy.tmpl", data)
}

func (h *PagesHandler) ccpaOptedOut(r *http.Request) bool {
	if requestprivacy.GPCOptOut(r) {
		return true
	}
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

// CCPA records the privacy-page Do Not Sell choice without JavaScript.
func (h *PagesHandler) CCPA(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Privacy.Data.Sold {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
		return
	}
	optOut := r.FormValue("choice") == "opt-out" || requestprivacy.GPCOptOut(r)
	secure := config.RequestProto(r) == "https"
	set := func(name, value string, age int) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
	if optOut {
		set("ccpa_opt_out", "true", 31536000)
		state := consentState{Essential: true, Timestamp: time.Now().Unix()}
		payload, err := json.Marshal(state)
		if err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
			return
		}
		set("cookie_consent", url.PathEscape(string(payload)), 31536000)
	} else if r.FormValue("choice") == "opt-in" && !requestprivacy.GPCOptOut(r) {
		set("ccpa_opt_out", "", -1)
	}
	http.Redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
}

func privacyServicesWithTracking(privacy config.PrivacyConfig, tracking config.TrackingConfig) []config.PrivacyThirdPartyService {
	services := append([]config.PrivacyThirdPartyService(nil), privacy.ThirdParty.Services...)
	provider := servertracking.Name(tracking.Type)
	if provider == "" {
		return services
	}
	for _, service := range services {
		if strings.EqualFold(strings.TrimSpace(service.Name), provider) || strings.EqualFold(strings.TrimSpace(service.Name), provider+" Analytics") {
			return services
		}
	}
	dataSent := "Anonymized: page views, browser type, country"
	for _, sharing := range privacy.Data.Sharing {
		if strings.EqualFold(strings.TrimSpace(sharing.Condition), "analytics") && strings.TrimSpace(sharing.Data) != "" {
			dataSent = sharing.Data
			break
		}
	}
	services = append(services, config.PrivacyThirdPartyService{Name: provider, Purpose: "Usage analytics", DataSent: dataSent})
	return services
}

func renderBuiltInPrivacyMarkdown(markdown string) template.HTML {
	var rendered strings.Builder
	paragraph := make([]string, 0)
	listOpen := false
	flushParagraph := func() {
		if len(paragraph) == 0 {
			return
		}
		text := template.HTMLEscapeString(strings.Join(paragraph, " "))
		text = renderMarkdownBold(text)
		rendered.WriteString("<p>" + text + "</p>")
		paragraph = paragraph[:0]
	}
	closeList := func() {
		if listOpen {
			rendered.WriteString("</ul>")
			listOpen = false
		}
	}
	for _, line := range strings.Split(markdown, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flushParagraph()
			closeList()
			continue
		}
		if strings.HasPrefix(line, "- ") {
			flushParagraph()
			if !listOpen {
				rendered.WriteString("<ul>")
				listOpen = true
			}
			item := template.HTMLEscapeString(strings.TrimPrefix(line, "- "))
			item = renderMarkdownBold(item)
			rendered.WriteString("<li>" + item + "</li>")
			continue
		}
		closeList()
		paragraph = append(paragraph, line)
	}
	flushParagraph()
	closeList()
	return template.HTML(rendered.String())
}

func builtInPrivacyContent(lang string, dataSold bool) (collection, usage, security string) {
	collection = i18n.T(lang, "privacy.data_collection_default")
	usageKey := "privacy.data_usage_default"
	if dataSold {
		usageKey = "privacy.data_usage_if_sold_default"
	}
	return collection, i18n.T(lang, usageKey), i18n.T(lang, "privacy.data_security_default")
}

func renderMarkdownBold(escaped string) string {
	for {
		start := strings.Index(escaped, "**")
		if start < 0 {
			return escaped
		}
		end := strings.Index(escaped[start+2:], "**")
		if end < 0 {
			return strings.ReplaceAll(escaped, "**", "")
		}
		end += start + 2
		escaped = escaped[:start] + "<strong>" + escaped[start+2:end] + "</strong>" + escaped[end+2:]
	}
}

// Preferences renders the visitor's cookie-backed preferences page.
func (h *PagesHandler) Preferences(w http.ResponseWriter, r *http.Request) {
	state := readConsentState(r)
	data := preferencesPageData{
		Data:               h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "preferences.title"), nil),
		PreferenceCookies:  hasCurrentPreferenceConsent(r, h.cfg) && state.Preferences,
		AnalyticsCookies:   hasCurrentAnalyticsConsent(r, h.cfg) && state.Analytics,
		PreferencesEnabled: h.cfg.Server.Privacy.Cookies.Preferences.Enabled,
		AnalyticsEnabled:   h.cfg.Server.Privacy.Cookies.Analytics.Enabled,
		CCPAOptOut:         h.ccpaOptedOut(r),
		DataSold:           h.cfg.Server.Privacy.Data.Sold,
		Saved:              r.URL.Query().Get("saved") == "1",
		Pages:              RegisteredPreferencePages(h.cfg, i18n.LangFromContext(r.Context())),
	}
	h.renderer.Render(w, "template/page/server/preferences.tmpl", data)
}

// SavePreferences stores guest preferences in cookies and redirects after POST.
func (h *PagesHandler) SavePreferences(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
		return
	}
	setCookie := func(name, value string, maxAge int) {
		secure := config.RequestProto(r) == "https"
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
	previousConsent := readConsentState(r)
	gpc := requestprivacy.GPCOptOut(r)
	privacyOptOut := requestprivacy.AnyOptOut(r)
	if privacyOptOut {
		if gpc && h.cfg.Server.Privacy.Data.Sold {
			setCookie("ccpa_opt_out", "true", 31536000)
		}
	}
	if r.FormValue("action") == "reset" {
		for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "caslink_build"} {
			setCookie(name, "", -1)
		}
		w.Header().Set("Clear-Site-Data", `"storage"`)
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
		return
	}
	if theme := r.FormValue("theme"); theme != "" && theme != "dark" && theme != "light" && theme != "auto" {
		r.Form.Del("theme")
	}
	themeToggle := r.FormValue("theme") != "" && (r.FormValue("action") == "theme" || len(r.Form) == 2)
	if themeToggle {
		if user, ok := getUserFromRequest(r); ok {
			if h.store == nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
				return
			}
			appearanceService := service.NewAuthService(h.store)
			prefs, err := appearanceService.GetUserAppearancePreferences(r.Context(), user.ID)
			if err != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
				return
			}
			prefs.Theme = r.FormValue("theme")
			if err := appearanceService.SaveUserAppearancePreferences(r.Context(), user.ID, prefs); err != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
				return
			}
		} else {
			setCookie("theme", r.FormValue("theme"), 31536000)
		}
		http.Redirect(w, r, safeConsentRedirect(r), http.StatusSeeOther)
		return
	}
	consentForm := r.FormValue("consent_form") == "1"
	wantsPreferences := readConsentState(r).Preferences
	if privacyOptOut {
		wantsPreferences = false
	}
	if consentForm {
		wantsPreferences = r.FormValue("consent_preferences") == "on"
	}
	if privacyOptOut {
		wantsPreferences = false
	}
	if lang := r.FormValue("lang"); lang == "automatic" {
		if wantsPreferences {
			setCookie("lang", "", -1)
		}
	} else if lang != "" {
		if !isSupported(lang) {
			lang = ""
		}
		if wantsPreferences {
			setCookie("lang", lang, 31536000)
		}
	}

	if consentForm {
		state := consentState{
			Essential:   true,
			Preferences: !privacyOptOut && h.cfg.Server.Privacy.Cookies.Preferences.Enabled && wantsPreferences,
			Analytics:   !privacyOptOut && h.cfg.Server.Privacy.Cookies.Analytics.Enabled && r.FormValue("consent_analytics") == "on",
			Timestamp:   time.Now().Unix(),
		}
		if raw, err := json.Marshal(state); err == nil {
			setCookie("cookie_consent", url.PathEscape(string(raw)), 31536000)
		}
		if (previousConsent.Preferences && !state.Preferences) || (previousConsent.Analytics && !state.Analytics) {
			setClearSiteDataHeader(w, clearSiteDataConsentWithdrawal)
		}
	}
	if consentForm && h.cfg.Server.Privacy.Data.Sold && !gpc {
		if r.FormValue("ccpa_opt_out") == "on" {
			setCookie("ccpa_opt_out", "true", 31536000)
		} else {
			setCookie("ccpa_opt_out", "", -1)
		}
	}
	if !wantsPreferences {
		http.Redirect(w, r, addQueryValue(preferenceRedirectTarget(r, "/"), "consent_required", "1"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, addQueryValue(preferenceRedirectTarget(r, "/"), "saved", "1"), http.StatusSeeOther)
}

// PreferencesSync renders the portable export and import form.
func (h *PagesHandler) PreferencesSync(w http.ResponseWriter, r *http.Request) {
	query := h.canonicalPreferences(r)
	code := base64.RawURLEncoding.EncodeToString([]byte(query.Encode()))
	data := preferencesSyncData{
		Data:       h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "preferences.sync_title"), nil),
		ExportURL:  h.requestBaseURL(r) + "/server/preferences/sync/import?" + query.Encode(),
		ExportCode: code,
		Imported:   r.URL.Query().Get("imported") == "1",
	}
	h.renderer.Render(w, "template/page/server/preferences_sync.tmpl", data)
}

// PreferencesSyncImport applies values from a shared URL, when consent allows it.
func (h *PagesHandler) PreferencesSyncImport(w http.ResponseWriter, r *http.Request) {
	values := mergePreferenceValues(r.URL.Query(), r.URL.Query().Get("code"))
	if !hasValidPreference(values) {
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
		return
	}
	if !hasCurrentPreferenceConsent(r, h.cfg) {
		http.Redirect(w, r, "/server/preferences?consent_required=1", http.StatusSeeOther)
		return
	}
	h.applyPreferenceValues(w, r, values)
	http.Redirect(w, r, "/server/preferences?imported=1", http.StatusSeeOther)
}

// PreferencesSyncPost imports a pasted URL, query string, or short code.
func (h *PagesHandler) PreferencesSyncPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/server/preferences/sync", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	if code == "" {
		http.Redirect(w, r, syncRedirectTarget(r), http.StatusSeeOther)
		return
	}
	values := mergePreferenceValues(r.Form, code)
	if !hasValidPreference(values) {
		http.Redirect(w, r, syncRedirectTarget(r), http.StatusSeeOther)
		return
	}
	if hasCurrentPreferenceConsent(r, h.cfg) {
		h.applyPreferenceValues(w, r, values)
		http.Redirect(w, r, syncRedirectTarget(r), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, addQueryValue("/server/preferences/sync", "consent_required", "1"), http.StatusSeeOther)
}

func (h *PagesHandler) canonicalPreferences(r *http.Request) url.Values {
	state := url.Values{}
	theme := h.cfg.Server.Branding.DefaultTheme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	lang := i18n.LangFromContext(r.Context())
	if hasCurrentPreferenceConsent(r, h.cfg) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
		if cookie, err := r.Cookie("lang"); err == nil && isSupported(cookie.Value) {
			lang = cookie.Value
		}
	}
	state.Set("lang", lang)
	state.Set("theme", theme)
	if hasCurrentPreferenceConsent(r, h.cfg) {
		for _, cookie := range r.Cookies() {
			if strings.HasPrefix(cookie.Name, "caslink_pref_") && len(cookie.Name) <= len("caslink_pref_")+64 && validPreferenceKey(strings.TrimPrefix(cookie.Name, "caslink_pref_")) && validPreferenceValue(cookie.Value) {
				state.Set(cookie.Name, cookie.Value)
			}
		}
	}
	return state
}

func mergePreferenceValues(direct url.Values, code string) url.Values {
	values := parsePreferenceCode(code)
	seen := 0
	keys := make([]string, 0, len(direct))
	for key := range direct {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := direct[key]
		if key == "code" || key == "redirect" || key == "csrf" || key == "csrf_token" || key == "action" {
			continue
		}
		seen++
		if seen > 32 || len(entries) == 0 || len(entries[0]) > 64 {
			continue
		}
		values[key] = append([]string(nil), entries...)
	}
	return values
}

func parsePreferenceCode(code string) url.Values {
	code = strings.TrimSpace(code)
	if len(code) > 2048 {
		return url.Values{}
	}
	if index := strings.IndexByte(code, '?'); index >= 0 {
		code = code[index+1:]
	}
	plain := strings.TrimRight(code, "=")
	if strings.Contains(plain, "=") {
		values, err := url.ParseQuery(code)
		if err != nil {
			return url.Values{}
		}
		return values
	}
	decoded, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(code)
	}
	if err != nil {
		return url.Values{}
	}
	values, err := url.ParseQuery(string(decoded))
	if err != nil {
		return url.Values{}
	}
	return values
}

func (h *PagesHandler) applyPreferenceValues(w http.ResponseWriter, r *http.Request, values url.Values) {
	setCookie := func(name, value string) {
		secure := config.RequestProto(r) == "https"
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
	if value := values.Get("theme"); value == "dark" || value == "light" || value == "auto" {
		setCookie("theme", value)
	}
	if value := values.Get("lang"); value != "" {
		if canonical, ok := canonicalLanguage(value); ok {
			setCookie("lang", canonical)
		}
	}
	for key, entries := range values {
		if strings.HasPrefix(key, "caslink_pref_") && validPreferenceKey(strings.TrimPrefix(key, "caslink_pref_")) && len(entries) > 0 && validPreferenceValue(entries[0]) {
			setCookie(key, entries[0])
		}
	}
}

func canonicalLanguage(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if isSupported(value) {
		return value, true
	}
	if base, _, ok := strings.Cut(value, "-"); ok && isSupported(base) {
		return base, true
	}
	return "", false
}

func isSupported(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, language := range i18n.SupportedLanguages() {
		if language == value {
			return true
		}
	}
	return false
}

func isPreferenceControl(key string) bool {
	switch key {
	case "code", "redirect", "csrf", "csrf_token", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	}
	return false
}

func validPreferenceKey(key string) bool {
	if len(key) == 0 || len(key) > 64 || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for _, c := range key {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func validPreferenceValue(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("_.-", c) {
			return false
		}
	}
	return true
}

func hasValidPreference(values url.Values) bool {
	for key, entries := range values {
		if len(entries) == 0 || len(entries[0]) > 64 {
			continue
		}
		value := entries[0]
		if key == "theme" && (value == "dark" || value == "light" || value == "auto") {
			return true
		}
		if key == "lang" {
			if _, ok := canonicalLanguage(value); ok {
				return true
			}
		}
		if strings.HasPrefix(key, "caslink_pref_") && validPreferenceKey(strings.TrimPrefix(key, "caslink_pref_")) && validPreferenceValue(value) {
			return true
		}
	}
	return false
}

func syncRedirectTarget(r *http.Request) string {
	return preferenceRedirectTarget(r, "/server/preferences/sync")
}

func preferenceRedirectTarget(r *http.Request, fallback string) string {
	if target := r.FormValue("redirect"); target != "" {
		if safe, ok := safePreferenceRedirect(target); ok && !isPreferencesActionRoute(safe) {
			return safe
		}
	}
	if referer := r.Header.Get("Referer"); referer != "" {
		if parsed, err := url.Parse(referer); err == nil && parsed.Host == r.Host {
			if safe, ok := safePreferenceRedirect(parsed.RequestURI()); ok && !isPreferencesActionRoute(safe) {
				return safe
			}
		}
	}
	return fallback
}

func safePreferenceRedirect(target string) (string, bool) {
	if strings.ContainsAny(target, "\\\r\n") || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return "", false
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "", false
	}
	return u.RequestURI(), true
}

func isPreferencesActionRoute(target string) bool {
	path := strings.SplitN(target, "?", 2)[0]
	return path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/preferences/sync/import"
}

func readConsentState(r *http.Request) consentState {
	state, ok := parseConsentCookie(r)
	if !ok {
		return consentState{Essential: true}
	}
	return state
}

func parseConsentCookie(r *http.Request) (consentState, bool) {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return consentState{}, false
	}
	raw, err := url.PathUnescape(cookie.Value)
	if err != nil || url.PathEscape(raw) != cookie.Value {
		return consentState{}, false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(raw)); err != nil || !bytes.Equal(compact.Bytes(), []byte(raw)) {
		return consentState{}, false
	}
	var snapshot struct {
		Essential   *bool  `json:"essential"`
		Preferences *bool  `json:"preferences"`
		Analytics   *bool  `json:"analytics"`
		Timestamp   *int64 `json:"timestamp"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil || requireJSONEOF(decoder) != nil || snapshot.Essential == nil || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || !*snapshot.Essential {
		return consentState{}, false
	}
	canonical, err := json.Marshal(snapshot)
	if err != nil || !bytes.Equal(canonical, []byte(raw)) {
		return consentState{}, false
	}
	return consentState{Essential: true, Preferences: *snapshot.Preferences, Analytics: *snapshot.Analytics, Timestamp: *snapshot.Timestamp}, true
}

func hasCurrentPreferenceConsent(r *http.Request, cfg *config.ServerConfig) bool {
	if requestprivacy.AnyOptOut(r) {
		return false
	}
	if !cfg.Server.Privacy.Cookies.Preferences.Enabled {
		return false
	}
	state := readConsentState(r)
	if !state.Preferences {
		return false
	}
	return state.Preferences
}

func hasCurrentAnalyticsConsent(r *http.Request, cfg *config.ServerConfig) bool {
	if requestprivacy.AnyOptOut(r) {
		return false
	}
	if !cfg.Server.Privacy.Cookies.Analytics.Enabled {
		return false
	}
	state := readConsentState(r)
	if !state.Analytics {
		return false
	}
	return state.Analytics
}

func addQueryValue(path, key, value string) string {
	u, err := url.Parse(path)
	if err != nil {
		return "/server/preferences"
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.RequestURI()
}

// API guest preference endpoints share the cookie-only preferences contract.
func (h *PagesHandler) APIPreferences(w http.ResponseWriter, r *http.Request) {
	state := h.canonicalPreferences(r)
	respondJSON(w, http.StatusOK, map[string]any{"theme": state.Get("theme"), "lang": state.Get("lang"), "prefs": preferenceMap(state)})
}

func (h *PagesHandler) APIPreferencesSync(w http.ResponseWriter, r *http.Request) {
	state := h.canonicalPreferences(r)
	code := base64.RawURLEncoding.EncodeToString([]byte(state.Encode()))
	respondJSON(w, http.StatusOK, map[string]any{"theme": state.Get("theme"), "lang": state.Get("lang"), "prefs": preferenceMap(state), "url": h.requestBaseURL(r) + "/server/preferences/sync/import?" + state.Encode(), "code": code})
}

func (h *PagesHandler) APIPreferencesImport(w http.ResponseWriter, r *http.Request) {
	values := mergePreferenceValues(r.URL.Query(), r.URL.Query().Get("code"))
	h.apiApplyPreferences(w, r, values, true)
}

func (h *PagesHandler) APIPreferencesSave(w http.ResponseWriter, r *http.Request) {
	var values url.Values
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"))
			return
		}
		values = make(url.Values)
		for key, value := range body {
			if text, ok := value.(string); ok {
				values.Set(key, text)
			}
		}
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"))
			return
		}
		values = r.Form
	}
	h.apiApplyPreferences(w, r, values, false)
}

func (h *PagesHandler) apiApplyPreferences(w http.ResponseWriter, r *http.Request, values url.Values, importRequest bool) {
	valid := url.Values{}
	ignored := make([]string, 0)
	considered := 0
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := values[key]
		if isPreferenceControl(key) {
			continue
		}
		considered++
		if considered > 32 || len(entries) == 0 || len(entries[0]) > 64 {
			ignored = append(ignored, key)
			continue
		}
		value := entries[0]
		switch key {
		case "theme":
			if value == "dark" || value == "light" || value == "auto" {
				valid.Set(key, value)
			} else {
				ignored = append(ignored, key)
			}
		case "lang":
			if lang, ok := canonicalLanguage(value); ok {
				valid.Set(key, lang)
			} else {
				ignored = append(ignored, key)
			}
		default:
			if strings.HasPrefix(key, "caslink_pref_") && validPreferenceKey(strings.TrimPrefix(key, "caslink_pref_")) && validPreferenceValue(value) {
				valid.Set(key, value)
			} else {
				ignored = append(ignored, key)
			}
		}
	}
	applied := make([]string, 0, len(valid))
	consentRequired := len(valid) > 0 && !hasCurrentPreferenceConsent(r, h.cfg)
	if !consentRequired {
		for key, entries := range valid {
			http.SetCookie(w, &http.Cookie{Name: key, Value: entries[0], Path: "/", MaxAge: 31536000, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
			applied = append(applied, key)
		}
	} else {
		for key := range valid {
			ignored = append(ignored, key)
		}
	}
	if !importRequest && len(valid) == 0 && len(ignored) == 0 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	state := h.canonicalPreferences(r)
	theme, lang := state.Get("theme"), state.Get("lang")
	for _, key := range applied {
		if key == "theme" {
			theme = valid.Get(key)
		}
		if key == "lang" {
			lang = valid.Get(key)
		}
	}
	sort.Strings(applied)
	sort.Strings(ignored)
	prefs := preferenceMap(state)
	for _, key := range applied {
		if strings.HasPrefix(key, "caslink_pref_") {
			prefs[strings.TrimPrefix(key, "caslink_pref_")] = valid.Get(key)
		}
	}
	data := map[string]any{"theme": theme, "lang": lang, "prefs": prefs, "applied": applied, "ignored": ignored}
	if consentRequired {
		data["consent_required"] = true
	}
	respondJSON(w, http.StatusOK, data)
}

func preferenceMap(values url.Values) map[string]string {
	prefs := map[string]string{}
	for key, vals := range values {
		if strings.HasPrefix(key, "caslink_pref_") && len(vals) > 0 {
			prefs[strings.TrimPrefix(key, "caslink_pref_")] = vals[0]
		}
	}
	return prefs
}

func (h *PagesHandler) requestBaseURL(r *http.Request) string {
	scheme := config.RequestProto(r)
	host := h.requestAuthority(r, scheme)
	if host == "" {
		return ""
	}
	baseURL := config.RequestBaseURL(r, h.cfg.Server.BaseURL)
	if h.torRequest(r) || h.i2pRequest(r) {
		baseURL = config.NormalizeBaseURL(h.cfg.Server.BaseURL)
	}
	return scheme + "://" + host + strings.TrimRight(baseURL, "/")
}

func (h *PagesHandler) i2pRequest(r *http.Request) bool {
	if h.getI2PManager == nil {
		return false
	}
	manager := h.getI2PManager()
	if manager == nil {
		return false
	}
	status := manager.Status()
	return status.State == i2psvc.StateRunning && requestHostMatches(r, status.EepsiteAddress)
}

// Contact renders the /server/contact GET page.
func (h *PagesHandler) Contact(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	sent := r.URL.Query().Get("sent") == "1"
	securityID := r.URL.Query().Get("security_id")
	securityMode := h.validSecurityID(securityID, time.Now())
	if securityID != "" && !securityMode {
		h.logInvalidSecurityID(r, securityID)
	}
	data := contactData{
		Data:         h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil),
		Sent:         sent,
		SecurityMode: securityMode,
		SecurityID:   securityID,
	}
	data.RobotsNoIndex = true
	data.SuccessMessage = h.cfg.Server.Pages.Contact.SuccessMessage
	data.AbuseEmail = h.cfg.Server.Contact.Abuse.Email
	if data.AbuseEmail == "" {
		data.AbuseEmail = h.cfg.Server.Contact.General.Email
	}
	data.AbuseEmail = h.torResponseEmail(r, data.AbuseEmail)
	data.FQDN = config.RequestFQDNConfigured(r, h.cfg)
	data.HoneypotEnabled = h.cfg.Server.Pages.Contact.Antispam.Honeypot
	data.CaptchaProvider = h.contactCaptchaProvider(r)
	data.CaptchaSiteKey = h.cfg.Server.Pages.Contact.CaptchaSiteKey
	if !securityMode && !sent {
		data.Types = contactTypeOptions(i18n.LangFromContext(r.Context()))
		data.ContactType = r.URL.Query().Get("type")
		data.Chooser = !validContactType(data.ContactType)
		if !data.Chooser {
			token, tokenErr := h.issueContactFormToken(time.Now())
			if tokenErr != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
				return
			}
			data.FormToken = token
			data.SuccessMessage = h.cfg.Server.Pages.Contact.SuccessMessage
			id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
			if err != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
				return
			}
			data.CaptchaID, data.CaptchaQuestion = id, question
		}
	}
	if securityMode && !sent {
		data.FormToken, _ = h.issueContactFormToken(time.Now())
	}
	h.setContactCSP(w, data.CaptchaProvider)
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if securityMode && !sent {
		id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
		if err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
			return
		}
		data.CaptchaID, data.CaptchaQuestion = id, question
	}
	h.renderer.Render(w, "template/page/server/contact.tmpl", data)
}

func contactTypeOptions(lang string) []contactTypeOption {
	return []contactTypeOption{
		{"abuse", i18n.T(lang, "contact.type_abuse")},
		{"dmca", i18n.T(lang, "contact.type_dmca")},
		{"privacy", i18n.T(lang, "contact.type_privacy")},
	}
}
func validContactType(value string) bool {
	return value == "abuse" || value == "dmca" || value == "privacy"
}

var contactLinkPattern = regexp.MustCompile(`(?i)(?:https?://|ftp://|www\.)[^\s<>()]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,63}(?::\d+)?(?:/[^\s]*)?`)
var contactEmailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)

func contactWindow(cfg config.ContactAntispam) time.Duration {
	d, err := time.ParseDuration(cfg.Window)
	if err != nil || d <= 0 {
		return time.Hour
	}
	return d
}

func (h *PagesHandler) logContactBlock(r *http.Request, reason string) {
	switch reason {
	case "shape", "honeypot", "fill_time", "captcha", "rate_ip", "rate_email", "rate_global", "content", "markup", "duplicate", "banned", "origin", "replay", "review":
		if h.contactMetrics != nil && h.contactMetrics.ContactBlockedTotal != nil {
			h.contactMetrics.ContactBlockedTotal.WithLabelValues(reason).Inc()
		}
	default:
		reason = "shape"
	}
	log.Printf("contact.spam_blocked reason=%s ip=%q", reason, realClientIP(r))
}

func (h *PagesHandler) contactStrike(r *http.Request, reason string, now time.Time) bool {
	h.logContactBlock(r, reason)
	cfg := h.cfg.Server.Pages.Contact.Antispam
	ip := realClientIP(r)
	hostname := strings.ToLower(hostnameOnly(r.Host))
	if strings.HasSuffix(hostname, ".onion") || strings.HasSuffix(hostname, ".i2p") || cfg.Strikes <= 0 {
		return false
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.contactStrikes == nil {
		h.contactStrikes = make(map[string][]time.Time)
	}
	window := contactWindow(cfg)
	events := h.contactStrikes[ip][:0]
	for _, at := range h.contactStrikes[ip] {
		if now.Sub(at) < window {
			events = append(events, at)
		}
	}
	events = append(events, now)
	h.contactStrikes[ip] = events
	if len(events) >= cfg.Strikes {
		if h.contactBans == nil {
			h.contactBans = make(map[string]time.Time)
		}
		ban := time.Duration(cfg.BanHours) * time.Hour
		if ban <= 0 {
			ban = 24 * time.Hour
		}
		h.contactBans[ip] = now.Add(ban)
	}
	return false
}

func (h *PagesHandler) contactBanned(r *http.Request, now time.Time) bool {
	hostname := strings.ToLower(hostnameOnly(r.Host))
	if strings.HasSuffix(hostname, ".onion") || strings.HasSuffix(hostname, ".i2p") {
		return false
	}
	ip := realClientIP(r)
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	until := h.contactBans[ip]
	if until.After(now) {
		return true
	}
	delete(h.contactBans, ip)
	return false
}

func (h *PagesHandler) contactRateLimit(r *http.Request, email string, now time.Time, count bool) (string, time.Duration) {
	cfg := h.cfg.Server.Pages.Contact.Antispam
	window := contactWindow(cfg)
	ip := realClientIP(r)
	hostname := strings.ToLower(hostnameOnly(r.Host))
	isTunnel := strings.HasSuffix(hostname, ".onion") || strings.HasSuffix(hostname, ".i2p")
	keys := []struct {
		key string
		max int
	}{{"global", cfg.Global}}
	if !isTunnel {
		keys = append(keys, struct {
			key string
			max int
		}{"ip:" + ip, cfg.PerIP})
	}
	keys = append(keys, struct {
		key string
		max int
	}{"email:" + strings.ToLower(email), cfg.PerEmail})
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.contactCounts == nil {
		h.contactCounts = make(map[string][]time.Time)
	}
	for _, item := range keys {
		if item.max <= 0 {
			continue
		}
		events := h.contactCounts[item.key][:0]
		for _, at := range h.contactCounts[item.key] {
			if now.Sub(at) < window {
				events = append(events, at)
			}
		}
		h.contactCounts[item.key] = events
		if len(events) >= item.max {
			return item.key, window - now.Sub(events[0])
		}
	}
	if count {
		for _, item := range keys {
			if item.max > 0 {
				h.contactCounts[item.key] = append(h.contactCounts[item.key], now)
			}
		}
	}
	if len(h.contactCounts) > 50000 {
		for key, events := range h.contactCounts {
			if len(events) == 0 || now.Sub(events[len(events)-1]) > window {
				delete(h.contactCounts, key)
			}
		}
	}
	return "", 0
}

func retryAfterSeconds(d time.Duration) string {
	seconds := int(d.Seconds())
	if time.Duration(seconds)*time.Second < d {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}

func (h *PagesHandler) validateContactContent(r *http.Request, kind string, fields map[string]string) bool {
	if kind == "security" {
		return true
	}
	cfg := h.cfg.Server.Pages.Contact.Antispam
	all := strings.Join([]string{fields["name"], fields["email"], fields["reported_url"], fields["reason"], fields["copyrighted_work"], fields["signature"], fields["request_kind"], fields["subject"], fields["message"]}, "\n")
	for _, value := range fields {
		if !utf8.ValidString(value) || strings.IndexFunc(value, contactHasBidiOrZeroWidthRune) >= 0 {
			return false
		}
	}
	if cfg.RejectMarkup {
		lower := strings.ToLower(html.UnescapeString(all))
		for _, marker := range []string{"<", ">", "[url", "[img", "[b", "[/"} {
			if strings.Contains(lower, marker) {
				return false
			}
		}
	}
	for _, word := range cfg.BlockedWords {
		if word != "" && strings.Contains(strings.ToLower(all), strings.ToLower(word)) {
			return false
		}
	}
	if _, _, ok := strings.Cut(fields["email"], "@"); ok {
		domain := strings.ToLower(strings.SplitN(fields["email"], "@", 2)[1])
		for _, blocked := range cfg.BlockedEmailDomains {
			if domain == strings.ToLower(strings.TrimPrefix(blocked, "@")) {
				return false
			}
		}
	}
	clean := contactEmailPattern.ReplaceAllString(all, "")
	links := contactLinkPattern.FindAllString(clean, -1)
	if cfg.MaxLinks > 0 && len(links) > cfg.MaxLinks {
		return false
	}
	allowed := map[string]bool{}
	resolvedHost := ""
	if parsed, err := url.Parse(h.requestBaseURL(r)); err == nil {
		resolvedHost = parsed.Hostname()
	}
	for _, host := range []string{resolvedHost, config.RequestFQDNConfigured(r, h.cfg)} {
		if host != "" {
			allowed[strings.ToLower(hostnameOnly(host))] = true
		}
	}
	if h.overlayRequest(r) {
		host := hostnameOnly(r.Host)
		if host != "" && (strings.HasSuffix(strings.ToLower(host), ".onion") || strings.HasSuffix(strings.ToLower(host), ".i2p")) {
			allowed[strings.ToLower(host)] = true
		}
	}
	for _, host := range h.cfg.Server.Domains {
		allowed[strings.ToLower(hostnameOnly(host))] = true
	}
	for _, match := range links {
		value := match
		if strings.HasPrefix(strings.ToLower(value), "www.") {
			value = "http://" + value
		}
		if !strings.Contains(value, "://") {
			value = "http://" + value
		}
		u, err := url.Parse(value)
		if err != nil || !allowed[strings.ToLower(u.Hostname())] {
			return false
		}
	}
	for _, key := range []string{"name", "subject"} {
		if contactLinkPattern.MatchString(contactEmailPattern.ReplaceAllString(fields[key], "")) {
			return false
		}
	}
	if kind == "abuse" || kind == "dmca" {
		u, err := url.Parse(fields["reported_url"])
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !allowed[strings.ToLower(u.Hostname())] || h.contactRouteExists == nil || !h.contactRouteExists(u.Path) || u.Path == "/" || u.Path == "/server/contact" || strings.HasPrefix(u.Path, "/api/") || strings.HasPrefix(u.Path, "/server/"+h.cfg.Server.AdminPath) {
			return false
		}
	}
	return true
}

func hostnameOnly(host string) string { return (&url.URL{Host: host}).Hostname() }

func contactDuplicateKey(fields map[string]string) string {
	normalize := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ") }
	digest := sha256.Sum256([]byte(normalize(fields["email"]) + "|" + normalize(fields["subject"]) + "|" + normalize(fields["message"])))
	return hex.EncodeToString(digest[:])
}

func (h *PagesHandler) reserveContactDuplicate(key string, now time.Time, window time.Duration) (time.Time, bool) {
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.contactDuplicates == nil {
		h.contactDuplicates = make(map[string]time.Time)
	}
	for existing, expires := range h.contactDuplicates {
		if !expires.After(now) {
			delete(h.contactDuplicates, existing)
		}
	}
	if expires := h.contactDuplicates[key]; expires.After(now) {
		return time.Time{}, false
	}
	if len(h.contactDuplicates) >= 10000 {
		oldestKey := ""
		var oldestExpiry time.Time
		for existing, expires := range h.contactDuplicates {
			if oldestKey == "" || expires.Before(oldestExpiry) {
				oldestKey, oldestExpiry = existing, expires
			}
		}
		delete(h.contactDuplicates, oldestKey)
	}
	expires := now.Add(window)
	h.contactDuplicates[key] = expires
	return expires, true
}

func (h *PagesHandler) releaseContactDuplicate(key string, expires time.Time) {
	if expires.IsZero() {
		return
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.contactDuplicates[key].Equal(expires) {
		delete(h.contactDuplicates, key)
	}
}

func contactHasForbiddenUnicode(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) || contactHasBidiOrZeroWidthRune(r) {
			return true
		}
	}
	return false
}

func contactMarkupPresent(fields map[string]string) bool {
	all := strings.ToLower(html.UnescapeString(strings.Join([]string{fields["name"], fields["email"], fields["reported_url"], fields["reason"], fields["copyrighted_work"], fields["signature"], fields["request_kind"], fields["subject"], fields["message"]}, "\n")))
	for _, marker := range []string{"<", ">", "[url", "[img", "[b", "[/"} {
		if strings.Contains(all, marker) {
			return true
		}
	}
	return false
}

func contactHasBidiOrZeroWidthRune(r rune) bool {
	return r == 0x200b || r == 0x200c || r == 0x200d || r == 0x202a || r == 0x202b || r == 0x202c || r == 0x202d || r == 0x202e || r == 0x2066 || r == 0x2067 || r == 0x2068 || r == 0x2069
}

func (h *PagesHandler) contactCaptchaProvider(r *http.Request) string {
	provider := strings.ToLower(strings.TrimSpace(h.cfg.Server.Pages.Contact.Captcha))
	if provider == "" {
		provider = "simple"
	}
	hostname := strings.ToLower(hostnameOnly(r.Host))
	if strings.HasSuffix(hostname, ".onion") || strings.HasSuffix(hostname, ".i2p") {
		return "simple"
	}
	if provider != "recaptcha" && provider != "hcaptcha" {
		if provider != "simple" {
			h.contactMu.Lock()
			if !h.captchaWarned {
				log.Printf("contact.captcha_invalid provider=%s; using simple", provider)
				h.captchaWarned = true
			}
			h.contactMu.Unlock()
		}
		return "simple"
	}
	if h.cfg.Server.Pages.Contact.CaptchaSiteKey == "" || h.cfg.Server.Pages.Contact.CaptchaSecretKey == "" {
		h.contactMu.Lock()
		if !h.captchaWarned {
			log.Printf("contact.captcha_invalid provider=%s missing_key=%s; using simple", provider, map[bool]string{true: "captcha_site_key", false: "captcha_secret_key"}[h.cfg.Server.Pages.Contact.CaptchaSiteKey == ""])
			h.captchaWarned = true
		}
		h.contactMu.Unlock()
		return "simple"
	}
	return provider
}

func (h *PagesHandler) setContactCSP(w http.ResponseWriter, provider string) {
	if provider != "recaptcha" && provider != "hcaptcha" {
		return
	}
	csp := w.Header().Get("Content-Security-Policy")
	if csp == "" {
		csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' https:; connect-src 'self'; media-src 'self' blob:; worker-src 'self' blob:; manifest-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'"
	}
	var script, frame, connect []string
	if provider == "recaptcha" {
		script = []string{"https://www.google.com", "https://www.gstatic.com"}
		frame = []string{"https://www.google.com"}
		connect = []string{"https://www.google.com"}
	} else {
		script = []string{"https://hcaptcha.com", "https://*.hcaptcha.com"}
		frame = []string{"https://hcaptcha.com", "https://*.hcaptcha.com"}
		connect = []string{"https://hcaptcha.com", "https://*.hcaptcha.com"}
	}
	directives := strings.Split(csp, ";")
	for i, directive := range directives {
		parts := strings.Fields(directive)
		if len(parts) == 0 {
			continue
		}
		var add []string
		switch parts[0] {
		case "script-src":
			add = script
		case "frame-src":
			add = frame
		case "connect-src":
			add = connect
		}
		for _, host := range add {
			if !strings.Contains(" "+strings.Join(parts, " ")+" ", " "+host+" ") {
				parts = append(parts, host)
			}
		}
		directives[i] = strings.Join(parts, " ")
	}
	w.Header().Set("Content-Security-Policy", strings.Join(directives, ";"))
}

func (h *PagesHandler) issueContactFormToken(now time.Time) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	issued, nonce := strconv.FormatInt(now.Unix(), 10), hex.EncodeToString(raw)
	mac := hmac.New(sha256.New, h.installationSecretSnapshot())
	_, _ = fmt.Fprintf(mac, "contact-form|%s|%s", issued, nonce)
	return issued + "." + nonce + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (h *PagesHandler) contactFormTokenError(token string, now time.Time) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "fill_time"
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "fill_time"
	}
	age := now.Unix() - issued
	limits := h.cfg.Server.Pages.Contact.Antispam
	maxAge := limits.MaxAgeSeconds
	if maxAge <= 0 {
		maxAge = 43200
	}
	minAge := limits.MinFillSeconds
	if minAge < 0 {
		minAge = 0
	}
	secret := h.installationSecretSnapshot()
	if age < int64(minAge) || age > int64(maxAge) || len(secret) == 0 {
		return "fill_time"
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "contact-form|%s|%s", parts[0], parts[1])
	want, err := hex.DecodeString(parts[2])
	if err != nil || !hmac.Equal(want, mac.Sum(nil)) {
		return "fill_time"
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.usedContactReview == nil {
		h.usedContactReview = make(map[string]int64)
	}
	for key, expires := range h.usedContactReview {
		if expires <= now.Unix() {
			delete(h.usedContactReview, key)
		}
	}
	if _, exists := h.usedContactReview[parts[1]]; exists {
		return "replay"
	}
	if len(h.usedContactReview) >= 50000 {
		for key := range h.usedContactReview {
			delete(h.usedContactReview, key)
			break
		}
	}
	h.usedContactReview[parts[1]] = issued + int64(maxAge)
	return ""
}

func (h *PagesHandler) issueSecurityCaptcha(ctx context.Context, language ...string) (string, string, error) {
	if h.store == nil {
		return "", "", fmt.Errorf("captcha storage unavailable")
	}
	a, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	b, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	left, right := int(a.Int64())+1, int(b.Int64())+1
	operator := "+"
	answer := left + right
	if flip, err := rand.Int(rand.Reader, big.NewInt(2)); err != nil {
		return "", "", err
	} else if flip.Int64() == 1 {
		operator = "-"
		if right > left {
			left, right = right, left
		}
		answer = left - right
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", err
	}
	id := hex.EncodeToString(idBytes)
	digest := h.captchaAnswerHash(strconv.Itoa(answer))
	if !routecontract.IsHeadRequest(ctx) {
		if err := h.store.InsertCaptchaChallenge(id, digest, time.Now().UTC().Add(10*time.Minute)); err != nil {
			return "", "", err
		}
	}
	lang := "en"
	if len(language) > 0 && language[0] != "" {
		lang = language[0]
	}
	return id, i18n.Tf(lang, "contact.captcha_question", "left", fmt.Sprintf("%02d", left), "operator", operator, "right", fmt.Sprintf("%02d", right)), nil
}

func (h *PagesHandler) captchaAnswerHash(answer string) string {
	mac := hmac.New(sha256.New, h.installationSecretSnapshot())
	mac.Write([]byte("captcha|" + strings.TrimSpace(answer)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *PagesHandler) validateContactCaptcha(r *http.Request, provider string) (bool, error) {
	response := strings.TrimSpace(r.FormValue("captcha_response"))
	if provider == "recaptcha" && response == "" {
		response = strings.TrimSpace(r.FormValue("g-recaptcha-response"))
	}
	if provider == "hcaptcha" && response == "" {
		response = strings.TrimSpace(r.FormValue("h-captcha-response"))
	}
	if response != "" {
		if provider == "simple" {
			return false, nil
		}
		endpoint := "https://www.google.com/recaptcha/api/siteverify"
		if provider == "hcaptcha" {
			endpoint = "https://api.hcaptcha.com/siteverify"
		}
		payload := url.Values{"secret": {h.cfg.Server.Pages.Contact.CaptchaSecretKey}, "response": {response}, "remoteip": {realClientIP(r)}}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(payload.Encode()))
		if err != nil {
			return false, err
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := httpretry.DoRequest(client, request, 3, time.Second)
		if err != nil {
			return false, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return false, fmt.Errorf("captcha provider returned HTTP %d", resp.StatusCode)
		}
		var result struct {
			Success bool `json:"success"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&result); err != nil {
			return false, err
		}
		return result.Success, nil
	}
	if provider != "simple" && response == "" {
		provider = "simple"
	}
	if provider != "simple" {
		return false, nil
	}
	if h.store == nil {
		return false, fmt.Errorf("captcha storage unavailable")
	}
	valid, err := h.store.ConsumeCaptchaChallenge(r.FormValue("captcha_id"), h.captchaAnswerHash(r.FormValue("captcha_answer")), time.Now().UTC())
	return valid, err
}

func securityReviewFields(r *http.Request, honeypotEnabled bool) map[string]string {
	keys := []string{"security_id", "name", "email", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "researcher_gpg", "credit_preference", "credit_handle", "cve_requested", "disclosure_timeline", "coordinated_disclosure", "website"}
	fields := make(map[string]string, len(keys))
	for _, key := range keys {
		fields[key] = strings.TrimSpace(r.FormValue(key))
	}
	if fields["website"] != "" && honeypotEnabled {
		fields["website"] = "d"
	} else {
		fields["website"] = ""
	}
	return fields
}

func validateSecurityReportFields(fields map[string]string) string {
	limits := map[string]int{"name": 255, "email": 320, "researcher_gpg": 16384, "component": 255, "endpoint": 2048, "severity": 16, "summary": 200, "steps": 10000, "impact": 5000, "suggested_fix": 5000, "credit_handle": 100, "disclosure_timeline": 3}
	for name, max := range limits {
		if len([]rune(fields[name])) > max {
			return name
		}
	}
	name, email := fields["name"], fields["email"]
	if strings.TrimSpace(name) == "" || contactHasForbiddenUnicode(name) {
		return "name"
	}
	if email == "" || contactHasForbiddenUnicode(email) || strings.ContainsAny(email, ",;<>") {
		return "email"
	}
	if _, err := mail.ParseAddress(email); err != nil {
		return "email"
	}
	if fields["component"] == "" {
		return "component"
	}
	if !map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}[fields["severity"]] {
		return "severity"
	}
	if fields["summary"] == "" {
		return "summary"
	}
	if fields["steps"] == "" {
		return "steps"
	}
	if fields["impact"] == "" {
		return "impact"
	}
	if fields["coordinated_disclosure"] != "on" {
		return "coordinated_disclosure"
	}
	if fields["credit_preference"] != "real_name" && fields["credit_preference"] != "handle" && fields["credit_preference"] != "no" && fields["credit_preference"] != "anonymous" {
		return "credit_preference"
	}
	if fields["credit_preference"] == "handle" && strings.TrimSpace(fields["credit_handle"]) == "" {
		return "credit_handle"
	}
	if timeline := fields["disclosure_timeline"]; timeline != "" {
		days, err := strconv.Atoi(timeline)
		if err != nil || days < 1 || days > 365 {
			return "disclosure_timeline"
		}
	}
	if key := strings.TrimSpace(fields["researcher_gpg"]); key != "" {
		if strings.HasPrefix(strings.ToLower(key), "https://") {
			if len([]rune(key)) > 2048 {
				return "researcher_gpg"
			}
		} else if !strings.Contains(key, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			return "researcher_gpg"
		}
	}
	for _, value := range fields {
		if !utf8.ValidString(value) || strings.IndexFunc(value, contactHasBidiOrZeroWidthRune) >= 0 {
			return "report"
		}
	}
	return ""
}

func (h *PagesHandler) securityAPIValidationError(w http.ResponseWriter, r *http.Request, field, message string) {
	id, question, challengeErr := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
	token, tokenErr := h.issueContactFormToken(time.Now())
	if challengeErr != nil || tokenErr != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
		return
	}
	provider := h.contactCaptchaProvider(r)
	captcha := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
	if provider != "simple" {
		captcha = map[string]any{"provider": provider, "site_key": h.cfg.Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]any{"provider": "simple", "captcha_id": id, "question": question}}
	}
	_ = writeIndentedJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]any{"code": "VALIDATION_FAILED", "field": field, "message": message}, "data": map[string]any{"captcha": captcha, "form_token": token}})
}

func securityReviewHiddenFields(fields map[string]string) map[string]string {
	hidden := make(map[string]string, len(fields))
	for key, value := range fields {
		if key != "security_id" && (key != "type" || fields["security_id"] == "") {
			hidden[key] = value
		}
	}
	return hidden
}

func (h *PagesHandler) createSecurityReview(fields map[string]string) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := hex.EncodeToString(raw)
	flags := "-"
	if fields["website"] == "d" {
		flags = "d"
	}
	digestFields := make(map[string]string, len(fields))
	for key, value := range fields {
		if key != "website" {
			digestFields[key] = value
		}
	}
	encoded, err := json.Marshal(digestFields)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	mac := hmac.New(sha256.New, h.installationSecretSnapshot())
	_, _ = fmt.Fprintf(mac, "contact-review|%s|%s|%s|%x", issued, nonce, flags, digest)
	return issued + "." + nonce + "." + flags + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (h *PagesHandler) consumeSecurityReview(token string, fields map[string]string) (bool, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return false, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, false
	}
	now := time.Now().Unix()
	age := now - issued
	minimum, maximum := h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds, h.cfg.Server.Pages.Contact.Antispam.ReviewMaxSeconds
	if minimum <= 0 {
		minimum = 2
	}
	if maximum <= 0 {
		maximum = 900
	}
	if parts[2] != "-" && parts[2] != "d" {
		return false, false
	}
	flags := "-"
	if fields["website"] == "d" {
		flags = "d"
	}
	if flags != parts[2] {
		return false, false
	}
	digestFields := make(map[string]string, len(fields))
	for key, value := range fields {
		if key != "website" {
			digestFields[key] = value
		}
	}
	encoded, err := json.Marshal(digestFields)
	if err != nil {
		return false, false
	}
	digest := sha256.Sum256(encoded)
	mac := hmac.New(sha256.New, h.installationSecretSnapshot())
	_, _ = fmt.Fprintf(mac, "contact-review|%s|%s|%s|%x", parts[0], parts[1], parts[2], digest)
	want, err := hex.DecodeString(parts[3])
	if err != nil || !hmac.Equal(want, mac.Sum(nil)) {
		return false, false
	}
	if age < int64(minimum) || age > int64(maximum) {
		return true, false
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.usedContactReview == nil {
		h.usedContactReview = make(map[string]int64)
	}
	for key, expires := range h.usedContactReview {
		if expires <= now {
			delete(h.usedContactReview, key)
		}
	}
	if _, exists := h.usedContactReview[parts[1]]; exists {
		return true, false
	}
	if len(h.usedContactReview) >= 50000 {
		for key := range h.usedContactReview {
			delete(h.usedContactReview, key)
			break
		}
	}
	h.usedContactReview[parts[1]] = issued + 900
	return true, true
}

// ContactSubmit handles POST /server/contact.
func (h *PagesHandler) ContactSubmit(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
		return
	}
	isAPI := strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/")
	if r.FormValue("security_id") == "" || !h.validSecurityID(r.FormValue("security_id"), time.Now()) {
		h.submitContactForm(w, r)
		return
	}
	securityID := r.FormValue("security_id")
	if securityID != "" && h.validSecurityID(securityID, time.Now()) {
		if h.contactBanned(r, time.Now()) {
			h.logContactBlock(r, "banned")
			w.Header().Set("Retry-After", strconv.Itoa(h.cfg.Server.Pages.Contact.Antispam.BanHours*3600))
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
			return
		}
		if !isAPI {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin == "" {
				origin = strings.TrimSpace(r.Header.Get("Referer"))
			}
			fetchSite := r.Header.Get("Sec-Fetch-Site")
			invalidOrigin := origin == "" && fetchSite == "" || fetchSite != "" && fetchSite != "same-origin"
			if origin != "" {
				parsed, err := url.Parse(origin)
				invalidOrigin = invalidOrigin || err != nil || !strings.EqualFold(parsed.Host, r.Host)
			}
			if invalidOrigin {
				h.contactStrike(r, "origin", time.Now())
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
				return
			}
		}
		allowed := map[string]bool{"csrf_token": true, "security_id": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "step": true, "review_token": true, "confirmed": true, "website": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true}
		for key := range securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot) {
			allowed[key] = true
		}
		for key := range r.PostForm {
			if !allowed[key] || isAPI && key == "website" {
				h.contactStrike(r, "shape", time.Now())
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
				return
			}
		}
		secFields := securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot)
		for _, value := range secFields {
			if !utf8.ValidString(value) || strings.IndexFunc(value, contactHasBidiOrZeroWidthRune) >= 0 {
				h.contactStrike(r, "shape", time.Now())
				if isAPI {
					h.securityAPIValidationError(w, r, "report", i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_format"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
				return
			}
		}
		if h.store == nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
			return
		}
		switch r.FormValue("step") {
		case "edit":
			id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
			token, tokenErr := h.issueContactFormToken(time.Now())
			if err != nil || tokenErr != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
				return
			}
			data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
			data.RobotsNoIndex = true
			h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: true, SecurityID: securityID, FormToken: token, CaptchaID: id, CaptchaQuestion: question, Fields: securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot), CaptchaProvider: h.contactCaptchaProvider(r), CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
			return
		case "confirm":
			fields := securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot)
			fields["type"] = "security"
			if field := validateSecurityReportFields(fields); field != "" {
				h.contactStrike(r, "shape", time.Now())
				if isAPI {
					h.securityAPIValidationError(w, r, field, i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_format"))
					return
				}
				h.renderContactReviewError(w, r, fields, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"))
				return
			}
			signed, accepted := h.consumeSecurityReview(r.FormValue("review_token"), fields)
			if r.FormValue("confirmed") != "on" || !signed || !accepted {
				if isAPI {
					h.contactStrike(r, "review", time.Now())
					h.renderContactReviewError(w, r, fields, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"))
					return
				}
				if signed {
					h.contactStrike(r, "review", time.Now())
					h.renderContactReviewError(w, r, fields, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"))
					return
				}
				id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
				if err != nil {
					http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
					return
				}
				token, _ := h.issueContactFormToken(time.Now())
				data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
				data.RobotsNoIndex = true
				h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: true, SecurityID: securityID, FormToken: token, CaptchaID: id, CaptchaQuestion: question, Fields: fields, CaptchaProvider: h.contactCaptchaProvider(r), CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey, Errors: []string{i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm")}, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
				return
			}
			if fields["website"] == "d" {
				if isAPI {
					respondJSON(w, http.StatusOK, map[string]any{"sent": true, "form_token": r.FormValue("form_token")})
					return
				}
				http.Redirect(w, r, "/server/contact?sent=1", http.StatusSeeOther)
				return
			}
			if key, retry := h.contactRateLimit(r, fields["email"], time.Now(), true); key != "" {
				reason := "rate_global"
				if strings.HasPrefix(key, "ip:") {
					reason = "rate_ip"
				} else if strings.HasPrefix(key, "email:") {
					reason = "rate_email"
				}
				h.logContactBlock(r, reason)
				w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
				if isAPI {
					respondError(w, http.StatusTooManyRequests, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
				return
			}
			h.submitSecurityReport(w, r, securityID)
			return
		default:
			fields := secFields
			if field := validateSecurityReportFields(fields); field != "" {
				h.contactStrike(r, "shape", time.Now())
				if isAPI {
					h.securityAPIValidationError(w, r, field, i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_format"))
					return
				}
				id, question, challengeErr := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
				formToken, tokenErr := h.issueContactFormToken(time.Now())
				if challengeErr != nil || tokenErr != nil {
					http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
					return
				}
				data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
				data.RobotsNoIndex = true
				h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: true, SecurityID: securityID, FormToken: formToken, CaptchaID: id, CaptchaQuestion: question, Fields: fields, CaptchaProvider: h.contactCaptchaProvider(r), CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey, Errors: []string{i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_format")}, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
				return
			}
			tokenError := h.contactFormTokenError(r.FormValue("form_token"), time.Now())
			if tokenError != "" {
				h.contactStrike(r, tokenError, time.Now())
				if isAPI {
					h.securityAPIValidationError(w, r, "form_token", i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
				return
			}
			valid, err := h.validateContactCaptcha(r, h.contactCaptchaProvider(r))
			if err != nil {
				if isAPI {
					h.securityAPIValidationError(w, r, "captcha", i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_captcha"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
				return
			}
			if !valid {
				h.contactStrike(r, "captcha", time.Now())
				if isAPI {
					h.securityAPIValidationError(w, r, "captcha", i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_captcha"))
					return
				}
				id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
				if err != nil {
					http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
					return
				}
				token, _ := h.issueContactFormToken(time.Now())
				data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
				data.RobotsNoIndex = true
				h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: true, SecurityID: securityID, FormToken: token, CaptchaID: id, CaptchaQuestion: question, Fields: securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot), CaptchaProvider: h.contactCaptchaProvider(r), CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey, Errors: []string{i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_captcha")}, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
				return
			}
			fields = secFields
			if key, retry := h.contactRateLimit(r, fields["email"], time.Now(), false); key != "" {
				reason := "rate_global"
				if strings.HasPrefix(key, "ip:") {
					reason = "rate_ip"
				} else if strings.HasPrefix(key, "email:") {
					reason = "rate_email"
				}
				h.logContactBlock(r, reason)
				w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
				return
			}
			if key := strings.TrimSpace(fields["researcher_gpg"]); key != "" {
				if _, keyErr := securitykey.EncryptForRecipient(r.Context(), key, []byte("security report acknowledgment validation")); keyErr != nil {
					h.contactStrike(r, "shape", time.Now())
					if isAPI {
						h.securityAPIValidationError(w, r, "researcher_gpg", i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_format"))
						return
					}
					http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
					return
				}
			}
			fields["severity"] = strings.ToLower(fields["severity"])
			fields["type"] = "security"
			if fields["website"] == "d" {
				h.contactStrike(r, "honeypot", time.Now())
			}
			token, err := h.createSecurityReview(fields)
			if err != nil {
				if isAPI {
					respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
				return
			}
			freshFormToken, tokenErr := h.issueContactFormToken(time.Now())
			if tokenErr != nil {
				if isAPI {
					respondError(w, http.StatusServiceUnavailable, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
					return
				}
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
				return
			}
			if isAPI {
				respondJSON(w, http.StatusOK, map[string]any{
					"review":       map[string]string{"type": "security", "email": fields["email"], "subject": fields["summary"]},
					"review_token": token, "form_token": freshFormToken, "confirm_after_seconds": h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds,
				})
				return
			}
			data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
			data.RobotsNoIndex = true
			h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{
				Data: data, SecurityMode: true, SecurityID: securityID, Review: true,
				ReviewToken: token, FormToken: freshFormToken, Fields: fields, ReviewFields: securityReviewHiddenFields(fields),
				HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot,
			})
			return
		}
	}
	if securityID != "" {
		h.logInvalidSecurityID(r, securityID)
	}

	name := strings.TrimSpace(r.FormValue("name"))
	email := strings.TrimSpace(r.FormValue("email"))
	subject := strings.TrimSpace(r.FormValue("subject"))
	message := strings.TrimSpace(r.FormValue("message"))

	var errs []string
	if name == "" {
		errs = append(errs, i18n.T(i18n.LangFromContext(r.Context()), "contact.error_name_required"))
	}
	if email == "" {
		errs = append(errs, i18n.T(i18n.LangFromContext(r.Context()), "contact.error_email_required"))
	} else if _, err := mail.ParseAddress(email); err != nil {
		errs = append(errs, i18n.T(i18n.LangFromContext(r.Context()), "errors.invalid_email"))
	}
	if subject == "" {
		errs = append(errs, i18n.T(i18n.LangFromContext(r.Context()), "contact.error_subject_required"))
	}
	if message == "" {
		errs = append(errs, i18n.T(i18n.LangFromContext(r.Context()), "contact.error_message_required"))
	}

	if len(errs) > 0 {
		data := contactData{
			Data:    h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil),
			Name:    name,
			Email:   email,
			Subject: subject,
			Message: message,
			Errors:  errs,
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderer.Render(w, "template/page/server/contact.tmpl", data)
		return
	}

	recipient := h.cfg.Server.Contact.General.Email
	if recipient == "" {
		recipient = h.cfg.Server.Contact.Admin.Email
	}
	log.Printf("[contact] from=%s <%s> to=%s subject=%q len=%d", name, email, recipient, subject, len(message))

	http.Redirect(w, r, "/server/contact?sent=1", http.StatusSeeOther)
}

func (h *PagesHandler) submitContactForm(w http.ResponseWriter, r *http.Request) {
	isAPI := strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/")
	typeName := r.FormValue("type")
	if h.contactBanned(r, time.Now()) {
		h.logContactBlock(r, "banned")
		w.Header().Set("Retry-After", strconv.Itoa(h.cfg.Server.Pages.Contact.Antispam.BanHours*3600))
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
		return
	}
	fields := map[string]string{}
	for _, key := range []string{"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message"} {
		fields[key] = strings.TrimSpace(r.FormValue(key))
	}
	if r.FormValue("step") == "edit" && !isAPI {
		id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
		token, tokenErr := h.issueContactFormToken(time.Now())
		if err != nil || tokenErr != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
			return
		}
		fields["type"] = typeName
		data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
		data.RobotsNoIndex = true
		h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, ContactType: typeName, FormToken: token, CaptchaID: id, CaptchaQuestion: question, Fields: fields, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
		return
	}
	if !isAPI {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			origin = strings.TrimSpace(r.Header.Get("Referer"))
		}
		fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
		invalid := origin == "" && fetchSite == "" || fetchSite != "" && fetchSite != "same-origin"
		if origin != "" {
			parsed, err := url.Parse(origin)
			invalid = invalid || err != nil || !strings.EqualFold(parsed.Host, r.Host)
		}
		if invalid {
			h.contactStrike(r, "origin", time.Now())
			h.contactFormError(w, r, typeName, fields, "Please submit the form from this site", http.StatusBadRequest)
			return
		}
	}
	allowed := map[string]bool{"csrf_token": true, "type": true, "form_token": true, "website": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "step": true, "review_token": true, "confirmed": true}
	for _, key := range []string{"name", "email", "subject", "message"} {
		allowed[key] = true
	}
	switch typeName {
	case "abuse":
		allowed["reported_url"], allowed["reason"] = true, true
	case "dmca":
		for _, key := range []string{"reported_url", "copyrighted_work", "good_faith", "accuracy", "signature"} {
			allowed[key] = true
		}
	case "privacy":
		allowed["request_kind"] = true
	}
	for key := range r.PostForm {
		if !allowed[key] || isAPI && key == "website" {
			h.logContactBlock(r, "shape")
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
	}
	for _, field := range fields {
		if !utf8.ValidString(field) {
			h.contactStrike(r, "shape", time.Now())
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
	}
	if !validContactType(typeName) || fields["name"] == "" || fields["email"] == "" || fields["subject"] == "" || fields["message"] == "" || len([]rune(fields["name"])) > 100 || len(fields["email"]) > 254 || len([]rune(fields["subject"])) > 200 || len([]rune(fields["message"])) > 5000 {
		h.logContactBlock(r, "shape")
		h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
		return
	}
	tokenError := ""
	if r.FormValue("step") != "confirm" {
		tokenError = h.contactFormTokenError(r.FormValue("form_token"), time.Now())
	}
	if _, err := mail.ParseAddress(fields["email"]); err != nil || strings.ContainsAny(fields["email"], ",;<>") || contactHasForbiddenUnicode(fields["name"]) || contactHasForbiddenUnicode(fields["email"]) || contactHasForbiddenUnicode(fields["subject"]) || tokenError != "" {
		reason := "shape"
		if tokenError != "" {
			reason = tokenError
		}
		h.contactStrike(r, reason, time.Now())
		h.contactFormError(w, r, typeName, fields, "Please wait a moment and submit again", http.StatusBadRequest)
		return
	}
	switch typeName {
	case "abuse":
		valid := map[string]bool{"illegal_content": true, "terms_violation": true, "harassment": true, "malware_phishing": true, "other": true}
		if !valid[fields["reason"]] || fields["reported_url"] == "" {
			h.logContactBlock(r, "shape")
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
	case "dmca":
		if fields["reported_url"] == "" || fields["copyrighted_work"] == "" || fields["good_faith"] != "on" || fields["accuracy"] != "on" || fields["signature"] == "" || len([]rune(fields["copyrighted_work"])) > 2000 || len([]rune(fields["signature"])) > 100 {
			h.logContactBlock(r, "shape")
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
	case "privacy":
		valid := map[string]bool{"access": true, "export": true, "deletion": true, "correction": true, "opt_out": true, "other": true}
		if !valid[fields["request_kind"]] {
			h.logContactBlock(r, "shape")
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
	}
	honeypot := h.cfg.Server.Pages.Contact.Antispam.Honeypot && r.FormValue("website") != ""
	if h.cfg.Server.Pages.Contact.Antispam.Honeypot && r.FormValue("step") == "confirm" && r.FormValue("website") == "d" {
		honeypot = true
	}
	if r.FormValue("step") != "confirm" {
		provider := h.contactCaptchaProvider(r)
		valid, err := h.validateContactCaptcha(r, provider)
		if err != nil {
			h.contactStrike(r, "captcha", time.Now())
			h.contactFormError(w, r, typeName, fields, "Captcha verification is temporarily unavailable; please try again", http.StatusServiceUnavailable)
			return
		}
		if !valid {
			h.contactStrike(r, "captcha", time.Now())
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
		if !h.validateContactContent(r, typeName, fields) {
			reason := "content"
			if contactMarkupPresent(fields) {
				reason = "markup"
			}
			h.contactStrike(r, reason, time.Now())
			h.contactFormError(w, r, typeName, fields, "Your message could not be sent", http.StatusBadRequest)
			return
		}
		if rateKey, retry := h.contactRateLimit(r, fields["email"], time.Now(), false); rateKey != "" {
			reason := "rate_global"
			if strings.HasPrefix(rateKey, "ip:") {
				reason = "rate_ip"
			} else if strings.HasPrefix(rateKey, "email:") {
				reason = "rate_email"
			}
			h.logContactBlock(r, reason)
			w.Header().Set("Retry-After", retryAfterSeconds(retry))
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
			return
		}
		fields["type"] = typeName
		if honeypot {
			fields["website"] = "d"
		}
		token, err := h.createSecurityReview(fields)
		if err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
			return
		}
		freshToken, _ := h.issueContactFormToken(time.Now())
		if honeypot {
			h.contactStrike(r, "honeypot", time.Now())
		}
		if isAPI {
			respondJSON(w, http.StatusOK, map[string]any{"review": map[string]string{"type": typeName, "email": fields["email"], "subject": fields["subject"]}, "review_token": token, "form_token": freshToken, "confirm_after_seconds": h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds})
			return
		}
		data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_review"), nil)
		data.RobotsNoIndex = true
		h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, ContactType: typeName, Review: true, ReviewToken: token, FormToken: freshToken, Fields: fields, ReviewFields: securityReviewHiddenFields(fields), HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot})
		return
	}
	fields["type"] = typeName
	if honeypot {
		fields["website"] = "d"
	}
	signed, accepted := h.consumeSecurityReview(r.FormValue("review_token"), fields)
	if r.FormValue("confirmed") != "on" || !signed || !accepted {
		h.contactStrike(r, "review", time.Now())
		if signed {
			h.renderContactReviewError(w, r, fields, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"))
		} else {
			h.contactFormError(w, r, typeName, fields, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_confirm"), http.StatusBadRequest)
		}
		return
	}
	if honeypot {
		if isAPI {
			respondJSON(w, http.StatusOK, map[string]any{"sent": true, "form_token": r.FormValue("form_token")})
			return
		}
		http.Redirect(w, r, "/server/contact?sent=1", http.StatusSeeOther)
		return
	}
	if rateKey, retry := h.contactRateLimit(r, fields["email"], time.Now(), true); rateKey != "" {
		reason := "rate_global"
		if strings.HasPrefix(rateKey, "ip:") {
			reason = "rate_ip"
		} else if strings.HasPrefix(rateKey, "email:") {
			reason = "rate_email"
		}
		h.logContactBlock(r, reason)
		w.Header().Set("Retry-After", retryAfterSeconds(retry))
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.rate_limited"), http.StatusTooManyRequests)
		return
	}
	dupWindow := time.Duration(h.cfg.Server.Pages.Contact.Antispam.DuplicateWindowHours) * time.Hour
	duplicateKey := ""
	duplicateExpires := time.Time{}
	if dupWindow > 0 {
		duplicateKey = contactDuplicateKey(fields)
		var reserved bool
		duplicateExpires, reserved = h.reserveContactDuplicate(duplicateKey, time.Now(), dupWindow)
		if !reserved {
			h.logContactBlock(r, "duplicate")
			if isAPI {
				respondJSON(w, http.StatusOK, map[string]any{"sent": true, "form_token": r.FormValue("form_token")})
				return
			}
			http.Redirect(w, r, "/server/contact?sent=1", http.StatusSeeOther)
			return
		}
	}
	if h.emailService == nil {
		h.releaseContactDuplicate(duplicateKey, duplicateExpires)
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	recipient := h.cfg.Server.Contact.Abuse.Email
	if typeName == "privacy" {
		recipient = h.cfg.Server.Contact.DPO.Email
	}
	if recipient == "" {
		recipient = h.cfg.Server.Contact.General.Email
	}
	if recipient == "" {
		recipient = h.cfg.Server.Contact.Admin.Email
	}
	body := fmt.Sprintf("Type: %s\nReported URL: %s\nReason: %s\nCopyrighted work: %s\nRequest kind: %s\nGood faith: %s\nAccuracy: %s\nSignature: %s\n\n%s\n\n%s", typeName, fields["reported_url"], fields["reason"], fields["copyrighted_work"], fields["request_kind"], fields["good_faith"], fields["accuracy"], fields["signature"], fields["subject"], fields["message"])
	if err := h.emailService.SendContactReport(recipient, fields["email"], fields["subject"], body); err != nil {
		h.releaseContactDuplicate(duplicateKey, duplicateExpires)
		log.Printf("contact.delivery_failed type=%s", typeName)
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	if h.webhookDispatcher != nil {
		role := "abuse"
		if typeName == "privacy" {
			role = "general"
		}
		if err := h.webhookDispatcher.DispatchForRequest(r.Context(), role, notify.WebhookEvent{
			Event: "contact.report_received", Subject: "Contact report received",
			Body: fmt.Sprintf("Type: %s\nA contact report was sent to its configured email recipient.", typeName), Severity: "info",
		}, h.overlayRequest(r)); err != nil {
			log.Printf("contact.webhook_queue_failed type=%s role=%s", typeName, role)
		}
	}
	if isAPI {
		respondJSON(w, http.StatusOK, map[string]any{"sent": true, "form_token": r.FormValue("form_token")})
		return
	}
	http.Redirect(w, r, "/server/contact?sent=1", http.StatusSeeOther)
}

func (h *PagesHandler) contactFormError(w http.ResponseWriter, r *http.Request, typeName string, fields map[string]string, message string, status int) {
	id, question, _ := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
	token, _ := h.issueContactFormToken(time.Now())
	if strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/") {
		captcha := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
		provider := h.contactCaptchaProvider(r)
		if provider != "simple" {
			captcha = map[string]any{"provider": provider, "site_key": h.cfg.Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]string{"provider": "simple", "captcha_id": id, "question": question}}
		}
		respondErrorWithData(w, status, message, map[string]any{"captcha": captcha, "form_token": token})
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	h.setContactCSP(w, h.contactCaptchaProvider(r))
	w.WriteHeader(status)
	data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
	data.RobotsNoIndex = true
	page := contactData{Data: data, ContactType: typeName, FormToken: token, CaptchaID: id, CaptchaQuestion: question, Fields: fields, Errors: []string{message}, CaptchaProvider: h.contactCaptchaProvider(r), CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey, HoneypotEnabled: h.cfg.Server.Pages.Contact.Antispam.Honeypot}
	if !validContactType(typeName) {
		page.Chooser = true
		page.Types = contactTypeOptions(i18n.LangFromContext(r.Context()))
		page.ContactType = ""
		page.FormToken = ""
	}
	h.renderer.Render(w, "template/page/server/contact.tmpl", page)
}

func (h *PagesHandler) renderContactReviewError(w http.ResponseWriter, r *http.Request, fields map[string]string, message string) {
	token, err := h.createSecurityReview(fields)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	formToken, _ := h.issueContactFormToken(time.Now())
	security := fields["security_id"] != ""
	if strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/") {
		respondErrorWithData(w, http.StatusBadRequest, message, map[string]any{"review": map[string]string{"type": fields["type"], "email": fields["email"], "subject": fields["subject"]}, "review_token": token, "form_token": formToken, "confirm_after_seconds": h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds})
		return
	}
	data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.security_review"), nil)
	data.RobotsNoIndex = true
	h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: security, SecurityID: fields["security_id"], ContactType: fields["type"], Review: true, ReviewToken: token, FormToken: formToken, Fields: fields, ReviewFields: securityReviewHiddenFields(fields), Errors: []string{message}})
}

func (h *PagesHandler) securityID(now time.Time) string {
	return securityIDForSecret(h.installationSecretSnapshot(), now)
}

func securityIDForSecret(secret []byte, now time.Time) string {
	if len(secret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprint(mac, now.Unix()/172800)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (h *PagesHandler) validSecurityID(id string, now time.Time) bool {
	current, previous, previousUntil := h.installationSecretsSnapshot()
	if len(id) != 16 || len(current) == 0 {
		return false
	}
	for offset := int64(0); offset <= 1; offset++ {
		window := now.Unix()/172800 - offset
		windowTime := time.Unix(window*172800, 0)
		if hmac.Equal([]byte(id), []byte(securityIDForSecret(current, windowTime))) {
			return true
		}
		if len(previous) == 32 && now.Before(previousUntil) && hmac.Equal([]byte(id), []byte(securityIDForSecret(previous, windowTime))) {
			return true
		}
	}
	return false
}

func (h *PagesHandler) logInvalidSecurityID(r *http.Request, id string) {
	digest := sha256.Sum256([]byte(id))
	log.Printf("security.security_id_invalid ip=%q ua=%q digest_prefix=%s", r.RemoteAddr, r.UserAgent(), hex.EncodeToString(digest[:])[:8])
}

func (h *PagesHandler) submitSecurityReport(w http.ResponseWriter, r *http.Request, securityID string) {
	if h.store == nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	value := func(key string, max int) string { return strings.TrimSpace(r.FormValue(key)) }
	component, severity, summary := value("component", 255), strings.ToLower(value("severity", 16)), value("summary", 200)
	steps, impact, name, email := value("steps", 10000), value("impact", 5000), value("name", 255), value("email", 320)
	tooLong := func(s string, max int) bool { return len([]rune(s)) > max }
	validSeverity := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}
	_, emailErr := mail.ParseAddress(email)
	if component == "" || tooLong(component, 255) || !validSeverity[severity] || summary == "" || tooLong(summary, 200) || steps == "" || tooLong(steps, 10000) || impact == "" || tooLong(impact, 5000) || name == "" || tooLong(name, 255) || email == "" || tooLong(email, 320) || emailErr != nil || r.FormValue("coordinated_disclosure") != "on" {
		id, question, challengeErr := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
		if challengeErr != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
			return
		}
		data := contactData{Data: h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil), SecurityMode: true, SecurityID: securityID, Name: name, Email: email, CaptchaID: id, CaptchaQuestion: question, Fields: securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot), Errors: []string{i18n.T(i18n.LangFromContext(r.Context()), "contact.security_error_captcha")}}
		data.RobotsNoIndex = true
		data.FormToken, _ = h.issueContactFormToken(time.Now())
		data.HoneypotEnabled = h.cfg.Server.Pages.Contact.Antispam.Honeypot
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderer.Render(w, "template/page/server/contact.tmpl", data)
		return
	}
	if r.FormValue("step") != "confirm" {
		fields := securityReviewFields(r, h.cfg.Server.Pages.Contact.Antispam.Honeypot)
		token, err := h.createSecurityReview(fields)
		if err != nil {
			http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
			return
		}
		data := h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil)
		data.RobotsNoIndex = true
		formToken, _ := h.issueContactFormToken(time.Now())
		h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: data, SecurityMode: true, SecurityID: securityID, Review: true, ReviewToken: token, FormToken: formToken, Fields: fields, ReviewFields: securityReviewHiddenFields(fields)})
		return
	}
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(map[string]any{
		"researcher_gpg": value("researcher_gpg", 16384), "component": component,
		"endpoint": value("endpoint", 2048), "severity": severity, "summary": summary,
		"steps": steps, "impact": impact, "suggested_fix": value("suggested_fix", 5000),
		"cve_requested": r.FormValue("cve_requested") == "on", "disclosure_timeline": value("disclosure_timeline", 3),
		"credit_preference": r.FormValue("credit_preference"), "credit_handle": value("credit_handle", 100),
		"app_version": h.version, "commit_hash": h.cfg.CommitID, "timestamp": time.Now().UTC().Format(time.RFC3339),
		"request_user_agent": r.UserAgent(),
	})
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	bodyAlg := "aes-256-gcm"
	bodyEnc, err := appcrypto.EncryptGCM(key, body)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.pgpManager != nil {
		if pgpBody, pgpErr := h.pgpManager.EncryptReport(body); pgpErr == nil {
			bodyEnc, bodyAlg = pgpBody, "pgp"
		}
	}
	contact, _ := json.Marshal(map[string]string{"name": name, "email": email, "researcher_gpg": value("researcher_gpg", 16384)})
	contactEnc, err := appcrypto.EncryptGCM(key, contact)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	trackingID := "sec_" + hex.EncodeToString(random)
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	tokenHash := sha256.Sum256(token)
	credit := r.FormValue("credit_preference")
	if credit == "real_name" {
		credit = "name"
	}
	if credit == "anonymous" {
		credit = "anon"
	}
	if credit != "name" && credit != "handle" && credit != "anon" && credit != "no" {
		credit = "no"
	}
	creditName := ""
	if credit == "name" {
		creditName = name
	}
	if credit == "handle" {
		creditName = value("credit_handle", 100)
	}
	if err := h.store.InsertSecurityReport(store.SecurityReport{TrackingID: trackingID, IDWindow: time.Now().Unix() / 172800, Severity: severity, Component: component, Status: "received", BodyEncrypted: bodyEnc, BodyAlgorithm: bodyAlg, ContactEncrypted: contactEnc, CreditPreference: credit, CreditName: creditName, TokenHash: hex.EncodeToString(tokenHash[:])}); err != nil {
		log.Printf("security.report_store_failed tracking_id=%s", trackingID)
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.webhookDispatcher != nil {
		event := notify.WebhookEvent{
			Event:      "security.report_received",
			Subject:    "Security report received",
			Body:       fmt.Sprintf("Severity: %s\nComponent: %s\nTracking ID: %s\nRead it in Security -> Reports or export it with caslink --maintenance security export %s --output FILE", severity, component, trackingID, trackingID),
			Severity:   "warning",
			TrackingID: trackingID,
		}
		if err := h.webhookDispatcher.DispatchForRequest(r.Context(), "security", event, h.overlayRequest(r)); err != nil {
			log.Printf("security.report_webhook_queue_failed tracking_id=%s", trackingID)
		}
		if err := h.webhookDispatcher.DispatchForRequest(r.Context(), "admin", event, h.overlayRequest(r)); err != nil {
			log.Printf("security.report_admin_webhook_queue_failed tracking_id=%s", trackingID)
		}
	}
	notified := false
	if h.emailService != nil {
		recipients, recipientsErr := h.store.ListAdminSecurityRecipients(r.Context())
		if recipientsErr != nil {
			log.Printf("security.report_recipients_failed tracking_id=%s", trackingID)
		} else {
			hasPersonalKey := false
			for _, recipient := range recipients {
				if recipient.Email != "" && recipient.PublicKey != "" {
					hasPersonalKey = true
					break
				}
			}
			if hasPersonalKey {
				for _, recipient := range recipients {
					if recipient.Email == "" || recipient.PublicKey == "" {
						continue
					}
					encryptedReport, keyErr := securitykey.EncryptForRecipient(r.Context(), recipient.PublicKey, body)
					if keyErr != nil {
						log.Printf("security.report_admin_encrypt_failed tracking_id=%s admin_id=%d", trackingID, recipient.AdminID)
						continue
					}
					if err := h.emailService.SendEncryptedSecurityReport(recipient.Email, trackingID, "pgp", encryptedReport); err == nil {
						notified = true
					} else {
						log.Printf("security.report_admin_email_failed tracking_id=%s admin_id=%d", trackingID, recipient.AdminID)
					}
				}
			} else {
				aesPayload, aesErr := appcrypto.EncryptGCM(key, body)
				if aesErr == nil {
					addresses := make([]string, 0, len(recipients)+1)
					seen := make(map[string]bool)
					for _, recipient := range recipients {
						address := strings.TrimSpace(recipient.Email)
						if address != "" && !seen[strings.ToLower(address)] {
							seen[strings.ToLower(address)] = true
							addresses = append(addresses, address)
						}
					}
					if len(addresses) == 0 && strings.TrimSpace(h.cfg.Server.Contact.Security.Email) != "" {
						addresses = append(addresses, strings.TrimSpace(h.cfg.Server.Contact.Security.Email))
					}
					for _, address := range addresses {
						if err := h.emailService.SendEncryptedSecurityReport(address, trackingID, "aes-256-gcm", aesPayload); err == nil {
							notified = true
						} else {
							log.Printf("security.report_admin_email_failed tracking_id=%s", trackingID)
						}
					}
				}
			}
		}
	}
	statusToken := hex.EncodeToString(token)
	statusURL := h.requestBaseURL(r) + "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(statusToken)
	acknowledged := false
	if h.emailService != nil {
		if researcherKey := value("researcher_gpg", 16384); researcherKey != "" {
			ackBody := []byte("Your report was received.\nTracking ID: " + trackingID + "\nStatus: " + statusURL)
			if encryptedAck, keyErr := securitykey.EncryptForRecipient(r.Context(), researcherKey, ackBody); keyErr == nil {
				if err := h.emailService.SendEncryptedSecurityReportAcknowledgment(email, encryptedAck); err == nil {
					acknowledged = true
				}
			}
		} else if err := h.emailService.SendSecurityReportAcknowledgment(email, trackingID, statusURL); err == nil {
			acknowledged = true
		}
	}
	safeComponent := strings.NewReplacer("\r", " ", "\n", " ").Replace(component)
	if h.securityLogger != nil {
		h.securityLogger.SecurityEvent("INFO", fmt.Sprintf("security.report_received tracking_id=%s notified=%t severity=%s component=%q", trackingID, notified, severity, safeComponent))
	} else {
		log.Printf("security.report_received tracking_id=%s notified=%t severity=%s component=%q", trackingID, notified, severity, safeComponent)
	}
	lang := i18n.LangFromContext(r.Context())
	message := i18n.T(lang, "contact.security_success_received") + " " + trackingID + "."
	if acknowledged {
		message += " " + i18n.T(lang, "contact.security_success_email_sent")
	}
	if strings.HasPrefix(r.URL.Path, h.cfg.Server.APIBasePath()+"/") {
		respondJSON(w, http.StatusOK, map[string]any{"tracking_id": trackingID})
		return
	}
	h.renderer.Render(w, "template/page/server/contact.tmpl", contactData{Data: h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "contact.title"), nil), Sent: true, SecurityMode: true, TrackingID: trackingID, SuccessMessage: message})
}

// consentState is the JSON payload stored in the cookie_consent cookie so the
// server can read the visitor's cookie preferences on later requests (PART 12).
// Essential is always true; the site cannot function without session/CSRF cookies.
type consentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

// Consent records the visitor's cookie-consent choice from the banner or privacy page.
// Both forms submit the CSRF token issued with the page and work without JavaScript.
func (h *PagesHandler) Consent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"), http.StatusBadRequest)
		return
	}

	previousConsent := readConsentState(r)
	state := consentState{Essential: true, Timestamp: time.Now().Unix()}
	choice := r.FormValue("choice")
	switch choice {
	case "accept":
		state.Preferences = h.cfg.Server.Privacy.Cookies.Preferences.Enabled
		state.Analytics = h.cfg.Server.Privacy.Cookies.Analytics.Enabled
	case "save":
		state.Preferences = h.cfg.Server.Privacy.Cookies.Preferences.Enabled && r.FormValue("preferences") == "on"
		state.Analytics = h.cfg.Server.Privacy.Cookies.Analytics.Enabled && r.FormValue("analytics") == "on"
	default:
		// "decline" and any unknown value store essential-only consent.
	}
	if requestprivacy.AnyOptOut(r) {
		state.Preferences, state.Analytics = false, false
		if requestprivacy.GPCOptOut(r) && h.cfg.Server.Privacy.Data.Sold {
			http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, Secure: config.RequestProto(r) == "https", SameSite: http.SameSiteLaxMode})
		}
	}
	if choice == "decline" || (previousConsent.Preferences && !state.Preferences) || (previousConsent.Analytics && !state.Analytics) {
		setClearSiteDataHeader(w, clearSiteDataConsentWithdrawal)
	}

	payload, err := json.Marshal(state)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "cookie_consent",
		Value:    url.PathEscape(string(payload)),
		Path:     "/",
		MaxAge:   31536000,
		HttpOnly: false,
		Secure:   config.RequestProto(r) == "https",
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, safeConsentRedirect(r), http.StatusSeeOther)
}

// safeConsentRedirect returns a same-origin path to return the visitor to
// after recording consent. It accepts only a local absolute path (starting
// with a single "/") from the "redirect" form field, falling back to "/".
func safeConsentRedirect(r *http.Request) string {
	dest := r.FormValue("redirect")
	if dest == "" {
		if referrer, err := url.Parse(r.Referer()); err == nil && referrer.Host == r.Host {
			dest = referrer.RequestURI()
		}
	}
	if strings.ContainsAny(dest, "\\\r\n") {
		return "/"
	}
	u, err := url.Parse(dest)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return u.RequestURI()
}

// Terms renders the /server/terms page.
func (h *PagesHandler) Terms(w http.ResponseWriter, r *http.Request) {
	data := termsData{
		Data:            h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "terms.title"), nil),
		OperatorContent: func(name string) template.HTML { return h.operatorHTML(r, name) },
	}
	h.renderer.Render(w, "template/page/server/terms.tmpl", data)
}

// Security renders the public security reporting overview.
func (h *PagesHandler) Security(w http.ResponseWriter, r *http.Request) {
	contact := h.cfg.Server.Contact.Security.Email
	contact = h.torResponseEmail(r, contact)
	base := h.requestBaseURL(r)
	pgpAvailable := false
	if h.pgpManager != nil {
		_, err := h.pgpManager.PublicKey()
		pgpAvailable = err == nil
	}
	reportURL := "https://github.com/webappsgo/caslink/security/advisories/new"
	if h.torRequest(r) {
		reportURL = ""
	}
	data := securityPageData{Data: h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "security.title"), nil), ReportURL: reportURL, PolicyURL: base + "/server/security/policy", ContactEmail: contact, Expires: time.Now().UTC().AddDate(1, 0, 0), SecurityContactURL: base + "/server/contact?security_id=" + h.securityID(time.Now()), PGPAvailable: pgpAvailable}
	h.renderer.Render(w, "template/page/server/security.tmpl", data)
}

// SecurityPolicy renders the built-in coordinated disclosure policy.
func (h *PagesHandler) SecurityPolicy(w http.ResponseWriter, r *http.Request) {
	data := securityPolicyPageData{Data: h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "security.policy_title"), nil)}
	data.ScopeHosts = h.securityPolicyScopeHosts(r)
	policy, found, err := h.securityPolicyMarkdown()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if found {
		policy = expandSecurityPolicyPlaceholders(policy, h.cfg.Server.Branding.Title, config.RequestFQDNConfigured(r, h.cfg))
		data.Policy = h.renderOperatorContent(r, "security_policy", policy, "md")
		data.HasCustomPolicy = true
	}
	h.renderer.Render(w, "template/page/server/security_policy.tmpl", data)
}

// SecurityThanks renders the public researcher acknowledgments list.
func (h *PagesHandler) SecurityThanks(w http.ResponseWriter, r *http.Request) {
	entries, err := h.store.ListSecurityThanks()
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.renderer.Render(w, "template/page/server/security_thanks.tmpl", struct {
		tmpl.Data
		Entries []map[string]string
	}{h.pageData(r, i18n.T(i18n.LangFromContext(r.Context()), "security.thanks_title"), nil), entries})
}

// SecurityReportStatus validates a researcher token and consumes it only on GET.
func (h *PagesHandler) SecurityReportStatus(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.URL.Query().Get("token")
	digest := sha256.Sum256([]byte(token))
	trackingID := chi.URLParam(r, "tracking_id")
	utcDate := time.Now().UTC().Format("2006-01-02")
	var status store.SecurityReportStatus
	var ok bool
	var err error
	if routecontract.IsHeadRequest(r.Context()) {
		status, ok, err = h.store.ReadSecurityReportToken(trackingID, hex.EncodeToString(digest[:]), utcDate)
	} else {
		status, ok, err = h.store.ConsumeSecurityReportToken(trackingID, hex.EncodeToString(digest[:]), utcDate)
	}
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	statusLabel := i18n.T(lang, "security.report_status."+status.Status)
	if statusLabel == "security.report_status."+status.Status {
		statusLabel = status.Status
	}
	h.renderer.Render(w, "template/page/server/security_report_status.tmpl", securityReportStatusData{Data: h.pageData(r, i18n.T(lang, "pages.security_report_status"), nil), TrackingID: trackingID, Status: statusLabel, Comment: status.Comment, DisclosureDate: status.DisclosureDate})
}

// DebugError500 renders the themed error page through the normal renderer.
func (h *PagesHandler) DebugError500(w http.ResponseWriter, r *http.Request) {
	h.RenderError(w, r, http.StatusInternalServerError)
}

// MaintenanceDashboard renders operator guidance with the shared public theme.
func (h *PagesHandler) MaintenanceDashboard(w http.ResponseWriter, r *http.Request) {
	h.maintenanceDashboard(w, r, nil, false)
}

// MaintenanceDashboardWithInfo adds only public-safe maintenance diagnostics
// to the unauthenticated recovery page.
func (h *PagesHandler) MaintenanceDashboardWithInfo(w http.ResponseWriter, r *http.Request, info MaintenanceInfo, missingAdminEmail bool) {
	lang := i18n.LangFromContext(r.Context())
	reason := info.Reason
	if reason == "database_connection" {
		reason = i18n.T(lang, "errors.maintenance_reason_database_connection")
	}
	data := &maintenanceDashboardData{
		Reason:    reason,
		Since:     requestTimestamp(r, info.Since),
		Exhausted: info.SelfHealing.Exhausted,
		Attempts:  commonformat.Count(lang, int64(info.SelfHealing.Attempts)),
	}
	h.maintenanceDashboard(w, r, data, missingAdminEmail)
}

func (h *PagesHandler) maintenanceDashboard(w http.ResponseWriter, r *http.Request, info *maintenanceDashboardData, missingAdminEmail bool) {
	lang := i18n.LangFromContext(r.Context())
	title := i18n.T(lang, "errors.maintenance_mode")
	message := i18n.T(lang, "errors.maintenance_message")
	data := themedErrorData{
		Data: h.pageData(r, title, nil), Code: http.StatusServiceUnavailable, Title: title, Message: message,
		Maintenance: info, MissingMaintenanceContact: missingAdminEmail,
	}
	data.MaintenanceShell = true
	data.AdminShell = true
	data.OnionLocation = ""
	buffer := httptest.NewRecorder()
	h.renderer.Render(buffer, "template/admin/maintenance.tmpl", data)
	w.Header().Set("Cache-Control", "no-store")
	if buffer.Code >= 500 || buffer.Body.Len() == 0 {
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusServiceUnavailable, message)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"%s\" dir=\"%s\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%s</title></head><body><main><h1>%s</h1><p>%s</p><p><a href=\"/server/healthz\">%s</a></p></main></body></html>", html.EscapeString(lang), html.EscapeString(setupLanguageDirection(lang)), html.EscapeString(title), html.EscapeString(title), html.EscapeString(message), html.EscapeString(i18n.T(lang, "health.view_status")))
		return
	}
	for key, values := range buffer.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(buffer.Body.Bytes())
}

// HealthStatus renders the public health report through the shared server page shell.
func (h *PagesHandler) HealthStatus(w http.ResponseWriter, r *http.Request, health HealthResponse, status int) {
	lang := i18n.LangFromContext(r.Context())
	statusClass, statusIcon, statusLabel := healthStatusPresentation(lang, health.Status)
	buildDateTime, buildDateDisplay := healthBuildDate(health.Build.Date)
	clusterStatus := health.Cluster.Status
	if clusterStatus == "" {
		clusterStatus = "disconnected"
		if health.Cluster.Enabled {
			clusterStatus = "connected"
		}
	}
	clusterStatusClass, clusterStatusIcon, clusterStatusLabel := healthStatusCell(lang, clusterStatus)
	torStatusClass, torStatusIcon, torStatusLabel := healthStatusCell(lang, health.Features.Tor.Status)
	i2pStatusClass, i2pStatusIcon, i2pStatusLabel := healthStatusCell(lang, health.Features.I2P.Status)
	pageTitle := i18n.T(lang, "health.title")
	if health.Project.Name != "" {
		pageTitle = health.Project.Name + " - " + pageTitle
	}
	data := healthPageData{
		Data:    h.pageData(r, pageTitle, nil),
		Project: health.Project, Status: health.Status, StatusClass: statusClass, StatusIcon: statusIcon, StatusLabel: statusLabel,
		CheckRows: healthCheckPageRows(lang, health.Checks), Version: health.Version, GoVersion: health.GoVersion,
		Commit: health.Build.Commit, BuildDate: health.Build.Date, BuildDateTime: buildDateTime, BuildDateDisplay: buildDateDisplay,
		Uptime: health.Uptime, UptimeDisplay: healthUptimeDisplay(lang, health.Uptime), Mode: health.Mode,
		ClusterStatusClass: clusterStatusClass, ClusterStatusIcon: clusterStatusIcon, ClusterStatusLabel: clusterStatusLabel,
		TorStatusClass: torStatusClass, TorStatusIcon: torStatusIcon, TorStatusLabel: torStatusLabel,
		I2PStatusClass: i2pStatusClass, I2PStatusIcon: i2pStatusIcon, I2PStatusLabel: i2pStatusLabel,
		Timestamp: health.Timestamp.UTC().Format(time.RFC3339), TimestampDisplay: health.Timestamp.UTC().Format("January 02, 2006 at 15:04:05 MST"), Cluster: health.Cluster,
		Features: health.Features, Checks: health.Checks, Stats: health.Stats, Maintenance: health.Maintenance, PendingRestart: health.PendingRestart, RestartReason: health.RestartReason, DegradedReasons: health.DegradedReasons, HTTPStatus: status,
	}
	data.AppDesc = health.Project.Description
	buffer := httptest.NewRecorder()
	h.renderer.Render(buffer, "template/page/server/health.tmpl", data)
	for key, values := range buffer.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(buffer.Body.Bytes())
}

// RenderError returns a localized JSON error for API requests and the shared
// themed error page for browser requests. A failed template render falls back
// to a small response while preserving the original status.
func (h *PagesHandler) RenderError(w http.ResponseWriter, r *http.Request, status int) {
	lang := i18n.LangFromContext(r.Context())
	titleKey, messageKey := "errors.server_error_title", "errors.server_error_message"
	switch status {
	case http.StatusNotFound:
		titleKey, messageKey = "errors.not_found", "errors.not_found"
	case http.StatusMethodNotAllowed:
		titleKey, messageKey = "errors.method_not_allowed", "errors.method_not_allowed"
	case http.StatusBadRequest:
		titleKey, messageKey = "errors.bad_request", "errors.bad_request"
	case http.StatusUnauthorized:
		titleKey, messageKey = "errors.unauthorized", "errors.unauthorized"
	case http.StatusForbidden:
		titleKey, messageKey = "errors.forbidden", "errors.forbidden"
	}
	title, message := i18n.T(lang, titleKey), i18n.T(lang, messageKey)
	if title == titleKey {
		title = http.StatusText(status)
	}
	if message == messageKey {
		message = title
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept")
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	data := themedErrorData{Data: h.pageData(r, title, nil), Code: status, Title: title, Message: message}
	data.OnionLocation = ""
	buffer := httptest.NewRecorder()
	h.renderer.Render(buffer, "template/page/error.tmpl", data)
	if buffer.Code >= 500 || buffer.Body.Len() == 0 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>" + http.StatusText(status) + "</title></head><body><main><h1>" + http.StatusText(status) + "</h1><p><a href=\"/\">Home</a></p></main></body></html>"))
		return
	}
	for key, values := range buffer.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buffer.Body.Bytes())
}

// DPO renders the configured DPO contact, falling back to the general contact.
func (h *PagesHandler) DPO(w http.ResponseWriter, r *http.Request) {
	email := h.cfg.Server.Contact.DPO.Email
	name := h.cfg.Server.Contact.DPO.Name
	if email == "" {
		email = h.cfg.Server.Contact.General.Email
	}
	email = h.torResponseEmail(r, email)
	lang := i18n.LangFromContext(r.Context())
	h.renderer.Render(w, "template/page/server/dpo.tmpl", dpoPageData{Data: h.pageData(r, i18n.T(lang, "security.dpo_title"), nil), Name: name, Email: email})
}

// APIDPO returns configured DPO contact details using the same fallback as the page.
func (h *PagesHandler) APIDPO(w http.ResponseWriter, r *http.Request) {
	email := h.cfg.Server.Contact.DPO.Email
	name := h.cfg.Server.Contact.DPO.Name
	if email == "" {
		email = h.cfg.Server.Contact.General.Email
	}
	email = h.torResponseEmail(r, email)
	respondJSON(w, http.StatusOK, map[string]any{"name": name, "email": email, "privacy_url": h.requestBaseURL(r) + "/server/privacy"})
}

// APISecurity exposes the public channels that are actually configured.
func (h *PagesHandler) APISecurity(w http.ResponseWriter, r *http.Request) {
	baseURL := h.requestBaseURL(r)
	contacts := []map[string]string{}
	if !h.torRequest(r) {
		contacts = append(contacts, map[string]string{"type": "github", "value": "https://github.com/webappsgo/caslink/security/advisories/new"})
	}
	if h.cfg.Server.Pages.Contact.Enabled && baseURL != "" {
		securityContactURL := baseURL + "/server/contact?security_id=" + h.securityID(time.Now())
		contacts = append(contacts, map[string]string{"type": "contact_form", "value": securityContactURL})
	}
	if email := h.torResponseEmail(r, h.cfg.Server.Contact.Security.Email); email != "" {
		contacts = append(contacts, map[string]string{"type": "email", "value": "mailto:" + email})
	}
	pgp := map[string]any{"available": false, "url": nil, "fingerprint": nil}
	if h.pgpManager != nil {
		meta, found, metaErr := h.pgpManager.CurrentMetadata()
		if metaErr != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if found {
			var pgpURL any
			if baseURL != "" {
				pgpURL = baseURL + "/.well-known/pgp-key.asc"
			}
			pgp = map[string]any{"available": true, "url": pgpURL, "fingerprint": meta.Fingerprint}
		}
	}
	var policyURL, thanksURL, reportURL any
	if baseURL != "" {
		policyURL = baseURL + "/server/security/policy"
		thanksURL = baseURL + "/server/security/thanks"
		if h.cfg.Server.Pages.Contact.Enabled {
			reportURL = baseURL + "/server/contact"
		}
	}
	data := map[string]any{
		"contacts": contacts, "expires": time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339),
		"pgp": pgp, "policy_url": policyURL, "thanks_url": thanksURL,
	}
	if h.cfg.Server.Pages.Contact.Enabled {
		data["report_url"] = reportURL
	}
	respondJSON(w, http.StatusOK, data)
}

// APISecurityPolicy returns the built-in disclosure policy as Markdown.
func (h *PagesHandler) APISecurityPolicy(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	policy, found, err := h.securityPolicyMarkdown()
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if !found {
		policy := h.defaultSecurityPolicy(lang, r)
		policy = expandSecurityPolicyPlaceholders(policy, h.cfg.Server.Branding.Title, config.RequestFQDNConfigured(r, h.cfg))
		respondJSON(w, http.StatusOK, map[string]any{"policy": policy, "is_default": true})
		return
	}
	policy = expandSecurityPolicyPlaceholders(policy, h.cfg.Server.Branding.Title, config.RequestFQDNConfigured(r, h.cfg))
	respondJSON(w, http.StatusOK, map[string]any{"policy": policy, "is_default": false})
}

// APISecurityThanks returns an empty list until acknowledged reports are stored.
func (h *PagesHandler) APISecurityThanks(w http.ResponseWriter, r *http.Request) {
	entries, err := h.store.ListSecurityThanks()
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// ---- JSON API handlers ----

// APIAbout returns About data as JSON.
func (h *PagesHandler) APIAbout(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	content, format, custom := h.operatorSource(r, "about")
	if !custom {
		content = fmt.Sprintf("## %s\n\n%s\n\n## %s\n\n%s", i18n.T(lang, "about.title"), i18n.T(lang, "about.description"), i18n.T(lang, "about.features_title"), strings.Join(translatedAboutFeatures(lang), "\n\n"))
		format = "markdown"
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"name":          h.pageData(r, "", nil).AppName,
		"title":         i18n.T(lang, "about.title"),
		"content":       content,
		"format":        operatorAPIFormat(format),
		"tagline":       i18n.T(lang, "about.tagline"),
		"description":   i18n.T(lang, "about.description"),
		"version":       h.version,
		"build_date":    h.buildDate,
		"features":      translatedAboutFeatures(lang),
		"github_url":    caslinkGitHub,
		"official_site": h.officialSite,
	})
}

// APIHelp returns Help content as JSON.
func (h *PagesHandler) APIHelp(w http.ResponseWriter, r *http.Request) {
	apiBase := h.requestBaseURL(r)
	lang := i18n.LangFromContext(r.Context())

	torEnabled := false
	torAddress := ""
	if h.cfg != nil && h.cfg.Server.Tor.Expose && h.getTorManager != nil {
		if tm := h.getTorManager(); tm != nil && tm.IsRunning() {
			torEnabled = true
			torAddress = publicTorAddress(true, tm.OnionAddress())
		}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"title":       i18n.T(lang, "help.title"),
		"content":     h.helpMarkdown(apiBase, lang),
		"format":      "markdown",
		"pages":       registeredHelpPages(h.cfg, lang),
		"api_base":    apiBase,
		"swagger_ui":  apiBase + "/server/docs/swagger",
		"graphiql":    apiBase + "/server/docs/graphql",
		"healthz":     apiBase + "/server/healthz",
		"tor_enabled": torEnabled,
		"tor_address": torAddress,
	})
}

// registeredHelpPages returns the public help pages in hub order.
func registeredHelpPages(cfg *config.ServerConfig, lang string) []helpPageLink {
	return registeredHubPages(cfg, "help", lang)
}

// helpMarkdown returns configured operator content or the localized project
// help derived from the product's existing URL-shortening help sections.
func (h *PagesHandler) helpMarkdown(apiBase, lang string) string {
	if configured := strings.TrimSpace(h.cfg.Server.Pages.Help.Content); configured != "" {
		return configured
	}
	return helpSectionsMarkdown(buildHelpSections(apiBase, h.cfg.Server.APIBasePath(), lang))
}

func helpSectionsMarkdown(sections []helpSection) string {
	var content strings.Builder
	for _, section := range sections {
		content.WriteString("## " + section.Title + "\n\n")
		for _, item := range section.Items {
			content.WriteString("### " + item.Label + "\n\n")
			if item.IsCode {
				content.WriteString("```text\n" + item.Content + "\n```\n\n")
			} else {
				content.WriteString(item.Content + "\n\n")
			}
		}
	}
	return strings.TrimSpace(content.String())
}

// APIPrivacy returns Privacy policy as JSON.
func (h *PagesHandler) APIPrivacy(w http.ResponseWriter, r *http.Request) {
	privacy := h.cfg.Server.Privacy
	lang := i18n.LangFromContext(r.Context())
	analyticsDescription := privacy.GetAnalyticsDescription()
	if analyticsDescription == "" {
		analyticsDescription = i18n.T(lang, "cookie_consent.analytics_description")
	}
	essentialDescription := privacy.Cookies.Essential.Description
	if essentialDescription == "" {
		essentialDescription = i18n.T(lang, "cookie_consent.essential_description")
	}
	preferencesDescription := privacy.Cookies.Preferences.Description
	if preferencesDescription == "" {
		preferencesDescription = i18n.T(lang, "cookie_consent.preference_description")
	}
	dataCollection, dataUsage, dataSecurity := builtInPrivacyContent(lang, privacy.Data.Sold)
	data := map[string]interface{}{
		"summary": map[string]interface{}{"data_stored_on_server": privacy.Data.StoredOnServer, "data_sold": privacy.Data.Sold, "user_control": true},
		"cookies": map[string]interface{}{
			"essential":   map[string]interface{}{"enabled": privacy.Cookies.Essential.Enabled, "description": essentialDescription},
			"preferences": map[string]interface{}{"enabled": privacy.Cookies.Preferences.Enabled, "description": preferencesDescription},
			"analytics":   map[string]interface{}{"enabled": privacy.Cookies.Analytics.Enabled, "description": analyticsDescription},
		},
		"data":        map[string]interface{}{"sold": privacy.Data.Sold, "stored_on_server": privacy.Data.StoredOnServer, "sharing": privacy.Data.Sharing},
		"tracking":    map[string]interface{}{"enabled": servertracking.Name(h.cfg.Server.Tracking.Type) != "", "type": h.cfg.Server.Tracking.Type, "type_name": servertracking.Name(h.cfg.Server.Tracking.Type)},
		"retention":   privacy.Retention,
		"third_party": map[string]interface{}{"services": privacyServicesWithTracking(privacy, h.cfg.Server.Tracking)},
		"content":     map[string]interface{}{"consent_message": privacy.GetConsentMessage(), "data_collection": dataCollection, "data_usage": dataUsage, "data_security": dataSecurity, "extension": string(h.operatorHTML(r, "privacy"))},
	}
	if privacy.Data.Sold {
		data["ccpa"] = map[string]interface{}{"applicable": true, "opt_out_url": "/server/privacy#ccpa-opt-out", "user_opted_out": h.ccpaOptedOut(r)}
	}
	respondJSON(w, http.StatusOK, data)
}

// APITerms returns Terms of Service as JSON.
func (h *PagesHandler) APITerms(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	if content, format, ok := h.operatorSource(r, "terms"); ok {
		respondJSON(w, http.StatusOK, map[string]interface{}{"title": i18n.T(lang, "terms.title"), "content": content, "format": operatorAPIFormat(format)})
		return
	}
	content := fmt.Sprintf("# %s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n",
		i18n.T(lang, "terms.title"),
		i18n.T(lang, "terms.acceptance"), i18n.Tf(lang, "terms.acceptance_default", "app_name", h.cfg.Server.Branding.Title),
		i18n.T(lang, "terms.account_terms"), i18n.T(lang, "terms.account_terms_default"),
		i18n.T(lang, "terms.acceptable_use"), i18n.Tf(lang, "terms.acceptable_use_default", "app_name", h.cfg.Server.Branding.Title),
		i18n.T(lang, "terms.content"), i18n.T(lang, "terms.content_default"),
		i18n.T(lang, "terms.termination"), i18n.T(lang, "terms.termination_default"),
		i18n.T(lang, "terms.liability"), i18n.T(lang, "terms.liability_default"),
		i18n.T(lang, "terms.changes"), i18n.T(lang, "terms.changes_default"),
		i18n.T(lang, "terms.governing_law"), i18n.T(lang, "terms.governing_law_default"))
	respondJSON(w, http.StatusOK, map[string]interface{}{"title": i18n.T(lang, "terms.title"), "content": content, "format": "markdown"})
}

// APIContact handles POST /api/v1/server/contact with a JSON body.
func (h *PagesHandler) APIContact(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var sub map[string]any
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&sub); err != nil {
		respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"))
		return
	}
	values := make(url.Values)
	for key, raw := range sub {
		if value, ok := raw.(string); ok {
			values.Set(key, value)
		} else if value, ok := raw.(bool); ok {
			if value {
				values.Set(key, "on")
			} else {
				values.Set(key, "")
			}
		} else if value, ok := raw.(json.Number); ok {
			if _, err := value.Int64(); err != nil {
				respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"))
				return
			}
			values.Set(key, value.String())
		} else {
			respondError(w, http.StatusBadRequest, i18n.T(i18n.LangFromContext(r.Context()), "errors.bad_request"))
			return
		}
	}
	r.PostForm = values
	r.Form = values
	r.Body = io.NopCloser(strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ContactSubmit(w, r)
}

// APIContactForm returns the public form definition and a one-use challenge.
func (h *PagesHandler) APIContactForm(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	id, question, err := h.issueSecurityCaptcha(r.Context(), i18n.LangFromContext(r.Context()))
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
		return
	}
	token := strings.Repeat("0", 10) + "." + strings.Repeat("0", 32) + "." + strings.Repeat("0", 64)
	if !routecontract.IsHeadRequest(r.Context()) {
		token, err = h.issueContactFormToken(time.Now())
		if err != nil {
			respondError(w, http.StatusServiceUnavailable, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"))
			return
		}
	}
	securityMode := h.validSecurityID(r.URL.Query().Get("security_id"), time.Now())
	fields := contactAPIDefaultFields()
	types := []string{"abuse", "dmca", "privacy"}
	if securityMode {
		fields = securityContactAPIFields()
		types = []string{"security"}
	}
	abuseEmail := h.cfg.Server.Contact.Abuse.Email
	if abuseEmail == "" {
		abuseEmail = h.cfg.Server.Contact.General.Email
	}
	abuseEmail = h.torResponseEmail(r, abuseEmail)
	provider := h.contactCaptchaProvider(r)
	var captcha map[string]any
	if provider == "simple" {
		captcha = map[string]any{"provider": "simple", "captcha_id": id, "question": question}
	} else {
		captcha = map[string]any{"provider": provider, "site_key": h.cfg.Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]string{"provider": "simple", "captcha_id": id, "question": question}}
	}
	respondJSON(w, http.StatusOK, map[string]any{"fields": fields, "captcha": captcha, "form_token": token, "types": types, "security_url": h.requestBaseURL(r) + "/server/security", "abuse_email": abuseEmail})
}

func contactAPIDefaultFields() []map[string]any {
	return []map[string]any{{"name": "name", "type": "text", "required": true, "max_length": 100}, {"name": "email", "type": "email", "required": true, "max_length": 254}, {"name": "type", "type": "hidden", "required": true, "enum": []string{"abuse", "dmca", "privacy"}}, {"name": "reported_url", "type": "url", "required": false, "required_when": map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}, "max_length": 2048}, {"name": "reason", "type": "select", "required": false, "required_when": map[string]any{"field": "type", "equals": "abuse"}, "enum": []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}}, {"name": "copyrighted_work", "type": "textarea", "required": false, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length": 2000}, {"name": "good_faith", "type": "checkbox", "required": false, "required_when": map[string]any{"field": "type", "equals": "dmca"}}, {"name": "accuracy", "type": "checkbox", "required": false, "required_when": map[string]any{"field": "type", "equals": "dmca"}}, {"name": "signature", "type": "text", "required": false, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length": 100}, {"name": "request_kind", "type": "select", "required": false, "required_when": map[string]any{"field": "type", "equals": "privacy"}, "enum": []string{"access", "export", "deletion", "correction", "opt_out", "other"}}, {"name": "subject", "type": "text", "required": true, "max_length": 200}, {"name": "message", "type": "textarea", "required": true, "max_length": 5000}, {"name": "captcha", "type": "captcha", "required": true}, {"name": "form_token", "type": "hidden", "required": true}}
}

func securityContactAPIFields() []map[string]any {
	return []map[string]any{
		{"name": "name", "type": "text", "required": true, "max_length": 255},
		{"name": "email", "type": "email", "required": true, "max_length": 320},
		{"name": "researcher_gpg", "type": "textarea", "required": false, "max_length": 16384, "max_length_when": []map[string]any{{"prefix": "https://", "max_length": 2048}}},
		{"name": "component", "type": "text", "required": true, "max_length": 255},
		{"name": "endpoint", "type": "text", "required": false, "max_length": 2048},
		{"name": "severity", "type": "select", "required": true, "enum": []string{"critical", "high", "medium", "low", "informational"}, "max_length": nil},
		{"name": "summary", "type": "text", "required": true, "max_length": 200},
		{"name": "steps", "type": "textarea", "required": true, "max_length": 10000},
		{"name": "impact", "type": "textarea", "required": true, "max_length": 5000},
		{"name": "suggested_fix", "type": "textarea", "required": false, "max_length": 5000},
		{"name": "cve_requested", "type": "checkbox", "required": false, "max_length": nil},
		{"name": "disclosure_timeline", "type": "number", "required": false, "max_length": nil},
		{"name": "credit_preference", "type": "select", "required": true, "enum": []string{"real_name", "handle", "no", "anonymous"}, "max_length": nil},
		{"name": "credit_handle", "type": "text", "required": false, "required_when": map[string]any{"field": "credit_preference", "equals": "handle"}, "max_length": 100},
		{"name": "coordinated_disclosure", "type": "checkbox", "required": true, "max_length": nil},
		{"name": "security_id", "type": "hidden", "required": true, "max_length": 16},
		{"name": "captcha", "type": "captcha", "required": true, "max_length": nil},
		{"name": "form_token", "type": "hidden", "required": true, "max_length": 128},
	}
}

// APIAuthCheck reports the caller's credential class without exposing token data.
func (h *PagesHandler) APIAuthCheck(w http.ResponseWriter, r *http.Request) {
	rec, ok := getBearerFromRequest(r)
	if !ok || rec == nil {
		respondError(w, http.StatusUnauthorized, i18n.T(i18n.LangFromContext(r.Context()), "errors.unauthorized"))
		return
	}
	var kind string
	switch strings.ToLower(rec.OwnerType) {
	case "admin":
		kind = "operator"
	case "user":
		kind = "user"
	case "org", "owner":
		kind = "owner"
	default:
		respondError(w, http.StatusUnauthorized, i18n.T(i18n.LangFromContext(r.Context()), "errors.unauthorized"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"kind": kind})
}
