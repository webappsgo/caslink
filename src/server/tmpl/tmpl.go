// Package tmpl provides the embedded static assets and HTML template renderer.
package tmpl

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	servertemplate "github.com/webappsgo/caslink/src/server/template"
)

//go:embed static
var staticFS embed.FS

var templateFS = servertemplate.TemplateFS()

var compiledTemplates struct {
	once  sync.Once
	pages map[string]*template.Template
	err   error
}

// Renderer holds one complete compiled template set per page, keyed by its
// embedded path. Each set contains the base layout, selected page layout,
// shared partials, and one page; rendering always executes "base".
type Renderer struct {
	pages            map[string]*template.Template
	databaseDegraded *databaseDegradedState
}

type databaseDegradedState struct {
	mu      sync.RWMutex
	check   func() bool
	message string
}

func (s *databaseDegradedState) enabled() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	check := s.check
	s.mu.RUnlock()
	return check != nil && check()
}

func (s *databaseDegradedState) alertMessage() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.message
}

func (r *Renderer) SetDatabaseDegradedCheck(check func() bool, message string) {
	if r == nil || r.databaseDegraded == nil {
		return
	}
	r.databaseDegraded.mu.Lock()
	r.databaseDegraded.check = check
	r.databaseDegraded.message = message
	r.databaseDegraded.mu.Unlock()
}

// New returns a renderer over the process-wide immutable parsed template set.
func New() (*Renderer, error) {
	compiledTemplates.once.Do(func() {
		compiledTemplates.pages, compiledTemplates.err = parseTemplates()
	})
	if compiledTemplates.err != nil {
		return nil, compiledTemplates.err
	}
	return &Renderer{pages: compiledTemplates.pages, databaseDegraded: &databaseDegradedState{}}, nil
}

func parseTemplates() (map[string]*template.Template, error) {
	baseFuncs := template.FuncMap{
		// inc returns n+1; used in range loops for 1-based display indices.
		"inc": func(n int) int { return n + 1 },
		// join renders a []string (e.g. URL.Tags, URL.GeoCountries) as a
		// comma-separated string for pre-filling an editable text input.
		"join":       func(vals []string) string { return strings.Join(vals, ", ") },
		"t":          i18n.T,
		"size":       commonformat.Size,
		"count":      func(lang string, value int) string { return commonformat.Count(lang, int64(value)) },
		"countInt64": func(lang string, value int64) string { return commonformat.Count(lang, value) },
		"count64":    func(lang string, value uint64) string { return commonformat.Count(lang, int64(value)) },
		"duration": func(lang string, seconds int64) string {
			return commonformat.Duration(lang, time.Duration(seconds)*time.Second)
		},
		"timestamp": func(lang, zone, dateFormat, timeFormat string, value time.Time) string {
			location, err := time.LoadLocation(zone)
			if err != nil {
				location = commonformat.ServerLocation()
			}
			return commonformat.FormatTimeWithPreferences(value, lang, location, dateFormat, timeFormat)
		},
		"asset":                   func(parts ...any) string { return TemplateAsset("", "", parts...) },
		"path":                    func(parts ...any) string { return TemplatePath("", parts...) },
		"databaseDegraded":        func() bool { return false },
		"databaseDegradedMessage": func() string { return "" },
		"tf": func(lang, key string, args ...string) string {
			return i18n.Tf(lang, key, args...)
		},
	}

	partialPaths := make([]string, 0, 16)
	if err := fs.WalkDir(templateFS, "partial", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && filepath.Ext(path) == ".tmpl" {
			partialPaths = append(partialPaths, path)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to find template partials: %w", err)
	}

	pages := make(map[string]*template.Template)
	if err := fs.WalkDir(templateFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".tmpl" || strings.HasPrefix(path, "layout/") || strings.HasPrefix(path, "partial/") {
			return nil
		}
		layout := "layout/public.tmpl"
		if strings.HasPrefix(path, "admin/") {
			layout = "layout/admin.tmpl"
		} else if strings.HasPrefix(path, "user/") || strings.HasPrefix(path, "org/") {
			layout = "layout/account.tmpl"
		}
		files := append([]string{"layout/base.tmpl", layout}, partialPaths...)
		files = append(files, path)
		page, parseErr := template.New("page").Funcs(baseFuncs).ParseFS(templateFS, files...)
		if parseErr != nil {
			return fmt.Errorf("failed to parse template %s: %w", path, parseErr)
		}
		pages["template/"+path] = page
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to load templates: %w", err)
	}

	return pages, nil
}

func (r *Renderer) requestFuncs(baseURL, buildStamp string) template.FuncMap {
	return template.FuncMap{
		"path":                    func(parts ...any) string { return TemplatePath(baseURL, parts...) },
		"asset":                   func(parts ...any) string { return TemplateAsset(baseURL, buildStamp, parts...) },
		"databaseDegraded":        r.databaseDegraded.enabled,
		"databaseDegradedMessage": r.databaseDegraded.alertMessage,
	}
}

// Data is the base template context.
type Data struct {
	// BaseURL is the request's URL path prefix, empty when the app is served at /.
	BaseURL              string
	BasePath             string
	AppName              string
	AppDesc              string
	Version              string
	ServerStatus         string
	BuildStamp           string
	OfflineVariant       string
	RuntimeCSSURL        string
	ToastDuration        int
	ToastWarningDuration int
	ThemeColor           string
	SwaggerThemeURL      string
	GraphQLThemeURL      string
	PageStylesheets      []string
	PageScripts          []string
	RobotsNoIndex        bool
	MetaRefresh          bool
	Title                string
	CSRFToken            string
	Theme                string // dark|light|auto
	// Lang is the active language code, e.g. "en".
	Lang         string
	Timezone     string
	DateFormat   string
	TimeFormat   string
	FontSize     string
	ReduceMotion bool
	// Direction is ltr or rtl based on the active locale.
	Direction               string
	RegistrationOpen        bool
	MultiUserEnabled        bool
	SignedIn                bool
	DisableScripts          bool
	MaintenanceShell        bool
	AdminShell              bool
	FederationEnabled       bool
	ThemeNext               string
	ActiveLanguageName      string
	LanguageCookieSet       bool
	AvailableLanguages      []LangOption
	User                    interface{}
	NotificationItems       []NotificationView
	NotificationUnreadCount int
	NotificationBadge       string
	Announcements           []AnnouncementView
	Flash                   *Flash
	// HasConsentCookie is true when the request already carries a
	// cookie_consent cookie; the consent banner is rendered only when false
	// (server decides, so it works without JS) per AI.md PART 12/16.
	HasConsentCookie bool
	// Consent carries the banner text/links/labels; always non-nil so the
	// layout can render the banner when HasConsentCookie is false.
	Consent *ConsentView
	// CurrentPath is the request path+query, posted back with the consent
	// choice so a no-JS visitor is redirected to the page they were on.
	CurrentPath string
	// CurrentRoute is the path-only form of CurrentPath, including BaseURL.
	CurrentRoute    string
	TorRunning      bool
	TorEnabled      bool
	TorExposed      bool
	TorExpose       bool
	OnionAddress    string
	OnionLocation   string
	OnOverlay       bool
	GPCNotice       bool
	DNTNotice       bool
	I2PRunning      bool
	I2PEnabled      bool
	I2PExpose       bool
	I2PAddress      string
	PlatformRepoURL string
	DocsURL         string
	BuildDateTime   string
	// OperatorContent renders sanitized operator-authored branding fragments.
	OperatorContent  func(string) template.HTML
	TrackingTags     template.HTML
	TrackingNoscript template.HTML
}

// AnnouncementView is an active, server-rendered public service notice.
type AnnouncementView struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Role        string
	CSRFToken   string
	Dismissible bool
}

// NotificationView is the sanitized presentation data used by page-level
// notification lists and the shared header bell.
type NotificationView struct {
	ID               string
	Type             string
	Title            string
	Message          string
	Link             string
	Read             bool
	CreatedAt        string
	DisplayCreatedAt string
}

// TemplateBaseURL exposes the request prefix to Render without requiring each
// page-specific data type to repeat the field.
func (d Data) TemplateBaseURL() string { return d.BaseURL }

// TemplateBuildStamp supplies the version used for static asset cache keys.
func (d Data) TemplateBuildStamp() string { return d.BuildStamp }

// TemplatePath joins a request base URL and one or more path fragments.
func TemplatePath(baseURL string, parts ...any) string {
	var path strings.Builder
	for _, part := range parts {
		_, _ = fmt.Fprint(&path, part)
	}
	joinedPath := path.String()
	if strings.Contains(joinedPath, "://") || strings.HasPrefix(joinedPath, "mailto:") {
		return joinedPath
	}
	requestPath := strings.TrimLeft(joinedPath, "/")
	baseURL = strings.TrimRight(baseURL, "/")
	if requestPath == "" {
		if baseURL == "" {
			return "/"
		}
		return baseURL + "/"
	}
	return baseURL + "/" + requestPath
}

// TemplateAsset returns a base-path-aware static asset URL with the build stamp.
func TemplateAsset(baseURL, buildStamp string, parts ...any) string {
	var name strings.Builder
	for _, part := range parts {
		_, _ = fmt.Fprint(&name, part)
	}
	assetName := strings.TrimLeft(name.String(), "/")
	assetName = strings.TrimPrefix(assetName, "static/")
	assetURL := TemplatePath(baseURL, "/static/", assetName)
	if buildStamp == "" {
		return assetURL
	}
	return assetURL + "?v=" + url.QueryEscape(buildStamp)
}

// ConsentView is the rendered-ready cookie-consent banner context, derived
// from server.privacy.consent (PART 12). Message is pre-selected via
// PrivacyConfig.GetConsentMessage (data-sold aware).
type ConsentView struct {
	Message         string
	PolicyText      string
	PolicyURL       string
	AcceptText      string
	DeclineText     string
	Position        string
	ShowPreferences bool
	PreferencesText string
	DataSold        bool
}

// LangOption is a single entry in the language selector dropdown.
type LangOption struct {
	Code       string
	NativeName string
	Active     bool
}

// Flash is a one-shot UI notification.
type Flash struct {
	Type    string // success|danger|warn
	Message string
}

// Render executes the named page template and writes to w. On render error
// (including an unknown page name), writes 500.
func (r *Renderer) Render(w http.ResponseWriter, name string, data interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page, ok := r.pages[name]
	if !ok {
		log.Printf("template render error [%s]: unknown template", name)
		r.renderError(w)
		return
	}
	baseURL := ""
	if scoped, ok := data.(interface{ TemplateBaseURL() string }); ok {
		baseURL = scoped.TemplateBaseURL()
	} else if values, ok := data.(map[string]interface{}); ok {
		baseURL, _ = values["BaseURL"].(string)
	} else if values, ok := data.(map[string]string); ok {
		baseURL = values["BaseURL"]
	}
	requestPage, err := page.Clone()
	if err != nil {
		log.Printf("template render error [%s]: %v", name, err)
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	buildStamp := ""
	if stamped, ok := data.(interface{ TemplateBuildStamp() string }); ok {
		buildStamp = stamped.TemplateBuildStamp()
	} else if values, ok := data.(map[string]any); ok {
		buildStamp, _ = values["BuildStamp"].(string)
	} else if values, ok := data.(map[string]string); ok {
		buildStamp = values["BuildStamp"]
	}
	requestPage.Funcs(r.requestFuncs(baseURL, buildStamp))
	var output strings.Builder
	if err := requestPage.ExecuteTemplate(&output, "base", data); err != nil {
		log.Printf("template render error [%s]: %v", name, err)
		r.renderError(w)
		return
	}
	_, _ = io.WriteString(w, output.String())
}

// RenderContent executes a page's content block for composition inside an
// already-rendered page. The fragment still uses the page's escaping rules.
func (r *Renderer) RenderContent(name string, data interface{}) (template.HTML, error) {
	page, ok := r.pages[name]
	if !ok {
		return "", fmt.Errorf("template %q is not registered", name)
	}
	requestPage, err := page.Clone()
	if err != nil {
		return "", err
	}
	baseURL := ""
	if scoped, ok := data.(interface{ TemplateBaseURL() string }); ok {
		baseURL = scoped.TemplateBaseURL()
	} else if values, ok := data.(map[string]interface{}); ok {
		baseURL, _ = values["BaseURL"].(string)
	} else if values, ok := data.(map[string]string); ok {
		baseURL = values["BaseURL"]
	}
	buildStamp := ""
	if stamped, ok := data.(interface{ TemplateBuildStamp() string }); ok {
		buildStamp = stamped.TemplateBuildStamp()
	} else if values, ok := data.(map[string]any); ok {
		buildStamp, _ = values["BuildStamp"].(string)
	} else if values, ok := data.(map[string]string); ok {
		buildStamp = values["BuildStamp"]
	}
	requestPage.Funcs(r.requestFuncs(baseURL, buildStamp))
	var output strings.Builder
	if err := requestPage.ExecuteTemplate(&output, "content", data); err != nil {
		return "", err
	}
	return template.HTML(output.String()), nil
}

func (r *Renderer) renderError(w http.ResponseWriter) {
	page, ok := r.pages["template/page/error.tmpl"]
	if !ok {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	requestPage, err := page.Clone()
	if err != nil {
		http.Error(w, i18n.T(i18n.DefaultLanguage(), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	requestPage.Funcs(r.requestFuncs("", ""))
	lang := i18n.DefaultLanguage()
	data := struct {
		Data
		Code                      int
		Title                     string
		Message                   string
		Maintenance               any
		MissingMaintenanceContact bool
	}{Data: Data{Lang: lang, Theme: "dark"}, Code: http.StatusInternalServerError, Title: i18n.T(lang, "errors.server_error_title"), Message: i18n.T(lang, "errors.server_error_message")}
	var output strings.Builder
	if err := requestPage.ExecuteTemplate(&output, "base", data); err != nil {
		http.Error(w, i18n.T(lang, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(output.String()))
}

// StaticHandler returns an http.Handler that serves embedded static files.
func StaticHandler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		// Exit code 1 (general error) per AI.md's CLI Exit Codes table.
		log.Printf("failed to create static sub-FS: %v", err)
		os.Exit(1)
	}
	return http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
}

var startTime = time.Now()

// Uptime returns the number of seconds since process start.
func Uptime() int64 { return int64(time.Since(startTime).Seconds()) }
