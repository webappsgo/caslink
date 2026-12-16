package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

var debugSecretAssignment = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|encryption[_-]?key|signing[_-]?key|hmac[_-]?key|credential|authorization|session|csrf|cookie|dsn)(["']?\s*[:=]\s*["']?)[^\s,;"']+`)
var debugBearerValue = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*`)

// registerDebugRoutes adds diagnostics only when the explicit debug flag is enabled.
func (s *Server) registerDebugRoutes(router chi.Router, pages *handler.PagesHandler) {
	if s.config == nil || !s.config.CLI.Debug {
		return
	}
	router.Route("/debug", func(r chi.Router) {
		r.Use(s.requireOperatorToken)
		r.Get("/pprof", debugPprofIndex)
		r.Get("/pprof/cmdline", binaryCmdline)
		r.Get("/pprof/profile", pprof.Profile)
		r.Get("/pprof/symbol", pprof.Symbol)
		r.Post("/pprof/symbol", pprof.Symbol)
		r.Get("/pprof/trace", pprof.Trace)
		for _, name := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
			r.Get("/pprof/"+name, pprof.Handler(name).ServeHTTP)
		}
		r.Get("/vars", s.handleDebugVars)
		r.Get("/config", s.handleDebugConfig)
		r.Get("/routes", s.handleDebugRoutes)
		r.Get("/cache", s.handleDebugCache)
		r.Get("/db", s.handleDebugDB)
		r.Get("/scheduler", s.handleDebugScheduler)
		r.Get("/memory", s.handleDebugMemory)
		r.Get("/goroutines", s.handleDebugGoroutines)
		r.Get("/error500", pages.DebugError500)
		r.Get("/components", s.handleDebugComponents)
	})
}

func debugPprofIndex(w http.ResponseWriter, r *http.Request) {
	request := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = "/debug/pprof/"
	request.URL = &urlCopy
	pprof.Index(w, request)
}

func (s *Server) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		validPrefix := strings.HasPrefix(header, prefix)
		candidate := ""
		if validPrefix {
			candidate = strings.TrimSpace(strings.TrimPrefix(header, prefix))
		}
		got := sha256.Sum256([]byte(candidate))
		operatorHash := s.operatorHashSnapshot()
		if !validPrefix || len(operatorHash) != sha256.Size || subtle.ConstantTimeCompare(got[:], operatorHash) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "Operator token required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func binaryCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, filepathBase(os.Args[0]))
}

func filepathBase(path string) string {
	if i := strings.LastIndexAny(path, "/\\"); i >= 0 {
		return path[i+1:]
	}
	return path
}

func (s *Server) handleDebugConfig(w http.ResponseWriter, _ *http.Request) {
	data, err := json.Marshal(s.config)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Configuration unavailable")
		return
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Configuration unavailable")
		return
	}
	writeDebugJSON(w, http.StatusOK, sanitizeDebugValue(value, ""))
}

func (s *Server) handleDebugRoutes(w http.ResponseWriter, _ *http.Request) {
	routes := make([]map[string]string, 0)
	err := chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, map[string]string{"method": method, "route": route})
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Route inventory unavailable")
		return
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i]["route"] == routes[j]["route"] {
			return routes[i]["method"] < routes[j]["method"]
		}
		return routes[i]["route"] < routes[j]["route"]
	})
	writeDebugJSON(w, http.StatusOK, map[string]any{"count": len(routes), "routes": routes})
}

func (s *Server) handleDebugCache(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || s.store.Cache == nil {
		writeDebugJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	stats := s.store.Cache.PoolStats()
	result := map[string]any{"available": true, "hits": stats.Hits, "misses": stats.Misses, "timeouts": stats.Timeouts, "total_conns": stats.TotalConns, "idle_conns": stats.IdleConns, "stale_conns": stats.StaleConns}
	if info, err := s.store.Cache.Info(r.Context(), "stats", "memory").Result(); err == nil {
		result["server_info"] = selectedCacheInfo(info)
	}
	writeDebugJSON(w, http.StatusOK, result)
}

func (s *Server) handleDebugDB(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeDebugJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	stats, err := s.store.Stats()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Database statistics unavailable")
		return
	}
	writeDebugJSON(w, http.StatusOK, stats)
}

func (s *Server) handleDebugScheduler(w http.ResponseWriter, _ *http.Request) {
	if s.scheduler == nil {
		writeDebugJSON(w, http.StatusOK, map[string]any{"available": false, "tasks": []any{}})
		return
	}
	writeDebugJSON(w, http.StatusOK, map[string]any{"available": true, "tasks": s.scheduler.Status()})
}

func (s *Server) handleDebugMemory(w http.ResponseWriter, _ *http.Request) {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	writeDebugJSON(w, http.StatusOK, map[string]any{"memstats": stats, "goroutines": runtime.NumGoroutine()})
}

func (s *Server) handleDebugGoroutines(w http.ResponseWriter, _ *http.Request) {
	buffer := make([]byte, 2<<20)
	n := runtime.Stack(buffer, true)
	stack := string(buffer[:n])
	writeDebugJSON(w, http.StatusOK, map[string]any{"count": runtime.NumGoroutine(), "stack_summary": summarizeStacks(stack)})
}

func summarizeStacks(stack string) []string {
	lines := strings.Split(stack, "\n")
	result := make([]string, 0, runtime.NumGoroutine())
	for _, line := range lines {
		if strings.HasPrefix(line, "goroutine ") {
			result = append(result, line)
		}
	}
	return result
}

func (s *Server) handleDebugVars(w http.ResponseWriter, _ *http.Request) {
	values := map[string]any{"cmdline": filepathBase(os.Args[0]), "memstats": memoryStats()}
	expvar.Do(func(v expvar.KeyValue) {
		if v.Key == "cmdline" {
			return
		}
		var raw any
		if err := json.Unmarshal([]byte(v.Value.String()), &raw); err == nil {
			values[v.Key] = sanitizeDebugValue(raw, v.Key)
		} else {
			values[v.Key] = sanitizeDebugText(v.Value.String())
		}
	})
	writeDebugJSON(w, http.StatusOK, values)
}

func writeDebugJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = jsonutil.Write(w, value)
}

func memoryStats() map[string]any {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return map[string]any{"alloc_bytes": stats.Alloc, "total_alloc_bytes": stats.TotalAlloc, "sys_bytes": stats.Sys, "heap_objects": stats.HeapObjects, "num_gc": stats.NumGC}
}

func sanitizeDebugValue(value any, key string) any {
	if isSensitiveDebugKey(key) {
		return "xxxxx"
	}
	switch typed := value.(type) {
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for k, v := range typed {
			clean[k] = sanitizeDebugValue(v, k)
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for i, v := range typed {
			clean[i] = sanitizeDebugValue(v, key)
		}
		return clean
	case string:
		return sanitizeDebugText(typed)
	default:
		return value
	}
}

func isSensitiveDebugKey(key string) bool {
	key = strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(key))
	for _, part := range []string{"password", "passwd", "secret", "token", "key", "credential", "authorization", "dsn", "session", "csrf", "cookie", "pepper", "salt"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

func sanitizeDebugText(value string) string {
	parsed, err := url.Parse(value)
	if err == nil && (parsed.Scheme != "" || parsed.Host != "") {
		if parsed.User != nil {
			parsed.User = url.UserPassword("xxxxx", "xxxxx")
		}
		query := parsed.Query()
		for key := range query {
			if isSensitiveDebugKey(key) {
				query.Set(key, "xxxxx")
			}
		}
		parsed.RawQuery = query.Encode()
		value = parsed.String()
	}
	value = debugBearerValue.ReplaceAllString(value, `${1}xxxxx`)
	return debugSecretAssignment.ReplaceAllString(value, `${1}${2}xxxxx`)
}

func selectedCacheInfo(info string) map[string]string {
	allowed := map[string]bool{"used_memory": true, "used_memory_peak": true, "evicted_keys": true, "keyspace_hits": true, "keyspace_misses": true, "connected_clients": true, "total_commands_processed": true}
	selected := make(map[string]string)
	for _, line := range strings.Split(info, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && allowed[key] {
			selected[key] = value
		}
	}
	return selected
}

func (s *Server) handleDebugComponents(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	activeLanguageName := lang
	direction := "ltr"
	for _, language := range i18n.Languages() {
		if language.Code == lang {
			activeLanguageName = language.NativeName
			direction = language.Direction
			break
		}
	}
	appName := s.config.Server.Branding.Title
	if appName == "" {
		appName = "Caslink"
	}
	data := componentGalleryPageData{Data: tmpl.Data{
		BaseURL: s.config.Server.BaseURL, AppName: appName, AppDesc: s.config.Server.Branding.Description,
		Version: s.Version, BuildStamp: s.buildStamp(), Title: i18n.T(lang, "debug.gallery.title"),
		Theme: "dark", Lang: lang, Direction: direction, ActiveLanguageName: activeLanguageName, CurrentPath: r.URL.Path,
		CurrentRoute: r.URL.Path, RobotsNoIndex: true, HasConsentCookie: true,
		BuildDateTime: s.BuildDate,
	}, GalleryComponents: componentGalleryComponents(lang), GalleryThemes: []string{"dark", "light"}, GalleryDirections: []string{"ltr", "rtl"}}
	if cookie, err := r.Cookie("theme"); err == nil && cookie.Value == "light" {
		data.Theme = "light"
	}
	w.Header().Set("Cache-Control", "no-store")
	s.renderer.Render(w, "template/page/debug/components.tmpl", data)
}

type componentGalleryPageData struct {
	tmpl.Data
	GalleryComponents []galleryComponent
	GalleryThemes     []string
	GalleryDirections []string
}

type galleryComponent struct {
	Name     string
	LabelKey string
	States   []galleryState
}

type galleryState struct {
	Name     string
	LabelKey string
	Example  template.HTML
}

func componentGalleryComponents(lang string) []galleryComponent {
	components := []galleryComponent{
		{LabelKey: "debug.gallery.component.button", Name: "button", States: []galleryState{{Name: "default"}, {Name: "hover"}, {Name: "active"}, {Name: "focus-visible"}, {Name: "disabled"}, {Name: "loading"}}},
		{LabelKey: "debug.gallery.component.link", Name: "link", States: []galleryState{{Name: "default"}, {Name: "hover"}, {Name: "focus-visible"}, {Name: "current"}}},
		{LabelKey: "debug.gallery.component.input", Name: "input", States: []galleryState{{Name: "default"}, {Name: "hover"}, {Name: "focus"}, {Name: "invalid"}, {Name: "disabled"}, {Name: "read-only"}}},
		{LabelKey: "debug.gallery.component.select", Name: "select", States: []galleryState{{Name: "default"}, {Name: "hover"}, {Name: "focus"}, {Name: "invalid"}, {Name: "disabled"}, {Name: "read-only"}}},
		{LabelKey: "debug.gallery.component.textarea", Name: "textarea", States: []galleryState{{Name: "default"}, {Name: "hover"}, {Name: "focus"}, {Name: "invalid"}, {Name: "disabled"}, {Name: "read-only"}}},
		{LabelKey: "debug.gallery.component.toggle", Name: "toggle", States: galleryStates("off", "on", "focus", "off-disabled", "on-disabled")},
		{LabelKey: "debug.gallery.component.checkbox", Name: "checkbox", States: galleryStates("off", "on", "focus", "off-disabled", "on-disabled", "indeterminate")},
		{LabelKey: "debug.gallery.component.radio", Name: "radio", States: galleryStates("off", "on", "focus", "off-disabled", "on-disabled")},
		{LabelKey: "debug.gallery.component.tile", Name: "tile", States: galleryStates("default", "hover", "selected", "focus", "disabled")},
		{LabelKey: "debug.gallery.component.badge", Name: "badge", States: galleryStates("ok", "warning", "error", "info", "neutral")},
		{LabelKey: "debug.gallery.component.status", Name: "status", States: galleryStates("ok", "warning", "error", "info", "neutral")},
		{LabelKey: "debug.gallery.component.alert", Name: "alert", States: galleryStates("info", "success", "warning", "error")},
		{LabelKey: "debug.gallery.component.toast", Name: "toast", States: galleryStates("info", "success", "warning", "error")},
		{LabelKey: "debug.gallery.component.table", Name: "table", States: galleryStates("empty", "one-row", "many-rows", "sorted")},
		{LabelKey: "debug.gallery.component.modal", Name: "modal", States: galleryStates("open", "closing", "focus-trapped", "backdrop")},
		{LabelKey: "debug.gallery.component.popover", Name: "popover", States: galleryStates("open", "closing", "focus-trapped", "backdrop")},
		{LabelKey: "debug.gallery.component.hub-entry", Name: "hub-entry", States: galleryStates("default", "hover", "focus-visible")},
		{LabelKey: "debug.gallery.component.hub-list", Name: "hub-list", States: galleryStates("default", "hover", "focus-visible")},
		{LabelKey: "debug.gallery.component.form-group", Name: "form-group", States: galleryStates("default", "error", "success")},
		{LabelKey: "debug.gallery.component.navigation", Name: "navigation", States: galleryStates("default", "current", "expanded")},
		{LabelKey: "debug.gallery.component.header-footer", Name: "header-footer", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.info-list", Name: "info-list", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.empty-state", Name: "empty-state", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.site-banner", Name: "site-banner", States: galleryStates("info", "warning", "error", "success")},
		{LabelKey: "debug.gallery.component.icon", Name: "icon", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.cookie-banner", Name: "cookie-banner", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.code-copy", Name: "code-copy", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.stats-list", Name: "stats-list", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.admin-shell", Name: "admin-shell", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.theme-toggle", Name: "theme-toggle", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.skip-link", Name: "skip-link", States: galleryStates("default")},
		{LabelKey: "debug.gallery.component.search-form", Name: "search-form", States: galleryStates("default", "hover", "active", "focus-visible", "disabled", "loading", "invalid", "no-results")},
		{LabelKey: "debug.gallery.component.url-shortener-form", Name: "url-shortener-form", States: galleryStates("default", "hover", "active", "focus-visible", "disabled", "loading", "invalid", "created")},
		{LabelKey: "debug.gallery.component.filter-bar", Name: "filter-bar", States: galleryStates("default", "invalid")},
		{LabelKey: "debug.gallery.component.result-list", Name: "result-list", States: galleryStates("default", "no-results")},
		{LabelKey: "debug.gallery.component.result-item", Name: "result-item", States: galleryStates("default", "hover", "focus-visible", "long-content")},
		{LabelKey: "debug.gallery.component.pagination", Name: "pagination", States: galleryStates("first-page", "middle-page", "last-page", "one-page", "focus-visible")},
		{LabelKey: "debug.gallery.component.tag", Name: "tag", States: galleryStates("default", "hover", "focus-visible", "removable")},
		{LabelKey: "debug.gallery.component.stat", Name: "stat", States: galleryStates("short-value", "long-value")},
		{LabelKey: "debug.gallery.component.progress", Name: "progress", States: galleryStates("determinate", "indeterminate")},
	}
	for i := range components {
		for j := range components[i].States {
			state := &components[i].States[j]
			state.LabelKey = "debug.gallery.state." + state.Name
			var examples strings.Builder
			sizes := galleryComponentSizes(components[i].Name)
			if len(sizes) == 0 {
				examples.WriteString(galleryStateExample(state.Name, componentExample(lang, components[i].Name, state.Name, "")))
			} else {
				for _, size := range sizes {
					examples.WriteString(galleryStateExample(state.Name, componentExample(lang, components[i].Name, state.Name, size)))
				}
			}
			state.Example = template.HTML(examples.String())
		}
	}
	return components
}

func galleryStateExample(state, example string) string {
	return `<div data-gallery-state="` + state + `">` + example + `</div>`
}

func galleryStates(names ...string) []galleryState {
	states := make([]galleryState, 0, len(names))
	for _, name := range names {
		states = append(states, galleryState{Name: name})
	}
	return states
}

func galleryComponentSizes(component string) []string {
	switch component {
	case "button", "tile":
		return []string{"sm", "lg", "xl"}
	case "input", "select", "textarea", "toggle":
		return []string{"sm", "lg"}
	case "badge":
		return []string{"sm", "lg"}
	case "table":
		return []string{"sm"}
	case "empty-state":
		return []string{"lg", "xl"}
	case "progress":
		return []string{"sm", "lg"}
	case "icon":
		return []string{"sm", "md", "lg", "xl"}
	default:
		return nil
	}
}

func debugGalleryText(lang, key string) string {
	translationKey := "debug.gallery." + key
	text := i18n.T(lang, translationKey)
	if text == translationKey {
		text = i18n.T(lang, "pages."+key)
	}
	return html.EscapeString(text)
}

func componentExample(lang, component, state, size string) string {
	class := ""
	attrs := ""
	label := debugGalleryText(lang, "state."+state)
	example := debugGalleryText(lang, "example")
	errorText := debugGalleryText(lang, "invalid_message")
	sizeAttr := ""
	if size != "" {
		sizeAttr = ` data-gallery-size="` + size + `"`
	} else if len(galleryComponentSizes(component)) > 0 {
		sizeAttr = ` data-gallery-size="md"`
	}
	switch state {
	case "disabled", "off-disabled":
		attrs += ` disabled`
	case "loading":
		attrs += ` aria-busy="true"`
	case "active":
		attrs += ` aria-pressed="true"`
	case "focus", "focus-visible":
		attrs += ` autofocus tabindex="0"`
	case "current":
		attrs += ` aria-current="page"`
	case "invalid":
		attrs += ` aria-invalid="true"`
	case "on", "on-disabled":
		if component == "toggle" || component == "checkbox" || component == "radio" {
			attrs += ` checked`
		}
	}
	if state == "on-disabled" {
		attrs += ` disabled`
	}
	switch component {
	case "button":
		class = "btn btn-primary"
		if size != "md" {
			class += " btn-" + size
		}
		spinner := ""
		if state == "loading" {
			spinner = `<span class="spinner" aria-hidden="true"></span>`
		}
		button := fmt.Sprintf(`<button class="%s"%s%s>%s%s</button>`, class, sizeAttr, attrs, spinner, label)
		for _, variant := range []string{"secondary", "danger", "ghost"} {
			button += fmt.Sprintf(`<button class="btn btn-%s btn-%s"%s%s>%s</button>`, variant, size, sizeAttr, attrs, label)
		}
		button += fmt.Sprintf(`<button class="btn btn-icon btn-%s" aria-label="%s"%s%s>●</button><button class="btn btn-primary btn--block btn-%s"%s%s>%s</button>`, size, label, sizeAttr, attrs, size, sizeAttr, attrs, label)
		return `<div class="cluster">` + button + `</div>`
	case "link":
		return fmt.Sprintf(`<a class="nav-link" href="#"%s>%s</a>`, attrs, label)
	case "hub-entry", "hub-list":
		return fmt.Sprintf(`<ul class="hub-list"><li class="hub-item"><a class="hub-link" href="#"%s><span class="hub-title">%s</span><span class="hub-desc">%s</span></a></li></ul>`, attrs, label, example)
	case "input":
		if state == "read-only" {
			attrs += ` readonly`
		}
		field := fmt.Sprintf(`<input class="input input-%s" aria-label="%s" value="%s"%s%s>`, size, label, example, sizeAttr, attrs)
		if state == "invalid" {
			field = strings.Replace(field, `aria-label="`, `aria-describedby="debug-gallery-invalid-help" aria-label="`, 1)
			return `<div class="form-group">` + field + `<span class="form-group-error">` + errorText + `</span></div>`
		}
		return field
	case "select":
		if state == "read-only" {
			attrs += ` aria-readonly="true"`
		}
		field := fmt.Sprintf(`<select class="input input-%s" aria-label="%s"%s%s><option>%s</option></select>`, size, label, sizeAttr, attrs, example)
		if state == "invalid" {
			field = strings.Replace(field, `aria-label="`, `aria-describedby="debug-gallery-invalid-help" aria-label="`, 1)
			return `<div class="form-group">` + field + `<span class="form-group-error">` + errorText + `</span></div>`
		}
		return field
	case "textarea":
		if state == "read-only" {
			attrs += ` readonly`
		}
		field := fmt.Sprintf(`<textarea class="input input-%s" aria-label="%s"%s%s>%s</textarea>`, size, label, sizeAttr, attrs, example)
		if state == "invalid" {
			field = strings.Replace(field, `aria-label="`, `aria-describedby="debug-gallery-invalid-help" aria-label="`, 1)
			return `<div class="form-group">` + field + `<span class="form-group-error">` + errorText + `</span></div>`
		}
		return field
	case "toggle":
		return fmt.Sprintf(`<label class="toggle toggle-%s"><input type="checkbox" role="switch" aria-label="%s"%s><span class="toggle-track"%s><span class="toggle-thumb"></span></span><span class="toggle-label">%s</span></label>`, size, label, attrs, sizeAttr, label)
	case "checkbox":
		if state == "indeterminate" {
			return fmt.Sprintf(`<button class="check" type="button" role="checkbox" aria-checked="mixed" aria-label="%s"><span class="check-box">−</span><span class="check-label">%s</span></button>`, label, label)
		}
		return fmt.Sprintf(`<label class="check"><input type="checkbox" aria-label="%s"%s><span class="check-box"></span><span class="check-label">%s</span></label>`, label, attrs, label)
	case "radio":
		typeName := component
		return fmt.Sprintf(`<label class="check"><input type="%s" aria-label="%s"%s><span class="check-box"></span><span class="check-label">%s</span></label>`, typeName, label, attrs, label)
	case "tile":
		check := ""
		if state == "selected" {
			check = `<span class="tile-check" aria-hidden="true">✓</span>`
		}
		return fmt.Sprintf(`<button class="tile tile-%s" role="radio" aria-checked="%t"%s%s>%s<span class="tile-icon">●</span><span class="tile-label">%s</span></button>`, size, state == "selected", sizeAttr, attrs, check, label)
	case "badge":
		badges := fmt.Sprintf(`<span class="badge badge-%s badge-%s"%s>%s</span>`, state, size, sizeAttr, label)
		for _, variant := range []string{"production", "development", "debug"} {
			badges += fmt.Sprintf(`<span class="badge badge-%s badge-%s"%s>%s</span>`, variant, size, sizeAttr, label)
		}
		return badges
	case "status":
		return fmt.Sprintf(`<span class="status status-%s"><span class="status-icon" aria-hidden="true">●</span><span class="status-text">%s</span></span>`, state, label)
	case "alert":
		role := "status"
		if state == "error" {
			role = "alert"
		}
		return fmt.Sprintf(`<div class="alert alert-%s" role="%s"><span class="alert-title">%s</span><span>%s</span></div>`, state, role, label, label)
	case "toast":
		return fmt.Sprintf(`<div class="toast-container"><div class="toast toast-%s" role="status"><span class="toast-icon" aria-hidden="true">●</span><span class="toast-message">%s</span><span class="toast-progress" aria-hidden="true"></span><button class="toast-close" type="button" aria-label="%s">×</button></div></div>`, state, label, debugGalleryText(lang, "close"))
	case "table":
		if state == "empty" {
			return `<div class="table-wrapper"><table class="data-table" data-gallery-size="sm"><thead><tr><th scope="col">` + debugGalleryText(lang, "name") + `</th></tr></thead><tbody></tbody></table><p>` + debugGalleryText(lang, "no_rows") + `</p></div>`
		}
		rows := `<tr><td>` + debugGalleryText(lang, "one") + `</td></tr>`
		if state == "many-rows" {
			rows = `<tr><td>` + debugGalleryText(lang, "one") + `</td></tr><tr><td>` + debugGalleryText(lang, "two") + `</td></tr><tr><td>` + debugGalleryText(lang, "three") + `</td></tr>`
		}
		sort := ``
		if state == "sorted" {
			sort = ` aria-sort="ascending"`
		}
		return `<div class="table-wrapper"><table class="data-table"` + sizeAttr + `><thead><tr><th scope="col"` + sort + `>` + debugGalleryText(lang, "name") + `</th></tr></thead><tbody>` + rows + `</tbody></table></div>`
	case "modal":
		openModal := ""
		modalAria := ""
		if state == "focus-trapped" || state == "backdrop" {
			modalAria = ` aria-modal="true"`
		}
		if state == "focus-trapped" || state == "backdrop" {
			openModal = `<button class="btn btn-secondary" type="button" data-gallery-modal-open>` + debugGalleryText(lang, "show") + `</button>`
		}
		return fmt.Sprintf(`%s<dialog class="modal" open data-state="%s"%s aria-label="%s"><div class="modal-body">%s</div><div class="modal-actions"><button class="btn btn-secondary" type="button" data-gallery-modal-close autofocus>%s</button></div></dialog><div class="modal-backdrop" aria-hidden="true"></div>`, openModal, state, modalAria, label, label, debugGalleryText(lang, "close"))
	case "popover":
		return fmt.Sprintf(`<button type="button" data-gallery-popover-toggle>%s</button><div popover="manual" class="section-card" role="dialog" tabindex="-1" aria-label="%s" data-state="%s"><p>%s</p><button type="button" data-gallery-popover-toggle>%s</button></div>`, debugGalleryText(lang, "show"), label, state, label, debugGalleryText(lang, "close"))
	case "form-group":
		if state == "error" {
			return `<div class="form-group form-group--error"><label class="form-group-label">` + example + `<input class="input" aria-invalid="true" aria-describedby="debug-gallery-invalid-help"></label><span class="form-group-error">` + errorText + `</span></div>`
		}
		if state == "success" {
			return `<div class="form-group form-group--success"><label class="form-group-label">` + example + `<input class="input" aria-describedby="debug-gallery-help"></label><span class="form-group-help">` + debugGalleryText(lang, "state.success") + `</span></div>`
		}
		return `<div class="form-group"><label class="form-group-label">` + example + `<input class="input" aria-describedby="debug-gallery-help"></label><span class="form-group-help">` + debugGalleryText(lang, "help") + `</span></div>`
	case "navigation":
		drawer := `<input class="nav-checkbox visually-hidden" id="debug-navigation-toggle" type="checkbox" aria-label="` + debugGalleryText(lang, "component.navigation") + `"><header class="site-header"><label class="nav-toggle" for="debug-navigation-toggle">` + debugGalleryText(lang, "component.navigation") + `</label><nav class="nav-links"><a class="nav-link" href="#">` + label + `</a></nav></header><nav class="nav-panel"><a class="nav-close" href="#">` + debugGalleryText(lang, "close") + `</a>`
		if state == "expanded" {
			return drawer + `<div class="nav-links"><a class="nav-link" href="#" aria-expanded="true">` + label + `</a></div></nav><label class="nav-overlay" aria-hidden="true"></label>`
		}
		if state == "current" {
			return drawer + `<div class="nav-links"><a class="nav-link" href="#" aria-current="page">` + label + `</a></div></nav><label class="nav-overlay" aria-hidden="true"></label>`
		}
		return drawer + `<div class="nav-links"><a class="nav-link" href="#">` + label + `</a></div></nav><label class="nav-overlay" aria-hidden="true"></label>`
	case "header-footer":
		return `<header class="site-header"><a class="site-brand" href="#">Caslink</a><div class="site-header-actions"><a class="site-header-link" href="#">` + debugGalleryText(lang, "settings") + `</a></div></header><footer class="site-footer"><span class="footer-onion"></span><span class="footer-i2p"></span>` + debugGalleryText(lang, "footer") + `</footer>`
	case "info-list":
		return `<dl class="info-list"><dt class="info-label">` + debugGalleryText(lang, "name") + `</dt><dd class="info-value">` + example + `</dd></dl>`
	case "empty-state":
		class := "empty-state"
		if size != "" {
			class += " empty-state-" + size
		}
		return `<section class="` + class + `"` + sizeAttr + `><span class="empty-state-icon">●</span><h3 class="empty-state-title">` + debugGalleryText(lang, "empty_title") + `</h3><p class="empty-state-message">` + debugGalleryText(lang, "empty_message") + `</p></section>`
	case "site-banner":
		return fmt.Sprintf(`<aside class="site-banner site-banner-%s"><span class="site-banner-icon">●</span><span class="site-banner-text">%s</span><button class="site-banner-dismiss site-banner-close" type="button" aria-label="%s">×</button></aside>`, state, label, debugGalleryText(lang, "dismiss"))
	case "icon":
		class := "icon"
		if size != "md" {
			class += " icon-" + size
		}
		return `<span class="` + class + `"` + sizeAttr + ` aria-hidden="true">●</span>`
	case "cookie-banner":
		return `<aside class="cookie-banner"><div class="cookie-banner-content"><span class="cookie-message">` + debugGalleryText(lang, "cookie_preferences") + `</span><a class="policy-link" href="#">` + debugGalleryText(lang, "policy") + `</a><div class="cookie-buttons"><button class="btn btn-secondary btn-accept">` + debugGalleryText(lang, "accept") + `</button><button class="btn btn-secondary btn-decline">` + debugGalleryText(lang, "decline") + `</button></div></div></aside>`
	case "code-copy":
		copy := debugGalleryText(lang, "copy")
		return `<div class="code-block"><code class="long-string monospace-data">caslink-example-code</code><span class="copy-value" aria-hidden="true">caslink-example-code</span><span class="onion-address" tabindex="0" translate="no">example.onion</span><span class="i2p-address" tabindex="0" translate="no">example.i2p</span><span class="ip-address" translate="no">192.0.2.1</span><span class="api-token" translate="no">xxxxx</span><span class="hash" translate="no">00000000</span><button class="copy-btn" type="button" aria-label="` + copy + `"><span class="copy-icon" aria-hidden="true">⧉</span><span class="copy-text">` + copy + `</span></button></div>`
	case "stats-list":
		return `<div class="stats-grid"><div class="section-card"><strong>1</strong><span>` + example + `</span></div></div><ul class="feature-list"><li class="feature-enabled">` + debugGalleryText(lang, "enabled") + `</li><li class="feature-disabled">` + debugGalleryText(lang, "state.disabled") + `</li></ul><ul class="node-list"><li>caslink-node</li></ul>`
	case "admin-shell":
		return `<div class="topbar"><span>` + debugGalleryText(lang, "admin") + `</span><button class="notification-bell" aria-label="` + debugGalleryText(lang, "notifications") + `">●</button><div class="profile-menu"><span class="avatar" aria-hidden="true">A</span></div></div><aside class="sidebar"><a class="dropdown-item" href="#">` + debugGalleryText(lang, "settings") + `</a></aside><footer class="admin-footer">` + debugGalleryText(lang, "admin_footer") + `</footer>`
	case "theme-toggle":
		return `<form class="theme-toggle-form"><button class="theme-button" type="submit">` + debugGalleryText(lang, "switch_theme") + `</button></form>`
	case "skip-link":
		return `<a class="skip-link" href="#main-content">` + debugGalleryText(lang, "skip_to_content") + `</a>`
	case "search-form":
		form := func(invalid bool) string {
			inputAttrs := ""
			message := ""
			if invalid {
				inputAttrs = ` aria-invalid="true" aria-describedby="debug-gallery-invalid-help"`
				message = `<span class="form-group-error" role="alert">` + errorText + `</span>`
			}
			buttonAttrs := ""
			switch state {
			case "disabled":
				buttonAttrs = ` disabled`
			case "loading":
				buttonAttrs = ` aria-busy="true" data-loading-text="` + label + `"`
			case "focus-visible":
				buttonAttrs = ` autofocus tabindex="0"`
			}
			return `<form class="search-form" role="search" method="get" action="#" aria-label="` + debugGalleryText(lang, "component.search-form") + `"><div class="search-form-row"><input class="input" name="q" type="search" value="` + example + `" placeholder="` + example + `" aria-label="` + debugGalleryText(lang, "component.search-form") + `"` + inputAttrs + `><button class="btn btn-primary" type="submit"` + buttonAttrs + `>` + debugGalleryText(lang, "show") + `</button></div>` + message + `</form>`
		}
		if state == "no-results" {
			return `<div class="stack">` + form(false) + `<section class="empty-state"><span class="empty-state-icon" aria-hidden="true">⌕</span><h3 class="empty-state-title">` + debugGalleryText(lang, "empty_title") + `</h3><p class="empty-state-message">` + debugGalleryText(lang, "empty_message") + `</p></section></div>`
		}
		return form(state == "invalid")
	case "url-shortener-form":
		inputAttrs := ""
		buttonAttrs := ""
		message := ""
		if state == "invalid" {
			inputAttrs = ` aria-invalid="true" aria-describedby="debug-gallery-invalid-help"`
			message = `<span class="form-group-error" role="alert">` + errorText + `</span>`
		}
		switch state {
		case "disabled":
			inputAttrs += ` disabled`
			buttonAttrs = ` disabled`
		case "loading":
			buttonAttrs = ` aria-busy="true" data-loading-text="` + debugGalleryText(lang, "shorten") + `"`
		case "focus-visible":
			inputAttrs += ` autofocus`
		}
		spinner := ""
		if state == "loading" {
			spinner = `<span class="spinner" aria-hidden="true"></span>`
		}
		form := `<form class="url-shortener-form" method="post" action="#"><input type="hidden" name="csrf_token" value="gallery-csrf-token"><label class="form-group"><span>` + debugGalleryText(lang, "destination_url") + `</span><input class="input input-lg" name="long_url" type="url" required` + inputAttrs + `></label><label class="form-group"><span>` + debugGalleryText(lang, "custom_code_optional") + `</span><input class="input input-lg" name="custom_code" type="text" maxlength="50"></label><button class="btn btn-primary btn-lg url-shortener-submit" type="submit"` + buttonAttrs + `>` + spinner + debugGalleryText(lang, "shorten") + `</button>` + message + `</form>`
		if state == "created" {
			return form + `<ol class="result-list"><li class="result-item"><span class="result-title">` + debugGalleryText(lang, "short_url") + `</span><a class="long-string" href="/example">/example</a></li></ol>`
		}
		return form
	case "filter-bar":
		invalidAttrs := ""
		message := ""
		if state == "invalid" {
			invalidAttrs = ` aria-invalid="true" aria-describedby="debug-gallery-invalid-help"`
			message = `<span class="form-group-error" role="alert">` + errorText + `</span>`
		}
		return `<form class="search-form" method="get" action="#"><div class="filter-bar"><div class="filter-bar-field"><label class="form-group-label">` + debugGalleryText(lang, "component.filter-bar") + `<select class="input input-sm" name="sort"` + invalidAttrs + `><option>` + debugGalleryText(lang, "state.default") + `</option><option>` + debugGalleryText(lang, "state.current") + `</option></select></label></div><button class="btn btn-ghost btn-sm" type="submit">` + debugGalleryText(lang, "close") + `</button></div>` + message + `</form>`
	case "result-list", "result-item":
		itemTitle := example
		itemURL := "https://example.com/short-link"
		if state == "long-content" {
			itemTitle = strings.TrimSpace(strings.Repeat(example+" ", 12))
			itemURL = "https://example.com/" + strings.Repeat("long-path-segment-", 8)
		}
		linkAttrs := ""
		if state == "focus-visible" {
			linkAttrs = ` autofocus tabindex="0"`
		}
		item := `<li class="result-item"><a class="result-title" href="` + itemURL + `"` + linkAttrs + `>` + itemTitle + `</a><p class="result-meta"><span class="long-string">` + itemURL + `</span></p><p class="result-desc">` + example + `</p><div class="result-actions"><a class="btn btn-secondary btn-sm" href="` + itemURL + `">` + debugGalleryText(lang, "show") + `</a></div></li>`
		if component == "result-item" {
			return `<ol class="result-list">` + item + `</ol>`
		}
		if state == "no-results" {
			return `<div class="stack"><ol class="result-list"></ol><section class="empty-state"><span class="empty-state-icon" aria-hidden="true">⌕</span><h3 class="empty-state-title">` + debugGalleryText(lang, "empty_title") + `</h3><p class="empty-state-message">` + debugGalleryText(lang, "empty_message") + `</p></section></div>`
		}
		return `<ol class="result-list">` + item + `</ol>`
	case "pagination":
		if state == "one-page" {
			return `<p class="text-muted">` + debugGalleryText(lang, "state.one-page") + `</p>`
		}
		current, previous, next := 2, true, true
		switch state {
		case "first-page":
			current, previous = 1, false
		case "last-page":
			current, next = 3, false
		}
		pageLink := func(page int) string {
			attrs := ""
			if page == current {
				attrs = ` aria-current="page"`
			}
			if state == "focus-visible" && page == current {
				attrs += ` autofocus tabindex="0"`
			}
			return fmt.Sprintf(`<a class="pagination-link" href="?q=example&amp;page=%d"%s>%d</a>`, page, attrs, page)
		}
		prev := `<span class="pagination-link" aria-disabled="true">` + debugGalleryText(lang, "previous") + `</span>`
		if previous {
			prev = fmt.Sprintf(`<a class="pagination-link" href="?q=example&amp;page=%d">%s</a>`, current-1, debugGalleryText(lang, "previous"))
		}
		nextLink := `<span class="pagination-link" aria-disabled="true">` + debugGalleryText(lang, "next") + `</span>`
		if next {
			nextLink = fmt.Sprintf(`<a class="pagination-link" href="?q=example&amp;page=%d">%s</a>`, current+1, debugGalleryText(lang, "next"))
		}
		info := debugGalleryText(lang, "page_info")
		switch state {
		case "first-page":
			info = debugGalleryText(lang, "state.first-page")
		case "last-page":
			info = debugGalleryText(lang, "state.last-page")
		}
		return `<nav class="pagination" aria-label="` + debugGalleryText(lang, "component.pagination") + `">` + prev + pageLink(1) + pageLink(2) + pageLink(3) + nextLink + `<p class="pagination-info text-muted">` + info + `</p></nav>`
	case "tag":
		anchorAttrs := ""
		if state == "focus-visible" {
			anchorAttrs = ` autofocus tabindex="0"`
		}
		remove := ""
		class := "tag"
		if state == "removable" {
			class += " tag--removable"
			remove = `<form method="post" action="#"><input type="hidden" name="csrf_token" value="gallery-csrf-token"><input type="hidden" name="q" value="example"><button class="tag-remove" type="submit" aria-label="` + html.EscapeString(i18n.T(lang, "common.delete")) + `">×</button></form>`
		}
		return `<ul class="tag-list"><li class="` + class + `"><a href="#"` + anchorAttrs + `>` + example + `</a><span class="tag-meta">` + debugGalleryText(lang, "state.default") + `</span>` + remove + `</li></ul>`
	case "stat":
		value := debugGalleryText(lang, "one")
		if state == "long-value" {
			value = strings.TrimSpace(strings.Repeat(example+" ", 18))
		}
		return `<dl class="stats-grid grid"><div class="stat"><dt class="stat-label">` + debugGalleryText(lang, "name") + `</dt><dd class="stat-value">` + value + `</dd></div></dl>`
	case "progress":
		progressClass := "progress"
		if size != "" && size != "md" {
			progressClass += " progress-" + size
		}
		valueAttr, fallback := ` value="40"`, "40%"
		if state == "indeterminate" {
			valueAttr, fallback = "", label
		}
		return `<progress class="` + progressClass + `" max="100"` + valueAttr + ` aria-label="` + debugGalleryText(lang, "component.progress") + `">` + fallback + `</progress>`
	}
	return label
}
