package routecontract

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
)

type httpRouteMount interface {
	Handle(string, http.Handler)
	Method(string, string, http.Handler)
	Mount(string, http.Handler)
	Find(*chi.Context, string, string) string
}

type headRequestContextKey struct{}

// WithHeadRequest marks a GET-compatible handler invocation as originating
// from HEAD so request-scoped challenges can avoid persistent writes.
func WithHeadRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, headRequestContextKey{}, true)
}

// IsHeadRequest reports whether the handler invocation originated from HEAD.
func IsHeadRequest(ctx context.Context) bool {
	value, _ := ctx.Value(headRequestContextKey{}).(bool)
	return value
}

// Registry is the runtime source for mounted HTTP routes and their metadata.
// Its chi-compatible router adapter makes existing route declarations register
// through Add while preserving chi middleware and matching behavior.
type Registry struct {
	mu                sync.RWMutex
	routes            map[string]Route
	mounted           map[string]bool
	rootRouter        httpRouteMount
	options           Options
	conditions        map[string]bool
	conditionResolver func() map[string]bool
	pages             *PageRegistry
}

// NewRegistry creates an empty route registry. A named condition is enabled
// only when conditions contains that name with a true value.
func NewRegistry(options Options, conditions map[string]bool) *Registry {
	copiedConditions := make(map[string]bool, len(conditions))
	for condition, enabled := range conditions {
		copiedConditions[condition] = enabled
	}
	return &Registry{
		routes:     make(map[string]Route),
		mounted:    make(map[string]bool),
		options:    options,
		conditions: copiedConditions,
		pages:      NewPageRegistry(),
	}
}

// SetConditionResolver refreshes runtime route availability from live config.
func (registry *Registry) SetConditionResolver(resolve func() map[string]bool) {
	if registry == nil {
		return
	}
	registry.mu.Lock()
	registry.conditionResolver = resolve
	registry.mu.Unlock()
}

// Add records and mounts one route when its condition is enabled.
func (registry *Registry) Add(route Route) error {
	if strings.EqualFold(strings.TrimSpace(route.Method), http.MethodGet) {
		if err := registry.add(route); err != nil {
			return err
		}
		head := route
		head.Method = http.MethodHead
		head.OperationID = ""
		head.Summary = ""
		head.Page = nil
		head.RenderedPage = false
		head.InventoryOnly = false
		if isWebSocketPath(route.Path) {
			head.Listed = false
			head.Handler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			}
		} else {
			head.Handler = func(w http.ResponseWriter, r *http.Request) {
				getRequest := r.Clone(r.Context())
				getRequest.Method = http.MethodGet
				route.Handler(w, getRequest)
			}
		}
		return registry.add(head)
	}
	return registry.add(route)
}

func (registry *Registry) add(route Route) error {
	if registry == nil {
		return errors.New("route registry is required")
	}
	route.Method = strings.ToUpper(strings.TrimSpace(route.Method))
	route.Path = strings.TrimSpace(route.Path)
	if !supportedRouteMethod(route.Method) {
		return fmt.Errorf("unsupported route method %q", route.Method)
	}
	if route.Path == "" || !strings.HasPrefix(route.Path, "/") {
		return fmt.Errorf("route path %q must start with /", route.Path)
	}
	if route.Handler == nil {
		return fmt.Errorf("route %s %s has no handler", route.Method, route.Path)
	}
	if route.Method == "ALL" && !strings.HasSuffix(route.Path, "/*") {
		return fmt.Errorf("ALL route %s must end with /*", route.Path)
	}
	route.Prefix = route.Method == "ALL" && strings.HasSuffix(route.Path, "/*")
	if route.Internal {
		route.Class = Internal
	}
	if route.Class == "" {
		route.Class = Classify(route.Path, registry.options)
	}
	if route.Class == Internal {
		route.Internal = true
	}
	if route.OperationID == "" && route.Class == API {
		route.OperationID = routeOperationID(route.Method, route.Path)
	}
	if route.Summary == "" {
		route.Summary = route.Method + " " + route.Path
	}
	if route.Auth == "" {
		route.Auth = defaultRouteAuth(route.Path, route.Class, registry.options)
	}
	key := routeKey(route)
	mounted := route.MountedWhen == "" || registry.conditions[route.MountedWhen]
	if mounted || route.AlwaysMount {
		mountRouter := route.mountRouter
		if mountRouter == nil {
			registry.mu.RLock()
			mountRouter = registry.rootRouter
			registry.mu.RUnlock()
		}
		if mountRouter == nil {
			return fmt.Errorf("route %s has no router mount target", key)
		}
		if err := mountRoute(route, mountRouter); err != nil {
			return fmt.Errorf("mount route %s: %w", key, err)
		}
	}

	registry.mu.Lock()
	registry.routes[key] = route
	registry.mounted[key] = mounted
	registry.mu.Unlock()
	if route.Page != nil && mounted {
		page := *route.Page
		page.Method = route.Method
		page.Path = route.Path
		if err := registry.pages.Add(page); err != nil {
			return err
		}
	}
	return nil
}

func mountRoute(route Route, router httpRouteMount) error {
	pattern := route.mountPattern
	if pattern == "" {
		pattern = route.Path
	}
	switch {
	case route.mountOnly:
		router.Mount(pattern, route.mountHandler)
	case route.Method == "ALL":
		router.Handle(pattern, route.Handler)
	default:
		router.Method(route.Method, pattern, route.Handler)
	}
	return nil
}

func supportedRouteMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, "CONNECT", "TRACE", "ALL":
		return true
	default:
		return protocolMethodRE.MatchString(method)
	}
}

func routeOperationID(method, path string) string {
	var out strings.Builder
	switch method {
	case http.MethodGet:
		out.WriteString("get")
	case http.MethodPost:
		out.WriteString("post")
	case http.MethodPut:
		out.WriteString("put")
	case http.MethodPatch:
		out.WriteString("patch")
	case http.MethodDelete:
		out.WriteString("delete")
	default:
		out.WriteString(strings.ToLower(method))
	}
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if segment == "" {
			continue
		}
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			continue
		}
		segment = strings.Trim(segment, "{}*")
		if segment == "" {
			continue
		}
		parts := strings.FieldsFunc(segment, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		})
		for _, part := range parts {
			if part == "" {
				continue
			}
			out.WriteString(strings.ToUpper(part[:1]))
			out.WriteString(part[1:])
		}
	}
	return out.String()
}

func defaultRouteAuth(path string, class Class, options Options) string {
	if class == Internal {
		if isMetricsPath(path) {
			return "service"
		}
		return "none"
	}
	if strings.HasSuffix(path, "/server/cluster/identity") {
		return "cluster API key"
	}
	if path == "/api/mcp" || path == "/mcp" || strings.HasSuffix(path, "/server/mcp") {
		return "Bearer required"
	}
	adminPrefix := "/api/" + strings.Trim(options.APIVersion, "/") + "/server/" + strings.Trim(options.AdminPath, "/")
	if strings.HasPrefix(path, adminPrefix+"/") {
		return "operator"
	}
	if strings.HasPrefix(path, "/api/"+strings.Trim(options.APIVersion, "/")+"/users") {
		return "owner"
	}
	return "none"
}

// AllRoutes returns the registered route metadata, including conditionally
// disabled routes. Results are sorted by method and path.
func (registry *Registry) AllRoutes() []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	routes := make([]Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		routes = append(routes, route)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Method == routes[j].Method {
			return routes[i].Path < routes[j].Path
		}
		return routes[i].Method < routes[j].Method
	})
	return routes
}

// MountedRoutes returns the routes enabled for this server instance.
func (registry *Registry) MountedRoutes() []Route {
	routes := registry.AllRoutes()
	mounted := make([]Route, 0, len(routes))
	registry.refreshMountedConditions(routes)
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	for _, route := range routes {
		if registry.mounted[routeKey(route)] {
			mounted = append(mounted, route)
		}
	}
	return mounted
}

// RouteForRequest returns the registered metadata for the route selected by
// the router, including response-format metadata attached to its declaration.
func (registry *Registry) RouteForRequest(method, path string) (Route, bool) {
	if registry == nil {
		return Route{}, false
	}
	registry.mu.RLock()
	root := registry.rootRouter
	registry.mu.RUnlock()
	if root == nil {
		return Route{}, false
	}
	pattern := root.Find(chi.NewRouteContext(), strings.ToUpper(method), path)
	if pattern == "" {
		return Route{}, false
	}
	key := routeKey(Route{Method: strings.ToUpper(method), Path: pattern})
	registry.mu.RLock()
	route, ok := registry.routes[key]
	registry.mu.RUnlock()
	return route, ok
}

// SetResponseContract attaches the response model and text rules to an
// already registered route without changing its handler or mount state.
func (registry *Registry) SetResponseContract(method, path string, response any, primary, message, binary string, status ...int) error {
	if registry == nil {
		return errors.New("route registry is required")
	}
	if len(status) > 1 || (len(status) == 1 && (status[0] < 200 || status[0] > 599)) {
		return errors.New("route response status must be one HTTP status from 200 through 599")
	}
	key := routeKey(Route{Method: strings.ToUpper(strings.TrimSpace(method)), Path: strings.TrimSpace(path)})
	registry.mu.Lock()
	defer registry.mu.Unlock()
	route, ok := registry.routes[key]
	if !ok {
		return fmt.Errorf("route %s is not registered", key)
	}
	route.Response = response
	if len(status) > 0 {
		route.ResponseStatus = status[0]
	}
	route.Primary = primary
	route.Message = message
	route.Binary = binary
	registry.routes[key] = route
	return nil
}

func (registry *Registry) refreshMountedConditions(routes []Route) {
	registry.mu.RLock()
	resolve := registry.conditionResolver
	registry.mu.RUnlock()
	if resolve == nil {
		return
	}
	conditions := resolve()
	registry.mu.Lock()
	for _, route := range routes {
		if route.MountedWhen != "" {
			registry.mounted[routeKey(route)] = conditions[route.MountedWhen]
		}
	}
	registry.mu.Unlock()
}

// PageRegistry returns the global page metadata registry owned by the route
// registry.
func (registry *Registry) PageRegistry() *PageRegistry {
	if registry == nil {
		return nil
	}
	return registry.pages
}

// RegistryRouter implements chi.Router while routing every registration
// through Registry.Add.
type RegistryRouter struct {
	inner    chi.Router
	registry *Registry
	prefix   string
}

// WrapRouter adds registry-backed route registration to a chi router.
func WrapRouter(router chi.Router, registry *Registry) *RegistryRouter {
	router.Use(headResponseMiddleware)
	registry.mu.Lock()
	registry.rootRouter = router
	registry.mu.Unlock()
	return &RegistryRouter{inner: router, registry: registry}
}

func headResponseMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}

		recorder := httptest.NewRecorder()
		request := r
		if !isWebSocketPath(r.URL.Path) {
			request = r.Clone(WithHeadRequest(r.Context()))
			request.Method = http.MethodGet
		}
		next.ServeHTTP(recorder, request)
		for name, values := range recorder.Header() {
			if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "Clear-Site-Data") {
				continue
			}
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		status := recorder.Code
		if status == 0 {
			status = http.StatusOK
		}
		if w.Header().Get("Content-Length") == "" && status != http.StatusNoContent && status != http.StatusNotModified {
			w.Header().Set("Content-Length", fmt.Sprint(recorder.Body.Len()))
		}
		w.WriteHeader(status)
	})
}

func isWebSocketPath(path string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(path)), "/ws")
}

func (router *RegistryRouter) add(method, pattern string, handler http.HandlerFunc) {
	path := joinRoutePath(router.prefix, pattern)
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	entry := routeForRegistration(method, path, handler, router.registry.options)
	entry.mountRouter = router.inner
	entry.mountPattern = pattern
	if err := router.registry.Add(entry); err != nil {
		panic(err)
	}
}

func (router *RegistryRouter) Use(middlewares ...func(http.Handler) http.Handler) {
	router.inner.Use(middlewares...)
}

func (router *RegistryRouter) With(middlewares ...func(http.Handler) http.Handler) chi.Router {
	return &RegistryRouter{inner: router.inner.With(middlewares...), registry: router.registry, prefix: router.prefix}
}

func (router *RegistryRouter) Group(fn func(chi.Router)) chi.Router {
	var wrapped *RegistryRouter
	nested := router.inner.Group(func(inner chi.Router) {
		wrapped = &RegistryRouter{inner: inner, registry: router.registry, prefix: router.prefix}
		if fn != nil {
			fn(wrapped)
		}
	})
	if wrapped != nil {
		return wrapped
	}
	return &RegistryRouter{inner: nested, registry: router.registry, prefix: router.prefix}
}

func (router *RegistryRouter) Route(pattern string, fn func(chi.Router)) chi.Router {
	var wrapped *RegistryRouter
	nested := router.inner.Route(pattern, func(inner chi.Router) {
		wrapped = &RegistryRouter{inner: inner, registry: router.registry, prefix: joinRoutePath(router.prefix, pattern)}
		fn(wrapped)
	})
	if wrapped != nil {
		return wrapped
	}
	return &RegistryRouter{inner: nested, registry: router.registry, prefix: joinRoutePath(router.prefix, pattern)}
}

func (router *RegistryRouter) Mount(pattern string, handler http.Handler) {
	handlerFunc := http.HandlerFunc(handler.ServeHTTP)
	entry := routeForRegistration("ALL", joinRoutePath(router.prefix, strings.TrimSuffix(pattern, "/*"))+"/*", handlerFunc, router.registry.options)
	entry.mountRouter = router.inner
	entry.mountPattern = pattern
	entry.mountHandler = handler
	entry.mountOnly = true
	if err := router.registry.Add(entry); err != nil {
		panic(err)
	}
}

func (router *RegistryRouter) Handle(pattern string, handler http.Handler) {
	router.HandleFunc(pattern, handler.ServeHTTP)
}

func (router *RegistryRouter) HandleFunc(pattern string, handler http.HandlerFunc) {
	router.add("ALL", pattern, handler)
}

func (router *RegistryRouter) Method(method, pattern string, handler http.Handler) {
	router.MethodFunc(method, pattern, handler.ServeHTTP)
}

func (router *RegistryRouter) MethodFunc(method, pattern string, handler http.HandlerFunc) {
	router.add(method, pattern, handler)
}

func (router *RegistryRouter) Connect(pattern string, handler http.HandlerFunc) {
	router.add("CONNECT", pattern, handler)
}

func (router *RegistryRouter) Delete(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodDelete, pattern, handler)
}

func (router *RegistryRouter) Get(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodGet, pattern, handler)
}

func (router *RegistryRouter) Head(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodHead, pattern, handler)
}

func (router *RegistryRouter) Options(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodOptions, pattern, handler)
}

func (router *RegistryRouter) Patch(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodPatch, pattern, handler)
}

func (router *RegistryRouter) Post(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodPost, pattern, handler)
}

func (router *RegistryRouter) Put(pattern string, handler http.HandlerFunc) {
	router.add(http.MethodPut, pattern, handler)
}

func (router *RegistryRouter) Trace(pattern string, handler http.HandlerFunc) {
	router.add("TRACE", pattern, handler)
}

func (router *RegistryRouter) NotFound(handler http.HandlerFunc) {
	router.inner.NotFound(handler)
}

func (router *RegistryRouter) MethodNotAllowed(handler http.HandlerFunc) {
	router.inner.MethodNotAllowed(handler)
}

func (router *RegistryRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	router.inner.ServeHTTP(w, r)
}

func (router *RegistryRouter) Routes() []chi.Route {
	grouped := make(map[string]*chi.Route)
	for _, entry := range router.registry.MountedRoutes() {
		route := grouped[entry.Path]
		if route == nil {
			route = &chi.Route{Pattern: entry.Path, Handlers: make(map[string]http.Handler)}
			grouped[entry.Path] = route
		}
		method := entry.Method
		if method == "ALL" {
			method = "*"
		}
		route.Handlers[method] = entry.Handler
	}
	routes := make([]chi.Route, 0, len(grouped))
	for _, route := range grouped {
		routes = append(routes, *route)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Pattern < routes[j].Pattern })
	return routes
}

// AllRoutes returns the complete registry metadata, including unmounted
// conditional operations, for generators and conformance tooling.
func (router *RegistryRouter) AllRoutes() []Route {
	return router.registry.AllRoutes()
}

func (router *RegistryRouter) Middlewares() chi.Middlewares {
	return router.inner.Middlewares()
}

func (router *RegistryRouter) Match(context *chi.Context, method, path string) bool {
	return router.inner.Match(context, method, path)
}

func (router *RegistryRouter) Find(context *chi.Context, method, path string) string {
	return router.inner.Find(context, method, path)
}

func routeForRegistration(method, path string, handler http.HandlerFunc, options Options) Route {
	class := Classify(path, options)
	auth := defaultRouteAuth(path, class, options)
	operationPath := path
	apiPrefix := "/api/" + strings.Trim(options.APIVersion, "/")
	if options.APIVersion != "" && strings.HasPrefix(path, apiPrefix+"/") {
		operationPath = strings.TrimPrefix(path, apiPrefix)
	}
	return Route{
		Method:      strings.ToUpper(method),
		Path:        path,
		OperationID: routeOperationID(strings.ToUpper(method), operationPath),
		Class:       class,
		Internal:    class == Internal,
		Auth:        auth,
		Listed:      class == API && auth != "operator" && auth != "service",
		MountedWhen: ConditionForPath(path),
		AlwaysMount: ConditionForPath(path) != "",
		Handler:     handler,
	}
}

// ConditionForPath returns the runtime provider condition for an external-auth route.
func ConditionForPath(path string) string {
	if path == "/healthz" {
		return "healthz.root_alias"
	}
	return providerRouteCondition(path)
}

func joinRoutePath(prefix, pattern string) string {
	if prefix == "" {
		if strings.HasPrefix(pattern, "/") {
			return pattern
		}
		return "/" + pattern
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(pattern, "/")
}
