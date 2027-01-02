package routecontract

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRegistryRouterMountsAndListsTheSameRouteDefinitions(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, map[string]bool{"feature.enabled": false})
	router := WrapRouter(chi.NewRouter(), registry)
	router.Route("/api/v1", func(routes chi.Router) {
		routes.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		routes.Get("/optional", func(http.ResponseWriter, *http.Request) {})
	})
	conditional := Route{
		Method:      http.MethodGet,
		Path:        "/api/v1/conditional",
		MountedWhen: "feature.enabled",
		Handler:     func(http.ResponseWriter, *http.Request) {},
	}
	if err := registry.Add(conditional); err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(Route{
		Method: http.MethodGet,
		Path:   "/api/v1/direct",
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	}); err != nil {
		t.Fatal(err)
	}

	all := registry.AllRoutes()
	if len(all) != 8 {
		t.Fatalf("AllRoutes() returned %d routes, want 8 including implicit HEAD routes", len(all))
	}
	mounted := registry.MountedRoutes()
	if len(mounted) != 6 {
		t.Fatalf("MountedRoutes() returned %d routes, want 6 including implicit HEAD routes", len(mounted))
	}
	if !router.Match(chi.NewRouteContext(), http.MethodGet, "/api/v1/healthz") {
		t.Fatal("registered route is not mounted in chi")
	}
	if router.Match(chi.NewRouteContext(), http.MethodGet, "/api/v1/conditional") {
		t.Fatal("disabled conditional route was mounted")
	}
	if !router.Match(chi.NewRouteContext(), http.MethodGet, "/api/v1/direct") {
		t.Fatal("direct registry.Add route was not mounted on the root router")
	}
	if !router.Match(chi.NewRouteContext(), http.MethodHead, "/api/v1/healthz") {
		t.Fatal("GET registration did not mount its implicit HEAD route")
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/healthz", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("registered handler status = %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestConditionForPathUsesCanonicalHealthRootAliasKey(t *testing.T) {
	if got := ConditionForPath("/healthz"); got != "healthz.root_alias" {
		t.Fatalf("root health route condition = %q, want healthz.root_alias", got)
	}
	if got := ConditionForPath("/server/healthz"); got != "" {
		t.Fatalf("canonical health route condition = %q, want none", got)
	}
}

func TestRegistryRouteLookupRetainsResponseContractMetadata(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := WrapRouter(chi.NewRouter(), registry)
	router.Get("/api/v1/items/{item_id}", func(http.ResponseWriter, *http.Request) {})
	if err := registry.SetResponseContract(http.MethodGet, "/api/v1/items/{item_id}", struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}{}, "name", "Item retrieved", ""); err != nil {
		t.Fatalf("SetResponseContract: %v", err)
	}
	route, ok := registry.RouteForRequest(http.MethodGet, "/api/v1/items/one")
	if !ok || route.Path != "/api/v1/items/{item_id}" || route.Primary != "name" || route.Message != "Item retrieved" || route.Response == nil {
		t.Fatalf("RouteForRequest() = %#v, %v", route, ok)
	}
}

func TestRegistryAlwaysMountedRouteTracksLiveConditionForDiscovery(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1"}, nil)
	router := WrapRouter(chi.NewRouter(), registry)
	enabled := false
	registry.SetConditionResolver(func() map[string]bool { return map[string]bool{"provider.enabled": enabled} })
	if err := registry.Add(Route{
		Method:      http.MethodGet,
		Path:        "/api/v1/server/auth/oidc/{provider}",
		MountedWhen: "provider.enabled",
		AlwaysMount: true,
		Handler:     func(http.ResponseWriter, *http.Request) {},
	}); err != nil {
		t.Fatal(err)
	}
	if !router.Match(chi.NewRouteContext(), http.MethodGet, "/api/v1/server/auth/oidc/work") {
		t.Fatal("conditional provider route is not registered in the route superset")
	}
	if got := len(registry.MountedRoutes()); got != 0 {
		t.Fatalf("disabled provider routes = %d, want 0 for discovery", got)
	}
	enabled = true
	if got := len(registry.MountedRoutes()); got != 2 {
		t.Fatalf("enabled provider routes = %d, want GET and implicit HEAD", got)
	}
	enabled = false
	if got := len(registry.MountedRoutes()); got != 0 {
		t.Fatalf("disabled provider routes after live change = %d, want 0", got)
	}
}

func TestPageRegistryTracksLiveProviderCondition(t *testing.T) {
	registry := NewPageRegistry()
	enabled := false
	registry.SetConditionResolver(func() map[string]bool { return map[string]bool{"provider.enabled": enabled} })
	if err := registry.Add(PageMetadata{Method: http.MethodGet, Path: "/server/auth/external/username", MountedWhen: "provider.enabled"}); err != nil {
		t.Fatal(err)
	}
	if got := registry.Routes(); len(got) != 0 {
		t.Fatalf("disabled conditional pages = %d, want 0", len(got))
	}
	enabled = true
	if got := registry.Routes(); len(got) != 1 {
		t.Fatalf("enabled conditional pages = %d, want 1", len(got))
	}
}

func TestRegistryGETHeadMatchesRepresentationWithoutBodyOrCookies(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := WrapRouter(chi.NewRouter(), registry)
	router.Get("/resource", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("HEAD handler method = %q, want GET representation method", r.Method)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "must-not-be-refreshed"})
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("resource representation"))
	})
	getResponse := httptest.NewRecorder()
	router.ServeHTTP(getResponse, httptest.NewRequest(http.MethodGet, "/resource", nil))
	headResponse := httptest.NewRecorder()
	router.ServeHTTP(headResponse, httptest.NewRequest(http.MethodHead, "/resource", nil))
	if headResponse.Code != getResponse.Code {
		t.Fatalf("HEAD status = %d, GET status = %d", headResponse.Code, getResponse.Code)
	}
	for _, name := range []string{"Content-Type", "Cache-Control"} {
		if got, want := headResponse.Header().Get(name), getResponse.Header().Get(name); got != want {
			t.Errorf("HEAD %s = %q, GET %s = %q", name, got, name, want)
		}
	}
	if got, want := headResponse.Header().Get("Content-Length"), "23"; got != want {
		t.Errorf("HEAD Content-Length = %q, want %q", got, want)
	}
	if headResponse.Body.Len() != 0 {
		t.Errorf("HEAD body = %q, want empty", headResponse.Body.String())
	}
	if cookies := headResponse.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("HEAD Set-Cookie = %q, want no cookie refresh", cookies)
	}
}

func TestRegistryGETWebSocketHEADRejectsWithoutUpgrade(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := WrapRouter(chi.NewRouter(), registry)
	router.Get("/notifications/ws", func(http.ResponseWriter, *http.Request) {
		t.Fatal("HEAD must not enter a WebSocket handler")
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/notifications/ws", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet || response.Body.Len() != 0 {
		t.Fatalf("HEAD WebSocket response = status %d, Allow %q, body %q", response.Code, response.Header().Get("Allow"), response.Body.String())
	}
}

func TestRegistryRouterCanonicalizesNestedRootRoutes(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := WrapRouter(chi.NewRouter(), registry)
	router.Route("/server/preferences", func(routes chi.Router) {
		routes.Get("/", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	})
	routes := registry.MountedRoutes()
	if len(routes) != 2 {
		t.Fatalf("MountedRoutes() = %#v, want GET and implicit HEAD routes", routes)
	}
	if !router.Match(chi.NewRouteContext(), http.MethodGet, "/server/preferences") {
		t.Fatal("nested root route did not mount at its canonical path")
	}
	if !router.Match(chi.NewRouteContext(), http.MethodHead, "/server/preferences") {
		t.Fatal("nested root route did not mount its implicit HEAD path")
	}
}

func TestRegistryRejectsExactAllMethodRoutes(t *testing.T) {
	registry := NewRegistry(Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	err := registry.Add(Route{Method: "ALL", Path: "/manifest.json", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})})
	if err == nil {
		t.Fatalf("exact ALL route error = %v, want wildcard-prefix validation", err)
	}
}

func TestPageRegistryComposesChildRegistries(t *testing.T) {
	global := NewPageRegistry()
	help := NewPageRegistry()
	preferences := NewPageRegistry()
	if err := global.Add(PageMetadata{Method: http.MethodGet, Path: "/server/about", Title: "About"}); err != nil {
		t.Fatal(err)
	}
	if err := help.Add(PageMetadata{Method: http.MethodGet, Path: "/server/help", Title: "Help"}); err != nil {
		t.Fatal(err)
	}
	if err := preferences.Add(PageMetadata{Method: http.MethodGet, Path: "/server/preferences", Title: "Preferences"}); err != nil {
		t.Fatal(err)
	}
	if err := global.Compose(help, preferences); err != nil {
		t.Fatalf("compose child registries: %v", err)
	}
	pages := global.Pages()
	if len(pages) != 3 {
		t.Fatalf("Pages() returned %d pages, want 3", len(pages))
	}
	routes := global.Routes()
	if len(routes) != 3 || routes[0].Class != Page {
		t.Fatalf("Routes() = %#v, want three page-class routes", routes)
	}
}

func TestPageRegistryRejectsDuplicateComposedPage(t *testing.T) {
	global := NewPageRegistry()
	child := NewPageRegistry()
	page := PageMetadata{Method: http.MethodGet, Path: "/server/help/mcp", Title: "help.mcp.title"}
	if err := global.Add(page); err != nil {
		t.Fatalf("register global page: %v", err)
	}
	if err := child.Add(page); err != nil {
		t.Fatalf("register child page: %v", err)
	}
	if err := global.Compose(child); err == nil {
		t.Fatal("duplicate composed page registration succeeded")
	}
	if pages := global.Pages(); len(pages) != 1 || pages[0] != page {
		t.Fatalf("global pages = %#v, want original entry only", pages)
	}
}

func TestPageRegistryRejectsDuplicateRenderedPage(t *testing.T) {
	registry := NewPageRegistry()
	page := PageMetadata{Method: http.MethodGet, Path: "/server/help/mcp", Title: "help.mcp.title"}
	if err := registry.Add(page); err != nil {
		t.Fatalf("register page: %v", err)
	}
	if err := registry.Add(page); err == nil {
		t.Fatal("duplicate page registration succeeded")
	}
	pages := registry.Pages()
	if len(pages) != 1 || pages[0] != page {
		t.Fatalf("registered pages = %#v, want the original entry only", pages)
	}
}

func TestPageRegistryRejectsSelfComposition(t *testing.T) {
	registry := NewPageRegistry()
	if err := registry.Compose(registry); err == nil {
		t.Fatal("self-composition succeeded")
	}
	if pages := registry.Pages(); len(pages) != 0 {
		t.Fatalf("Pages() after rejected self-composition = %#v, want empty", pages)
	}
}

func TestPageRegistryRejectsRepeatedEmptyChild(t *testing.T) {
	global := NewPageRegistry()
	child := NewPageRegistry()
	if err := global.Compose(child); err != nil {
		t.Fatalf("compose empty child: %v", err)
	}
	if err := global.Compose(child); err == nil {
		t.Fatal("repeated empty child composition succeeded")
	}
	page := PageMetadata{Method: http.MethodGet, Path: "/server/help/mcp", Title: "help.mcp.title"}
	if err := child.Add(page); err != nil {
		t.Fatalf("register child page: %v", err)
	}
	if pages := global.Pages(); len(pages) != 1 || pages[0] != page {
		t.Fatalf("global pages = %#v, want one child entry", pages)
	}
}

func TestPageRegistryRejectsIndirectCycle(t *testing.T) {
	root := NewPageRegistry()
	child := NewPageRegistry()
	if err := root.Compose(child); err != nil {
		t.Fatalf("compose child: %v", err)
	}
	if err := child.Compose(root); err == nil {
		t.Fatal("indirect cycle composition succeeded")
	}
	page := PageMetadata{Method: http.MethodGet, Path: "/server/help/mcp", Title: "help.mcp.title"}
	if err := child.Add(page); err != nil {
		t.Fatalf("register child page: %v", err)
	}
	if pages := root.Pages(); len(pages) != 1 || pages[0] != page {
		t.Fatalf("root pages = %#v, want one child entry", pages)
	}
}
