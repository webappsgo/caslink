package tmpl

import (
	"encoding/json"
	"image/png"
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestManifestHandler(t *testing.T) {
	request := httptest.NewRequest("GET", "/manifest.json", nil)
	response := httptest.NewRecorder()
	ManifestHandler("Example Caslink", "URL service", "1.2.3-abc123").ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("manifest status = %d, want 200", response.Code)
	}
	if response.Header().Get("Content-Type") != "application/manifest+json; charset=utf-8" {
		t.Fatalf("manifest content type = %q", response.Header().Get("Content-Type"))
	}
	var manifest struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
		Start string `json:"start_url"`
		Icons []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Name != "Example Caslink" || manifest.Scope != "/" || manifest.Start != "/?source=pwa" {
		t.Fatalf("manifest metadata = %+v", manifest)
	}
	if len(manifest.Icons) < 4 {
		t.Fatalf("manifest has %d icons, want regular and maskable icons", len(manifest.Icons))
	}
	maskable := false
	for _, icon := range manifest.Icons {
		if icon.Purpose == "maskable" && strings.Contains(icon.Src, "?v=1.2.3-abc123") {
			maskable = true
		}
	}
	if !maskable {
		t.Fatal("manifest lacks a build-stamped maskable icon")
	}
}

func TestManifestHandlerIncludesConfiguredPathPrefix(t *testing.T) {
	request := httptest.NewRequest("GET", "/manifest.json", nil)
	response := httptest.NewRecorder()
	ManifestHandler("Example", "Description", "stamp", "/project").ServeHTTP(response, request)
	var manifest struct {
		Scope string `json:"scope"`
		Start string `json:"start_url"`
		Icons []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Scope != "/project/" || manifest.Start != "/project/?source=pwa" {
		t.Fatalf("manifest prefix metadata = scope %q, start %q", manifest.Scope, manifest.Start)
	}
	if len(manifest.Icons) == 0 || !strings.HasPrefix(manifest.Icons[0].Src, "/project/static/") {
		t.Fatalf("manifest icon URL = %+v", manifest.Icons)
	}
}

func TestServiceWorkerHandlerUsesBuildStamp(t *testing.T) {
	request := httptest.NewRequest("GET", "/sw.js", nil)
	response := httptest.NewRecorder()
	ServiceWorkerHandler("1.2.3-abc123", "Example Caslink").ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("service worker status = %d, want 200", response.Code)
	}
	if response.Header().Get("Service-Worker-Allowed") != "/" {
		t.Fatalf("service worker scope header = %q", response.Header().Get("Service-Worker-Allowed"))
	}
	body := response.Body.String()
	for _, expected := range []string{"1.2.3-abc123", `"Example Caslink"`, `"Example Caslink-cache-"`, `"Example Caslink-offline-strings"`, `'/offline-strings.json'`, "NAV_TIMEOUT_MS = 8000", "fetchNavigation(request)", "OFFLINE_VARIANT", "X-Offline-Variant", "unavailable_title", "self.navigator.onLine === false", `name="color-scheme" content="dark light"`, "offlineFallbackResponse(url)", "SKIP_WAITING", "X-Offline-Cache", "OFFLINE_TEXT", "strings.heading", "strings.message", "strings.reload", "strings.dir", "page-offline", "btn btn-primary", "static/css/common.css?v=", "static/css/components.css?v=", "static/css/public.css?v=", "addEventListener('push'", "addEventListener('notificationclick'"} {
		if !strings.Contains(body, expected) {
			t.Errorf("service worker missing %q", expected)
		}
	}
	if strings.Contains(body, `style="`) {
		t.Fatal("offline fallback emits an inline style attribute")
	}
	if strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(body, "tries again automatically") {
		t.Fatal("offline fallback promises a timed retry")
	}
	if strings.Contains(body, "__BUILD_STAMP__") || strings.Contains(body, "__APP_NAME__") || strings.Contains(body, "__CACHE_PREFIX__") || strings.Contains(body, "__STRINGS_CACHE__") {
		t.Fatal("service worker contains unresolved template placeholders")
	}
}

func TestServiceWorkerNavigationUsesOneBudgetAndPreservesLiveResponses(t *testing.T) {
	worker, err := staticFS.ReadFile("static/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(worker)
	for _, expected := range []string{
		"var deadline = Date.now() + NAV_TIMEOUT_MS;",
		"var remaining = deadline - Date.now();",
		"if (remaining <= 0) throw error;",
		"response.ok && !response.redirected",
		"catch (error) {\n        return offlineFallbackResponse(url);\n      }",
	} {
		if !strings.Contains(source, expected) {
			t.Errorf("service worker is missing navigation behavior %q", expected)
		}
	}
	if strings.Contains(source, "if (!response.ok) throw new Error('Navigation returned an error')") {
		t.Fatal("service worker replaces live navigation errors instead of returning the response")
	}
	if !strings.Contains(source, "}).catch(function () {\n      return offlineFallbackResponse(url);\n    }));") {
		t.Fatal("service worker navigation has no terminal fallback for cache failures")
	}
}

func TestOfflineRetryLabelIsLocalizedAndBootRecoveryIsBounded(t *testing.T) {
	for _, lang := range i18n.SupportedLanguages() {
		for _, key := range []string{"offline.reload", "offline.unavailable_title", "offline.unavailable_heading", "offline.unavailable_message"} {
			if i18n.T(lang, key) == key {
				t.Errorf("locale %q has no offline string %q", lang, key)
			}
		}
	}
	appJS, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"recoverStalledBoot", "10000", "getRegistrations", "window.caches.delete", "showBootRecoveryError", "data-offline-reload", "data-offline-unavailable-title", "data-offline-unavailable-heading", "data-offline-unavailable-message", "OFFLINE_VARIANT", "meta[name=\"offline-variant\"]"} {
		if !strings.Contains(string(appJS), expected) {
			t.Errorf("app.js boot recovery is missing %q", expected)
		}
	}
	shareStart := strings.Index(string(appJS), "function shareOfflineText() {")
	if shareStart < 0 {
		t.Fatal("app.js has no bounded offline-sharing helper")
	}
	shareEnd := strings.Index(string(appJS)[shareStart:], "function activateSavedPWAUpdate")
	if shareEnd < 0 {
		t.Fatal("app.js offline-sharing helper has no end boundary")
	}
	share := string(appJS)[shareStart : shareStart+shareEnd]
	if variant := strings.Index(share, `meta[name="offline-variant"]`); variant < 0 || strings.Index(share, "if (!indicator) return;") < variant {
		t.Fatal("public offline variants depend on an offline-indicator element")
	}
}

func TestPWAUpdatePromptIsLimitedToInstalledApps(t *testing.T) {
	appJS, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(appJS)
	for _, expected := range []string{
		"function isInstalledApp()",
		"window.matchMedia('(display-mode: standalone)').matches",
		"window.navigator.standalone === true",
		"function showOrActivatePWAUpdate(registration)",
		"if (isInstalledApp()) {\n      showPWAUpdate(registration);",
		"registration.waiting.postMessage({ type: 'SKIP_WAITING' });",
		"showOrActivatePWAUpdate(registration);",
	} {
		if !strings.Contains(source, expected) {
			t.Errorf("app.js is missing installed-app update behavior %q", expected)
		}
	}
	if strings.Contains(source, "showPWAUpdate(registration);\n        }") {
		t.Fatal("service worker update prompt is shown without checking installed-app mode")
	}
}

func TestBuildStampAndRestartRecoveryUseResponsesWithoutBackgroundPolling(t *testing.T) {
	appJS, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(appJS)
	for _, expected := range []string{
		"var sameOriginResponse = isSameOriginResponse(response)",
		"watchBuildAfterResponse(response, finishBuildRequest)",
		"checkBuild(response)",
		"response.headers.get('X-Build')",
		"new AbortController()",
		"if (!sameOriginRequest || (priorSignal && priorSignal.aborted)) throw error;",
		"retryableMethod",
		"response.headers.get('Retry-After')",
		"response.headers.get('X-Maintenance-Mode') === 'true'",
		"var maxRetryAfter = 15 * 60 * 1000",
		"waitForReconnect(delay, priorSignal)",
		"var retryableMethod = safeMethods.indexOf(method) !== -1",
		"function watchBuildAfterResponse(response, finishRequest)",
		"function checkBuild(response)",
		"function holdPWAUpdate()",
		"function releasePWAUpdate()",
		"function safeNotificationLink(link)",
		"var notificationLink = safeNotificationLink(notification.link)",
		"unread.setAttribute('role', 'img')",
		"center.getAttribute('data-notification-count-pattern') || '').replace('__COUNT__', '1')",
		"target.origin !== window.location.origin",
		"input[name=\"acknowledgement_id\"]",
	} {
		if !strings.Contains(source, expected) {
			t.Errorf("app.js is missing restart-recovery behavior %q", expected)
		}
	}
	for _, forbidden := range []string{"startBuildMonitor", "appPath('/server/healthz')"} {
		if strings.Contains(source, forbidden) {
			t.Errorf("app.js must not create a polling monitor or an invented route: found %q", forbidden)
		}
	}
	if strings.Contains(source, "method !== 'GET' && method !== 'HEAD'") {
		t.Fatal("a completed non-safe request must reload when no form is dirty")
	}
	if !strings.Contains(source, "body.getReader = function ()") || !strings.Contains(source, "hasCompletedEventStreamAction(result.value, eventStreamDecoder, eventStreamState)") || !strings.Contains(source, "function hasCompletedEventStreamAction(chunk, decoder, state)") || !strings.Contains(source, "if (!response.body || typeof response.body.getReader !== 'function')") || strings.Contains(source, "if (result.done || eventStream) scheduleCheck();") || !strings.Contains(source, "pwaBuildRequestsPending > 0") {
		t.Fatal("streamed response build detection must wait for EOF or a complete SSE data event")
	}
	banner, err := fs.ReadFile(templateFS, "partial/banner_dock.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(banner), `id="server-reconnecting"`) || !strings.Contains(string(banner), `role="status" aria-live="polite" hidden`) {
		t.Fatal("shared banner dock is missing the accessible server reconnect status")
	}
}

func TestScopedPageScriptsAreEmbedded(t *testing.T) {
	for _, name := range []string{
		"static/js/pages/admin-cluster-key-reauth.js",
		"static/js/pages/admin-security-passkeys.js",
		"static/js/pages/admin-token-reauth.js",
		"static/js/pages/auth-passkey-login.js",
		"static/js/pages/debug-gallery.js",
		"static/js/pages/docs-graphiql.js",
		"static/js/pages/recovery-key-download.js",
		"static/js/pages/user-security-passkeys.js",
	} {
		if _, err := staticFS.ReadFile(name); err != nil {
			t.Errorf("read declared scoped script %q: %v", name, err)
		}
	}
	for _, name := range []string{
		"static/js/pages/admin-security-passkeys.js",
		"static/js/pages/user-security-passkeys.js",
	} {
		source, err := staticFS.ReadFile(name)
		if err != nil {
			t.Errorf("read passkey action script %q: %v", name, err)
			continue
		}
		if !strings.Contains(string(source), "app.holdPWAUpdate()") || !strings.Contains(string(source), "app.releasePWAUpdate()") {
			t.Errorf("%s must hold build reload until its multi-step passkey action completes", name)
		}
	}
}

func TestServiceWorkerHandlerUsesConfiguredPathScope(t *testing.T) {
	request := httptest.NewRequest("GET", "/sw.js", nil)
	response := httptest.NewRecorder()
	ServiceWorkerHandler("stamp", "Example", "/project").ServeHTTP(response, request)
	if got := response.Header().Get("Service-Worker-Allowed"); got != "/project" {
		t.Fatalf("service worker scope header = %q, want /project", got)
	}
}

func TestToastContainerAndAPIUseConfiguredDurations(t *testing.T) {
	baseLayout, err := fs.ReadFile(templateFS, "partial/toast.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"id=\"toast-container\"", "data-toast-duration=\"{{if gt .ToastDuration 0}}", "data-toast-warning-duration=\"{{if gt .ToastWarningDuration 0}}"} {
		if !strings.Contains(string(baseLayout), expected) {
			t.Errorf("toast partial is missing configuration %q", expected)
		}
	}
	appJS, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"function showToast(message, type)", "data-toast-duration", "data-toast-warning-duration", "toastLimit = 5", "function dismissAllToasts()", "window.dismissToast = dismissToast"} {
		if !strings.Contains(string(appJS), expected) {
			t.Errorf("app.js is missing toast behavior %q", expected)
		}
	}
}

func TestPWAIconAndSplashDimensions(t *testing.T) {
	assets := map[string][2]int{
		"static/icons/favicon-16.png":        {16, 16},
		"static/icons/favicon-32.png":        {32, 32},
		"static/icons/icon-16.png":           {16, 16},
		"static/icons/icon-32.png":           {32, 32},
		"static/icons/icon-72.png":           {72, 72},
		"static/icons/icon-96.png":           {96, 96},
		"static/icons/icon-128.png":          {128, 128},
		"static/icons/icon-144.png":          {144, 144},
		"static/icons/icon-152.png":          {152, 152},
		"static/icons/icon-180.png":          {180, 180},
		"static/icons/icon-192.png":          {192, 192},
		"static/icons/icon-384.png":          {384, 384},
		"static/icons/icon-512.png":          {512, 512},
		"static/icons/icon-maskable-192.png": {192, 192},
		"static/icons/icon-maskable-512.png": {512, 512},
		"static/icons/badge-72.png":          {72, 72},
		"static/splash/iphone-1179x2556.png": {1179, 2556},
		"static/splash/iphone-1284x2778.png": {1284, 2778},
	}
	for name, want := range assets {
		file, err := staticFS.Open("static/" + strings.TrimPrefix(name, "static/"))
		if err != nil {
			t.Errorf("open %s: %v", name, err)
			continue
		}
		config, err := png.DecodeConfig(file)
		_ = file.Close()
		if err != nil {
			t.Errorf("decode %s: %v", name, err)
			continue
		}
		if config.Width != want[0] || config.Height != want[1] {
			t.Errorf("%s dimensions = %dx%d, want %dx%d", name, config.Width, config.Height, want[0], want[1])
		}
	}
}
