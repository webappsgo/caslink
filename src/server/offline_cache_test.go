package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/handler"
)

func TestOfflinePublicPageCachesOnlySafePreferenceCookies(t *testing.T) {
	variantPattern := regexp.MustCompile(`^(dark|light|auto)\.[a-z]{2}(-[A-Z]{2})?\.[0-9a-f]{16}$`)
	tests := []struct {
		name       string
		method     string
		cookies    []*http.Cookie
		wantCached bool
	}{
		{name: "cookie free", method: http.MethodGet, wantCached: true},
		{name: "render preferences and csrf", method: http.MethodGet, cookies: []*http.Cookie{{Name: "theme", Value: "light"}, {Name: "lang", Value: "fr"}, {Name: "cookie_consent", Value: "invalid"}, {Name: "csrf_token", Value: "token"}}, wantCached: true},
		{name: "consent choice", method: http.MethodGet, cookies: []*http.Cookie{{Name: "ccpa_opt_out", Value: "1"}}, wantCached: true},
		{name: "public build stamp", method: http.MethodGet, cookies: []*http.Cookie{{Name: buildStampCookieName, Value: "1.2.3-abc"}}, wantCached: true},
		{name: "admin session", method: http.MethodGet, cookies: []*http.Cookie{{Name: "admin_session", Value: "session"}}},
		{name: "owner token", method: http.MethodGet, cookies: []*http.Cookie{{Name: "owner_token", Value: "owner"}}},
		{name: "unknown personalization", method: http.MethodGet, cookies: []*http.Cookie{{Name: "personalization", Value: "value"}}},
		{name: "post", method: http.MethodPost, wantCached: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/server/about", nil)
			for _, cookie := range test.cookies {
				request.AddCookie(cookie)
			}
			response := httptest.NewRecorder()
			var renderedVariant string
			offlinePublicPage(config.DefaultConfig())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				renderedVariant = handler.OfflineVariantFromRequest(r)
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(response, request)
			if got := response.Header().Get("X-Offline-Cache") == "public"; got != test.wantCached {
				t.Fatalf("offline cache eligibility = %t, want %t", got, test.wantCached)
			}
			vary := strings.ToLower(response.Header().Get("Vary"))
			if !strings.Contains(vary, "cookie") || !strings.Contains(vary, "accept-language") {
				t.Fatalf("Vary = %q, want Cookie and Accept-Language", vary)
			}
			variant := response.Header().Get("X-Offline-Variant")
			if test.wantCached && !variantPattern.MatchString(variant) {
				t.Fatalf("offline variant = %q, want a theme.language.consent key", variant)
			}
			if test.wantCached && renderedVariant != variant {
				t.Fatalf("rendered offline variant = %q, response variant = %q", renderedVariant, variant)
			}
			if !test.wantCached && renderedVariant != "" {
				t.Fatalf("ineligible request received rendered offline variant %q", renderedVariant)
			}
			if !test.wantCached && variant != "" {
				t.Fatalf("ineligible page has offline variant %q", variant)
			}
		})
	}
}
