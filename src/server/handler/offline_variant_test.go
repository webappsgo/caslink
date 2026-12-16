package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestOfflineVariantUsesOnlyRenderedPreferenceAndConsentValues(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Privacy.Cookies.Preferences.Enabled = true
	consent := func(analytics bool, timestamp int64) string {
		value := `{"essential":true,"preferences":true,"analytics":` + map[bool]string{true: "true", false: "false"}[analytics] + `,"timestamp":` + strconv.FormatInt(timestamp, 10) + `}`
		return url.PathEscape(value)
	}
	variantFor := func(consentValue string) string {
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		request.Header.Set("Accept-Language", "fr")
		request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
		request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
		request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consentValue})
		var variant string
		i18n.LanguageMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			variant = OfflineVariant(cfg, r)
		})).ServeHTTP(httptest.NewRecorder(), request)
		return variant
	}
	first := variantFor(consent(false, 1))
	second := variantFor(consent(false, 2))
	if !strings.HasPrefix(first, "light.fr.") || first != second {
		t.Fatalf("equivalent public render inputs produced variants %q and %q", first, second)
	}
	if changed := variantFor(consent(true, 2)); changed == first {
		t.Fatal("a changed analytics consent choice reused the prior offline variant")
	}
}
