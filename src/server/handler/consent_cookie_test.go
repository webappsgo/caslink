package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestParseConsentCookieRequiresExactCompactPathEscapedSchema(t *testing.T) {
	valid := `{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`
	tests := []struct {
		name  string
		value string
		valid bool
	}{
		{name: "valid", value: url.PathEscape(valid), valid: true},
		{name: "unescaped", value: valid},
		{name: "bad percent encoding", value: "%ZZ"},
		{name: "whitespace", value: url.PathEscape(`{ "essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)},
		{name: "unknown field", value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200,"version":"1"}`)},
		{name: "duplicate category", value: url.PathEscape(`{"essential":true,"preferences":false,"preferences":true,"analytics":false,"timestamp":1704067200}`)},
		{name: "missing field", value: url.PathEscape(`{"essential":true,"preferences":true,"timestamp":1704067200}`)},
		{name: "essential false", value: url.PathEscape(`{"essential":false,"preferences":true,"analytics":false,"timestamp":1704067200}`)},
		{name: "non boolean", value: url.PathEscape(`{"essential":true,"preferences":"true","analytics":false,"timestamp":1704067200}`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: test.value})
			_, got := parseConsentCookie(request)
			if got != test.valid {
				t.Fatalf("parseConsentCookie valid = %t, want %t", got, test.valid)
			}
			data := newPageData(config.DefaultConfig(), request, "Home", nil)
			if data.HasConsentCookie != test.valid {
				t.Fatalf("HasConsentCookie = %t, want %t", data.HasConsentCookie, test.valid)
			}
		})
	}
}
