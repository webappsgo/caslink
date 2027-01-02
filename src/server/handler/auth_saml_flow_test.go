package handler

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestSAMLChooserAndAPIListOnlyEnabledProviders(t *testing.T) {
	h := newOIDCTestHandler(t)
	h.config.Server.Auth.SAML.Enabled = true
	disabled := false
	h.config.Server.Auth.SAML.Providers = []config.SAMLProvider{
		{Name: "primary", DisplayName: "Primary IdP"},
		{Name: "disabled", DisplayName: "Disabled IdP", Enabled: &disabled},
	}

	page := httptest.NewRecorder()
	h.SAMLChooser(page, httptest.NewRequest(http.MethodGet, "/server/auth/saml", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Primary IdP") || strings.Contains(page.Body.String(), "Disabled IdP") || !strings.Contains(page.Body.String(), "/server/auth/saml/primary") {
		t.Fatalf("SAML chooser status=%d body=%s", page.Code, page.Body.String())
	}

	api := httptest.NewRecorder()
	h.APISAMLProviders(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/saml", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"id": "primary"`) || !strings.Contains(api.Body.String(), `"display_name": "Primary IdP"`) || strings.Contains(api.Body.String(), "disabled") {
		t.Fatalf("SAML provider API status=%d body=%s", api.Code, api.Body.String())
	}

	h.config.Server.Auth.SAML.Enabled = false
	for name, handler := range map[string]http.HandlerFunc{"chooser": h.SAMLChooser, "api": h.APISAMLProviders} {
		response := httptest.NewRecorder()
		handler(response, httptest.NewRequest(http.MethodGet, "/server/auth/saml", nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("disabled SAML %s status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
}

func TestValidateSAMLRedirectSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	certificate := &x509.Certificate{PublicKey: &key.PublicKey}
	request := base64.RawURLEncoding.EncodeToString([]byte("encoded SAML request"))
	relay := "relay-value"
	algorithm := "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	canonical := "SAMLRequest=" + url.QueryEscape(request) + "&RelayState=" + url.QueryEscape(relay) + "&SigAlg=" + url.QueryEscape(algorithm)
	digest := sha256.Sum256([]byte(canonical))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign redirect query: %v", err)
	}
	query := url.Values{"SAMLRequest": {request}, "RelayState": {relay}, "SigAlg": {algorithm}, "Signature": {base64.StdEncoding.EncodeToString(signature)}}.Encode()
	if err := validateSAMLRedirectSignature(query, certificate); err != nil {
		t.Fatalf("valid SAML Redirect signature rejected: %v", err)
	}
	query = url.Values{"SAMLRequest": {request}, "RelayState": {"changed"}, "SigAlg": {algorithm}, "Signature": {base64.StdEncoding.EncodeToString(signature)}}.Encode()
	if err := validateSAMLRedirectSignature(query, certificate); err == nil {
		t.Fatal("tampered SAML Redirect query accepted")
	}
}

func TestSAMLACSLocalizesMethodErrors(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/auth/saml/provider/acs?lang=fr", nil)
	response := httptest.NewRecorder()
	handler := i18n.LanguageMiddleware(http.HandlerFunc((&OIDCHandler{}).SAMLACS))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.method_not_allowed")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French SAML error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestSAMLExchangeLocalizesInvalidRequest(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/provider/exchange?lang=fr", strings.NewReader(`{}`))
	response := httptest.NewRecorder()
	handler := i18n.LanguageMiddleware(http.HandlerFunc((&OIDCHandler{}).SAMLExchange))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("French SAML API error missing translated message: %s", response.Body.String())
	}
}
