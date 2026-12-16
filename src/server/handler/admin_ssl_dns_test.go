package handler

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	appssl "github.com/webappsgo/caslink/src/ssl"
)

func TestDNSCredentialWarningsExposeOnlyLegoMissingNames(t *testing.T) {
	got := appssl.DNSProviderMissingVariables(errString("cloudflare: some credentials information are missing: CF_API_KEY,CF_API_EMAIL"))
	want := []string{"CF_API_EMAIL", "CF_API_KEY"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dnsCredentialWarnings() = %#v, want %#v", got, want)
	}
	if got := appssl.DNSProviderMissingVariables(errString("provider rejected token SUPERSECRET123")); len(got) != 0 {
		t.Fatalf("non-variable provider error exposed values as warnings: %#v", got)
	}
}

func TestAdminSSLDNSCredentialFormLocalizesValidationFeedback(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	h.cfg = cfg
	request := httptest.NewRequest(http.MethodGet, "/server/admin/ssl", nil)
	request.Header.Set("Accept-Language", "es")
	var content string
	var pending, lastValidated string
	handler := i18n.LanguageMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		content = h.adminSSLDNSCredentialForm(r)
		pending = i18n.Tr(r, "admin.ssl.validation_pending")
		lastValidated = i18n.Trf(r, "admin.ssl.validation_last_validated", "datetime", requestTimestamp(r, time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)))
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !strings.Contains(content, pending) || strings.Contains(content, "Not yet validated by a successful certificate issuance.") {
		t.Fatalf("pending validation feedback was not localized: %s", content)
	}

	if err := st.WriteServer(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO app_secrets (name, value) VALUES ('dns_validated_at', '2026-01-02T03:04:05Z')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !strings.Contains(content, lastValidated) || strings.Contains(content, "Last validated:") {
		t.Fatalf("last-validation feedback was not localized: %s", content)
	}
}

func TestConfigSSLPageLocalizesSettingsAndCertificateStatus(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/ssl?lang=es", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigSSL)).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET SSL page status = %d, want 200", response.Code)
	}
	for _, translated := range []string{"Estado del certificado", "Configuración del certificado", "Renovar certificado", "No se encontró ningún certificado", "Credenciales de DNS-01"} {
		if !strings.Contains(response.Body.String(), translated) {
			t.Errorf("SSL page does not include Spanish text %q", translated)
		}
	}
	for _, untranslated := range []string{"Certificate status", "Certificate settings", "Renew certificate", "No certificate found", "DNS-01 credentials"} {
		if strings.Contains(response.Body.String(), untranslated) {
			t.Errorf("SSL page contains English text %q", untranslated)
		}
	}
}

func TestAPIAdminSSLDNSCredentialsSavesEncryptedWithoutEcho(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cfg := config.DefaultConfig()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	h.cfg = cfg
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	if err := st.WriteServer(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO app_secrets (name, value) VALUES ('dns_validated_at', '2026-01-01T00:00:00Z')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	secret := "token-value-that-must-not-be-returned"
	body := `{"credentials":{"CF_DNS_API_TOKEN":"` + secret + `"},"current_password":"SuperSecret123!"}`
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl/dns-credentials", strings.NewReader(body))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.APIAdminSSLDNSCredentials(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status/body = %d/%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), secret) || !strings.Contains(response.Body.String(), `"warnings"`) {
		t.Fatalf("PATCH response leaked credentials or omitted warnings: %s", response.Body.String())
	}
	var stored string
	if err := st.ServerDB.QueryRow(`SELECT value FROM app_secrets WHERE name='dns_validated_at'`).Scan(&stored); err == nil {
		t.Fatalf("DNS credential change retained validated_at=%q", stored)
	}
	values, err := config.DNSCredentialSecrets(h.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(values["CF_DNS_API_TOKEN"], "enc:v1:") || strings.Contains(values["CF_DNS_API_TOKEN"], secret) {
		t.Fatal("DNS credential was not encrypted before storage")
	}
	if err := json.Unmarshal(response.Body.Bytes(), new(map[string]any)); err != nil {
		t.Fatalf("PATCH body is invalid JSON: %v", err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
